#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-etc-shadow: /etc/shadow password-aging management.
//!
//! Read/inspect via [`etc_passwd::accounts`] parsers; write operations
//! (`set_password_hash`, `set_aging`) follow shadow-suite conventions:
//! a `<shadow>.lock` lock file, then atomic rename of a temp file so a
//! crash never leaves a truncated shadow database.

pub use etc_passwd::accounts::{
    check_consistency, parse_gshadow, parse_passwd, parse_shadow, valid_username, AccountError,
    GroupEntry, GshadowEntry, PasswdEntry, ShadowEntry,
};

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Days between the Unix epoch and shadow's day-0 (1970-01-01) — shadow
/// stores all aging fields as days since epoch, so this is just a
/// civil-date conversion helper.
pub fn unix_days(epoch_secs: i64) -> i64 {
    epoch_secs.div_euclid(86_400)
}

/// Validate a password-hash field value (`!`, `*`, `x`, empty, or a
/// supported crypt(3) hash: $y$ yescrypt, $6$ sha512crypt, $5$ sha256crypt,
/// $2b$/$2y$ bcrypt, $1$ md5crypt).
pub fn valid_password_field(hash: &str) -> bool {
    // A leading '!' marks a locked password that retains its hash
    // (shadow(5) `!$6$...` form).
    let hash = hash.strip_prefix('!').unwrap_or(hash);
    match hash {
        "" | "!" | "*" | "x" => true,
        _ => {
            hash.starts_with("$y$")
                || hash.starts_with("$6$")
                || hash.starts_with("$5$")
                || hash.starts_with("$2b$")
                || hash.starts_with("$2y$")
                || hash.starts_with("$1$")
        }
    }
}

/// Validate shadow aging fields: all day counts must be >= -1
/// (-1 = unset internally; empty field on disk), and min <= max when both
/// set (shadow(5) semantics).
pub fn valid_aging(e: &ShadowEntry) -> Result<(), String> {
    for (name, v) in [
        ("last_change", e.last_change),
        ("min_days", e.min_days),
        ("max_days", e.max_days),
        ("warn_days", e.warn_days),
        ("inactive_days", e.inactive_days),
        ("expire_date", e.expire_date),
    ] {
        if v < -1 {
            return Err(format!("{name}={v} out of range (must be >= -1)"));
        }
    }
    if e.min_days >= 0 && e.max_days >= 0 && e.min_days > e.max_days {
        return Err(format!("min_days {} > max_days {}", e.min_days, e.max_days));
    }
    Ok(())
}

/// Locked, atomic writer for a shadow-format file.
pub struct ShadowStore {
    path: PathBuf,
}

impl ShadowStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Default system shadow path (env-overridable for tests).
    pub fn system() -> Self {
        let path = std::env::var("SIGMAOS_SHADOW").unwrap_or_else(|_| "/etc/shadow".into());
        Self::new(path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Vec<ShadowEntry>, String> {
        let text =
            fs::read_to_string(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        parse_shadow(&text).map_err(|e| e.to_string())
    }

    fn lock_path(&self) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(".lock");
        PathBuf::from(p)
    }

    /// Read-modify-write under `<shadow>.lock`, preserving the file's
    /// permission bits where possible.
    fn update<F>(&self, f: F) -> Result<(), String>
    where
        F: FnOnce(&mut Vec<ShadowEntry>) -> Result<(), String>,
    {
        let lock = self.lock_path();
        // O_EXCL create = spinlock like vipw(8).
        let mut tries = 0;
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock)
            {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => return Err(format!("cannot create {}: {e}", lock.display())),
            }
        }
        let result = (|| -> Result<(), String> {
            let mut entries = self.load()?;
            f(&mut entries)?;
            let mut text = String::new();
            for e in &entries {
                text.push_str(&e.to_line());
                text.push('\n');
            }
            let tmp = self.path.with_extension("shadow.tmp");
            fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
            // Preserve mode (shadow is typically 0640 root:shadow).
            #[cfg(unix)]
            if let Ok(meta) = fs::metadata(&self.path) {
                let _ = fs::set_permissions(&tmp, meta.permissions());
            }
            fs::rename(&tmp, &self.path).map_err(|e| format!("rename: {e}"))?;
            Ok(())
        })();
        let _ = fs::remove_file(&lock);
        result
    }

    /// Set a user's password hash field. `hash` must pass
    /// [`valid_password_field`]; `!` locks, `*` marks no-login.
    pub fn set_password_hash(&self, user: &str, hash: &str) -> Result<(), String> {
        if !valid_username(user) {
            return Err(format!("invalid username {user:?}"));
        }
        if !valid_password_field(hash) {
            return Err(format!("unsupported password hash format {hash:?}"));
        }
        self.update(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e.name == user)
                .ok_or_else(|| format!("{user}: no such shadow entry"))?;
            e.password = hash.to_string();
            // shadow(5): changing the password resets last_change to today.
            e.last_change = unix_days(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            );
            Ok(())
        })
    }

    /// Set aging fields; `None` leaves a field unchanged, `Some(-1)`
    /// clears it (empty on disk).
    pub fn set_aging(
        &self,
        user: &str,
        min_days: Option<i64>,
        max_days: Option<i64>,
        warn_days: Option<i64>,
        inactive_days: Option<i64>,
        expire_date: Option<i64>,
    ) -> Result<(), String> {
        if !valid_username(user) {
            return Err(format!("invalid username {user:?}"));
        }
        self.update(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e.name == user)
                .ok_or_else(|| format!("{user}: no such shadow entry"))?;
            if let Some(v) = min_days {
                e.min_days = v;
            }
            if let Some(v) = max_days {
                e.max_days = v;
            }
            if let Some(v) = warn_days {
                e.warn_days = v;
            }
            if let Some(v) = inactive_days {
                e.inactive_days = v;
            }
            if let Some(v) = expire_date {
                e.expire_date = v;
            }
            valid_aging(e)
        })
    }

    /// Lock a password without changing the hash (`!` prefix semantics:
    /// shadow uses a bare `!` in the password field).
    pub fn lock(&self, user: &str) -> Result<(), String> {
        self.set_password_hash(user, "!")
    }

    /// Unlock by restoring the previous hash is not possible (shadow
    /// keeps no history); this removes a leading `!` from a `!hash`
    /// form only — bare `!` cannot be reversed without the hash.
    pub fn unlock(&self, user: &str) -> Result<(), String> {
        self.update(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e.name == user)
                .ok_or_else(|| format!("{user}: no such shadow entry"))?;
            if let Some(rest) = e.password.strip_prefix('!') {
                if rest.is_empty() || rest == "*" {
                    return Err(format!(
                        "{user}: password is locked with no recoverable hash; set a new password"
                    ));
                }
                e.password = rest.to_string();
            } else {
                return Err(format!("{user}: password is not locked"));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> String {
        "root:$6$rounds=5000$salt$hash:19000:0:99999:7:::\n\
         daemon:*:19000:0:99999:7:::\n\
         user1:!:19100:1:90:7:30:20000:\n"
            .to_string()
    }

    fn store() -> (PathBuf, ShadowStore) {
        // Unique per test invocation — tests run in parallel threads.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sesh-{}-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("t"),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("shadow");
        fs::write(&path, fixture()).unwrap();
        (dir.clone(), ShadowStore::new(&path))
    }

    #[test]
    fn valid_password_fields() {
        for ok in ["", "!", "*", "x", "$6$abc", "$y$j9T$xyz", "$1$md5"] {
            assert!(valid_password_field(ok), "{ok} should be valid");
        }
        for bad in ["plaintext", "$2a$old", "hash with space"] {
            assert!(!valid_password_field(bad), "{bad} should be invalid");
        }
    }

    #[test]
    fn valid_aging_rules() {
        let mut e = ShadowEntry {
            name: "u".into(),
            password: "x".into(),
            last_change: 0,
            min_days: 1,
            max_days: 90,
            warn_days: 7,
            inactive_days: 30,
            expire_date: 20000,
            flag: None,
        };
        assert!(valid_aging(&e).is_ok());
        e.min_days = 100;
        assert!(valid_aging(&e).is_err());
        e.min_days = -2;
        assert!(valid_aging(&e).is_err());
    }

    #[test]
    fn set_password_hash_roundtrip() {
        let (dir, s) = store();
        s.set_password_hash("user1", "$6$newhash").unwrap();
        let entries = s.load().unwrap();
        let u = entries.iter().find(|e| e.name == "user1").unwrap();
        assert_eq!(u.password, "$6$newhash");
        assert!(u.last_change > 19000);
        // Other entries untouched.
        assert_eq!(
            entries
                .iter()
                .find(|e| e.name == "daemon")
                .unwrap()
                .password,
            "*"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_password_rejects_bad_hash_and_user() {
        let (dir, s) = store();
        assert!(s.set_password_hash("user1", "plaintext").is_err());
        assert!(s.set_password_hash("nosuch", "$6$x").is_err());
        assert!(s.set_password_hash("bad name!", "$6$x").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_aging_and_lock_unlock() {
        let (dir, s) = store();
        s.set_aging("user1", Some(2), Some(60), Some(14), None, None)
            .unwrap();
        let e = s
            .load()
            .unwrap()
            .into_iter()
            .find(|e| e.name == "user1")
            .unwrap();
        assert_eq!(e.min_days, 2);
        assert_eq!(e.max_days, 60);
        assert_eq!(e.warn_days, 14);
        assert_eq!(e.inactive_days, 30); // unchanged
                                         // Invalid: min > max rejected.
        assert!(s
            .set_aging("user1", Some(50), Some(10), None, None, None)
            .is_err());
        // Lock then unlock a !hash form.
        s.set_password_hash("user1", "!$6$keepme").unwrap();
        s.unlock("user1").unwrap();
        let e = s
            .load()
            .unwrap()
            .into_iter()
            .find(|e| e.name == "user1")
            .unwrap();
        assert_eq!(e.password, "$6$keepme");
        // Bare ! cannot be unlocked.
        s.lock("user1").unwrap();
        assert!(s.unlock("user1").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lockfile_cleaned_on_error() {
        let (dir, s) = store();
        assert!(s.set_password_hash("ghost", "$6$x").is_err());
        assert!(!s.path().with_extension("shadow.tmp").exists());
        // lock file must not linger.
        let mut lp = s.path().as_os_str().to_os_string();
        lp.push(".lock");
        assert!(!Path::new(&lp).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
