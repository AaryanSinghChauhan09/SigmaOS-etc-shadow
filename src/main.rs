#![forbid(unsafe_code)]
//! sigmaos-etc-shadow — inspect and validate /etc/shadow and
//! /etc/gshadow (Debian shadow password databases).

use etc_passwd::accounts as acct;
use std::process::exit;

const DEFAULT_SHADOW: &str = "/etc/shadow";
const DEFAULT_GSHADOW: &str = "/etc/gshadow";
const DEFAULT_PASSWD: &str = "/etc/passwd";

fn opt_value(args: &[String], flag: &str, default: &str) -> String {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .unwrap_or_else(|| default.to_string())
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn print_lines(lines: impl Iterator<Item = String>) {
    use std::io::Write;
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for l in lines {
        let _ = writeln!(out, "{l}");
    }
}

fn usage() -> ! {
    eprintln!("usage: sigmaos-etc-shadow <command> [--shadow F] [--gshadow F] [--passwd F]");
    eprintln!("commands:");
    eprintln!("  list                      list shadow entries (hashes masked)");
    eprintln!("  get <user>                show one shadow entry (hash masked)");
    eprintln!("  gshadow                   list gshadow entries (hashes masked)");
    eprintln!("  check                     consistency check vs /etc/passwd");
    eprintln!("  passwd <user> <hash>      set password hash (! locks, * no-login)");
    eprintln!("  age <user> [min max warn inactive expire]  set aging (days, -1 clears)");
    eprintln!("  lock <user>               lock password (!)");
    eprintln!("  unlock <user>             unlock !hash form (bare ! unrecoverable)");
    exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let result: Result<(), String> = (|| {
        match args[0].as_str() {
            "list" => {
                let file = opt_value(&args, "--shadow", DEFAULT_SHADOW);
                let entries = acct::parse_shadow(&read(&file)?).map_err(|e| e.to_string())?;
                print_lines(entries.iter().map(|e| {
                    format!(
                        "{}:{} lastchg={} min={} max={} warn={} inactive={} expire={}",
                        e.name,
                        e.masked_password(),
                        e.last_change,
                        e.min_days,
                        e.max_days,
                        e.warn_days,
                        e.inactive_days,
                        e.expire_date
                    )
                }));
            }
            "get" => {
                let name = args.get(1).ok_or("usage: get <user>")?;
                let file = opt_value(&args, "--shadow", DEFAULT_SHADOW);
                let entries = acct::parse_shadow(&read(&file)?).map_err(|e| e.to_string())?;
                match entries.iter().find(|e| e.name == *name) {
                    Some(e) => println!(
                        "{}",
                        e.to_line().replacen(&e.password, &e.masked_password(), 1)
                    ),
                    None => return Err(format!("{name}: no such shadow entry")),
                }
            }
            "gshadow" => {
                let file = opt_value(&args, "--gshadow", DEFAULT_GSHADOW);
                let entries = acct::parse_gshadow(&read(&file)?).map_err(|e| e.to_string())?;
                print_lines(entries.iter().map(|e| {
                    let mask = if e.password.is_empty()
                        || matches!(e.password.as_str(), "!" | "*" | "x")
                    {
                        e.password.clone()
                    } else {
                        "********".to_string()
                    };
                    format!(
                        "{}:{} admins=[{}] members=[{}]",
                        e.name,
                        mask,
                        e.administrators.join(","),
                        e.members.join(",")
                    )
                }));
            }
            "check" => {
                let pfile = opt_value(&args, "--passwd", DEFAULT_PASSWD);
                let sfile = opt_value(&args, "--shadow", DEFAULT_SHADOW);
                let passwd = acct::parse_passwd(&read(&pfile)?).map_err(|e| e.to_string())?;
                let shadow = acct::parse_shadow(&read(&sfile)?).map_err(|e| e.to_string())?;
                let problems = acct::check_consistency(&passwd, &shadow);
                if problems.is_empty() {
                    println!(
                        "ok: {} passwd, {} shadow entries consistent",
                        passwd.len(),
                        shadow.len()
                    );
                } else {
                    print_lines(problems.into_iter());
                    return Err("inconsistencies found".into());
                }
            }
            "passwd" => {
                let user = args.get(1).ok_or("usage: passwd <user> <hash>")?;
                let hash = args.get(2).ok_or("usage: passwd <user> <hash>")?;
                let file = opt_value(&args, "--shadow", DEFAULT_SHADOW);
                etc_shadow::ShadowStore::new(&file).set_password_hash(user, hash)?;
                println!("{user}: password hash updated");
            }
            "age" => {
                let user = args
                    .get(1)
                    .ok_or("usage: age <user> [min max warn inactive expire]")?;
                let nums: Vec<i64> = args[2..]
                    .iter()
                    .take_while(|a| !a.starts_with("--"))
                    .map(|a| a.parse::<i64>())
                    .collect::<Result<_, _>>()
                    .map_err(|_| "aging fields must be integers".to_string())?;
                if nums.len() > 5 {
                    return Err("at most 5 aging fields".into());
                }
                let mut it = nums.into_iter();
                let file = opt_value(&args, "--shadow", DEFAULT_SHADOW);
                etc_shadow::ShadowStore::new(&file).set_aging(
                    user,
                    it.next(),
                    it.next(),
                    it.next(),
                    it.next(),
                    it.next(),
                )?;
                println!("{user}: aging updated");
            }
            "lock" => {
                let user = args.get(1).ok_or("usage: lock <user>")?;
                let file = opt_value(&args, "--shadow", DEFAULT_SHADOW);
                etc_shadow::ShadowStore::new(&file).lock(user)?;
                println!("{user}: locked");
            }
            "unlock" => {
                let user = args.get(1).ok_or("usage: unlock <user>")?;
                let file = opt_value(&args, "--shadow", DEFAULT_SHADOW);
                etc_shadow::ShadowStore::new(&file).unlock(user)?;
                println!("{user}: unlocked");
            }
            other => return Err(format!("unknown command: {other}")),
        }
        Ok(())
    })();
    match result {
        Ok(()) => {}
        Err(e) => {
            eprintln!("sigmaos-etc-shadow: {e}");
            if e.starts_with("unknown command") {
                usage();
            }
            exit(1);
        }
    }
}
