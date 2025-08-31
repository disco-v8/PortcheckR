use crate::Args;
use regex::Regex;
use std::env;
use std::fmt;
use std::num::ParseIntError;
use std::process;
use std::str::FromStr;

/// A single port specification: port:proto:init
#[derive(Debug, Clone)]
pub struct PortSpec {
    pub port: u16,
    pub proto: String,
    pub init: bool,
    pub result: bool,
}

pub const USAGE_MSG: &str = r#"Usage : ./portcheck -H host -T time(sec) -P port:proto:init -U unit [-A userid:passwd] [-M mail] ...
        -H host       : hogehoge.mydns.jp or 210.197.74.200
        -T time       : 1-30[s]
        -P port       : 0(PING), 1-65534
           proto      : FTP,SMTP,WWW,POP3...
           init       : 0=close, 1=open
        -U unit       : BiG-NET, MyDNS, or other
       [-A auth]      : Authentication in form userid:passwd for FTP,SMTP,POP3,etc
       [-M mail]      : mail addr, if port NG. (opt)
       [-S server]    : mail server to use for sending (host or host:port). If absent use localhost:25
       [-X smtp-auth] : mail auth in form userid:passwd for SMTP-AUTH (optional)"#;

pub fn print_usage_and_exit() -> ! {
    println!("{}", USAGE_MSG);
    process::exit(1);
}

pub fn prevalidate_args() {
    // Allowed long and short options (include help/version which clap may provide)
    let allowed_long = [
        "--host",
        "--time",
        "--port",
        "--unit",
        "--auth",
        "--mail",
        "--mail-from",
        "--mail-server",
        "--mail-auth",
        "--mail-test",
        "--help",
        "--version",
    ];
    let allowed_short = [
        "-H", "-T", "-P", "-U", "-A", "-M", "-F", "-S", "-X", "-h", "-V", "-?",
    ];

    let mut iter = env::args();
    // skip program name
    iter.next();

    for raw in iter {
        if raw == "--" {
            // end of options
            break;
        }

        if raw.starts_with('-') {
            // special case: -?
            if raw == "-?" {
                print_usage_and_exit();
            }

            if raw.starts_with("--") {
                // handle --option or --option=val
                let name = raw.split('=').next().unwrap();
                if !allowed_long.contains(&name) {
                    print_usage_and_exit();
                }
            } else {
                // single-dash options like -H, possibly attached value like -Hhost
                let mut chars = raw.chars();
                chars.next(); // skip leading '-'
                if let Some(c) = chars.next() {
                    let opt = format!("-{}", c);
                    if !allowed_short.contains(&opt.as_str()) {
                        print_usage_and_exit();
                    }
                    // if there are more characters, treat them as attached value and continue
                } else {
                    print_usage_and_exit();
                }
            }
        }
    }
}

pub fn validate_args(args: &Args) -> Result<(), String> {
    // time: 1-30
    if args.time < 1 || args.time > 30 {
        return Err(format!("time out of range: {} (expected 1-30)", args.time));
    }

    // proto canonical list (case-insensitive match allowed)
    let allowed_proto = vec![
        "ECHO", "FTP", "SSH", "TELNET", "SMTP", "HTTP", "WWW", "POP3", "IMAP", "IMAP4", "DNS",
        "HTTPS", "SMTPS", "IMAPS", "IMAP4S", "POP3S", "MYSQL", "PGSQL", "OTHER", "PING",
    ];

    // email regex (simple but commonly sufficient)
    let email_re = Regex::new(r"(?i)^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$").unwrap();

    // mail validation if provided
    if let Some(ref mail) = args.mail
        && !email_re.is_match(mail)
    {
        return Err(format!("invalid mail address: {}", mail));
    }

    // validate each port spec
    for p in &args.ports {
        // proto check: allow case-insensitive match to allowed list
        let proto_up = p.proto.to_uppercase();
        if !allowed_proto.iter().any(|a| a == &proto_up) {
            return Err(format!(
                "invalid proto '{}', expected one of {:?}",
                p.proto, allowed_proto
            ));
        }

        // normalize aliases: treat ECHO as PING for semantics
        let proto_norm = if proto_up == "ECHO" {
            "PING".to_string()
        } else {
            proto_up.clone()
        };

        // port: special case: 0 only allowed if proto is PING (or alias mapped to PING)
        if p.port == 0 {
            if proto_norm != "PING" {
                return Err(format!(
                    "port 0 is only allowed with proto=PING, got proto={}",
                    p.proto
                ));
            }
        } else if p.port < 1 || p.port > 65534 {
            return Err(format!("port out of range: {} (expected 1-65534)", p.port));
        }
    }

    Ok(())
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.port,
            self.proto,
            if self.init { 1 } else { 0 }
        )
    }
}

impl FromStr for PortSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // expected format: port:proto:init
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid port spec '{}', expected port:proto:init",
                s
            ));
        }

        // parse port
        let port_num: u16 = parts[0]
            .parse::<u16>()
            .map_err(|e: ParseIntError| format!("invalid port number '{}': {}", parts[0], e))?;
        // range check: allow 0..=65534 per original usage (0 may be used for special cases)
        if port_num > 65534 {
            return Err(format!("port out of range: {}", port_num));
        }

        let proto = parts[1].to_string();

        let init = match parts[2] {
            "0" => false,
            "1" => true,
            other => return Err(format!("invalid init value '{}', expected 0 or 1", other)),
        };

        Ok(PortSpec {
            port: port_num,
            proto,
            init,
            result: true,
        })
    }
}
