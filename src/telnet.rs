use crate::init::PortSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

/// Simple Telnet check:
/// - connect to host:port with timeout `time`
/// - if init == false: connected -> NG, not connected -> OK
/// - if init == true:
///   * if no auth provided -> send QUIT and OK
///   * if auth provided: wait for login/password prompts and attempt login
///     - heuristically treat responses containing 'incorrect'/'failed' as NG
///     - treat presence of typical shell prompts ($, #, >) as OK
pub async fn handle_telnet(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
    let per = Duration::from_secs(time);

    let conn = timeout(per, TcpStream::connect((host, p.port))).await;

    match conn {
        Ok(Ok(mut stream)) => {
            if !p.init {
                p.result = false;
                drop(stream);
                return;
            }

            // read initial banner (best-effort)
            let _ = read_until(&mut stream, per, "\n").await;

            if auth.is_none() {
                // send QUIT per requirement and treat as OK
                let _ = timeout(per, stream.write_all(b"QUIT\r\n")).await;
                p.result = true;
                drop(stream);
                return;
            }

            // parse auth
            let (user, pass) = match auth.unwrap().split_once(':') {
                Some((u, p)) => (u.to_string(), p.to_string()),
                None => (auth.unwrap().to_string(), String::new()),
            };

            // Wait for login prompt
            let login_prompt = read_until_any(&mut stream, per, &["login:", "username:"]).await;
            if login_prompt {
                let _ = timeout(per, stream.write_all(format!("{}\r\n", user).as_bytes())).await;
            }

            // Wait for password prompt
            let pass_prompt = read_until_any(&mut stream, per, &["password:"]).await;
            if pass_prompt {
                let _ = timeout(per, stream.write_all(format!("{}\r\n", pass).as_bytes())).await;
            }

            // Read response and heuristically decide
            if let Some(resp) = read_until_vec(&mut stream, per).await {
                let resp_lc = resp.to_lowercase();
                if resp_lc.contains("incorrect")
                    || resp_lc.contains("failed")
                    || resp_lc.contains("denied")
                {
                    p.result = false;
                } else if resp.contains('$') || resp.contains('#') || resp.contains('>') {
                    p.result = true;
                } else {
                    // ambiguous -> treat as failure
                    p.result = false;
                }
            } else {
                p.result = false;
            }

            drop(stream);
        }
        Ok(Err(_)) => {
            p.result = !p.init;
        }
        Err(_) => {
            p.result = !p.init;
        }
    }
}

async fn read_until(stream: &mut TcpStream, per: Duration, term: &str) -> Option<String> {
    let mut collected = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match timeout(per, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                collected.extend_from_slice(&buf[..n]);
                if collected.ends_with(term.as_bytes()) {
                    break;
                }
                // continue reading
            }
            _ => return None,
        }
    }
    String::from_utf8(collected).ok()
}

async fn read_until_any(stream: &mut TcpStream, per: Duration, terms: &[&str]) -> bool {
    let mut collected = Vec::new();
    let mut buf = [0u8; 1024];
    let mut attempts = 0;
    loop {
        match timeout(per, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                attempts += 1;
                collected.extend_from_slice(&buf[..n]);
                let s = String::from_utf8_lossy(&collected).to_lowercase();
                for t in terms {
                    if s.contains(&t.to_lowercase()) {
                        return true;
                    }
                }
                if attempts > 10 {
                    break;
                }
            }
            _ => return false,
        }
    }
    false
}

async fn read_until_vec(stream: &mut TcpStream, per: Duration) -> Option<String> {
    let mut collected = Vec::new();
    let mut buf = [0u8; 1024];
    // do a few reads
    for _ in 0..5 {
        match timeout(per, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => collected.extend_from_slice(&buf[..n]),
            _ => return None,
        }
    }
    String::from_utf8(collected).ok()
}
