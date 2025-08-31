use crate::init::PortSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

/// POP3 checker
/// - connect to host:port within `time`
/// - if connected and p.init == false -> NG
/// - if p.init == true and no auth -> send QUIT and OK
/// - if p.init == true and auth provided -> USER/PASS attempt, QUIT on success
pub async fn handle_pop3(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
    let per = Duration::from_secs(time);
    let addr = (host, p.port);

    let conn = timeout(per, TcpStream::connect(addr)).await;

    match conn {
        Ok(Ok(mut stream)) => {
            if !p.init {
                p.result = false;
                drop(stream);
                return;
            }

            // helper to read a single CRLF-terminated line with timeout
            async fn read_line(stream: &mut TcpStream, per: Duration) -> Option<String> {
                let mut buf = [0u8; 1024];
                let mut collected = Vec::new();
                loop {
                    match timeout(per, stream.read(&mut buf)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            collected.extend_from_slice(&buf[..n]);
                            if collected.ends_with(b"\n") {
                                break;
                            }
                        }
                        _ => return None,
                    }
                }
                String::from_utf8(collected).ok()
            }

            // read server greeting
            if read_line(&mut stream, per).await.is_none() {
                p.result = false;
                drop(stream);
                return;
            }

            // if no auth provided -> QUIT and OK
            if auth.is_none() {
                let _ = timeout(per, stream.write_all(b"QUIT\r\n")).await;
                p.result = true;
                drop(stream);
                return;
            }

            // auth provided: try USER/PASS
            let (user, pass) = match auth {
                Some(a) => match a.split_once(':') {
                    Some((u, p)) => (u.to_string(), p.to_string()),
                    None => (a.to_string(), "".to_string()),
                },
                None => ("".to_string(), "".to_string()),
            };

            let user_cmd = format!("USER {}\r\n", user);
            if timeout(per, stream.write_all(user_cmd.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                drop(stream);
                return;
            }

            let user_resp = read_line(&mut stream, per).await;
            if user_resp.is_none() {
                p.result = false;
                drop(stream);
                return;
            }

            let pass_cmd = format!("PASS {}\r\n", pass);
            if timeout(per, stream.write_all(pass_cmd.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                drop(stream);
                return;
            }

            let pass_resp = read_line(&mut stream, per).await;
            let login_ok = pass_resp
                .as_deref()
                .map(|s| s.starts_with("+OK"))
                .unwrap_or(false);

            if login_ok {
                let _ = timeout(per, stream.write_all(b"QUIT\r\n")).await;
                p.result = true;
            } else {
                p.result = false;
            }

            drop(stream);
        }
        Ok(Err(_)) => {
            // connection error
            p.result = !p.init;
        }
        Err(_) => {
            // timeout
            p.result = !p.init;
        }
    }
}
