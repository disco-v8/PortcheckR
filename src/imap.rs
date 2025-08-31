use crate::init::PortSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

/// IMAP checker (supports IMAP/IMAP4)
/// - connect to host:port within `time`
/// - if connected and p.init == false -> NG
/// - if p.init == true and no auth -> send LOGOUT and OK
/// - if p.init == true and auth provided -> send tagged LOGIN and check tagged OK, then LOGOUT
pub async fn handle_imap(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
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

            // if no auth -> send LOGOUT and OK
            if auth.is_none() {
                let _ = timeout(per, stream.write_all(b"A002 LOGOUT\r\n")).await;
                p.result = true;
                drop(stream);
                return;
            }

            // auth provided
            let (user, pass) = match auth {
                Some(a) => match a.split_once(':') {
                    Some((u, p)) => (u.to_string(), p.to_string()),
                    None => (a.to_string(), "".to_string()),
                },
                None => ("".to_string(), "".to_string()),
            };

            let login_cmd = format!("A001 LOGIN {} {}\r\n", user, pass);
            if timeout(per, stream.write_all(login_cmd.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                drop(stream);
                return;
            }

            // read response lines until we see the tagged A001 response
            let ok = loop {
                let line = match read_line(&mut stream, per).await {
                    Some(l) => l,
                    None => break false,
                };
                // check if this line starts with the tag
                if line.starts_with("A001 ") {
                    break line.contains("OK");
                }
                // continue reading other untagged lines
            };

            if ok {
                let _ = timeout(per, stream.write_all(b"A002 LOGOUT\r\n")).await;
                p.result = true;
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
