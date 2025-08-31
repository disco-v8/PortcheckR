use crate::init::PortSpec;
use native_tls::TlsConnector as NativeTlsConnector;
use std::time::Duration as StdDuration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};
use tokio_native_tls::TlsConnector;

/// IMAPS checker (implicit TLS on connect)
/// - connect TCP then TLS handshake
/// - if connected and p.init == false -> NG
/// - if p.init == true and no auth -> send LOGOUT and OK
/// - if p.init == true and auth provided -> send tagged LOGIN and check tagged OK, then LOGOUT
pub async fn handle_imaps(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
    let per = Duration::from_secs(time);
    let addr = (host, p.port);

    let conn = timeout(per, TcpStream::connect(addr)).await;

    match conn {
        Ok(Ok(stream)) => {
            if !p.init {
                p.result = false;
                drop(stream);
                return;
            }

            // perform TLS immediately (implicit TLS)
            let native = match NativeTlsConnector::new() {
                Ok(n) => n,
                Err(_) => {
                    p.result = false;
                    return;
                }
            };
            let connector = TlsConnector::from(native);

            let mut tls_s = match timeout(
                StdDuration::from_secs(time),
                connector.connect(host, stream),
            )
            .await
            {
                Ok(r) => match r {
                    Ok(s) => s,
                    Err(_) => {
                        p.result = false;
                        return;
                    }
                },
                Err(_) => {
                    p.result = false;
                    return;
                }
            };

            async fn read_line_tls(
                stream: &mut tokio_native_tls::TlsStream<TcpStream>,
                per: Duration,
            ) -> Option<String> {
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
            if read_line_tls(&mut tls_s, per).await.is_none() {
                p.result = false;
                return;
            }

            // if no auth -> send LOGOUT and OK
            if auth.is_none() {
                let _ = timeout(per, tls_s.write_all(b"A002 LOGOUT\r\n")).await;
                p.result = true;
                return;
            }

            // auth provided: LOGIN
            let (user, pass) = match auth {
                Some(a) => match a.split_once(':') {
                    Some((u, p)) => (u.to_string(), p.to_string()),
                    None => (a.to_string(), "".to_string()),
                },
                None => ("".to_string(), "".to_string()),
            };

            let login_cmd = format!("A001 LOGIN {} {}\r\n", user, pass);
            if timeout(per, tls_s.write_all(login_cmd.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                return;
            }

            // read lines until tagged A001
            let ok = loop {
                let line = match read_line_tls(&mut tls_s, per).await {
                    Some(l) => l,
                    None => break false,
                };
                if line.starts_with("A001 ") {
                    break line.contains("OK");
                }
            };

            if ok {
                let _ = timeout(per, tls_s.write_all(b"A002 LOGOUT\r\n")).await;
                p.result = true;
            } else {
                p.result = false;
            }
        }
        Ok(Err(_)) => {
            p.result = !p.init;
        }
        Err(_) => {
            p.result = !p.init;
        }
    }
}
