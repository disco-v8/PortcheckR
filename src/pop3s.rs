use crate::init::PortSpec;
use native_tls::TlsConnector as NativeTlsConnector;
use std::time::Duration as StdDuration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};
use tokio_native_tls::TlsConnector;

pub async fn handle_pop3s(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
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

            // helper to read a single CRLF-terminated line over TLS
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

            // read greeting
            if read_line_tls(&mut tls_s, per).await.is_none() {
                p.result = false;
                return;
            }

            // if no auth provided -> QUIT and OK
            if auth.is_none() {
                let _ = timeout(per, tls_s.write_all(b"QUIT\r\n")).await;
                p.result = true;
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
            if timeout(per, tls_s.write_all(user_cmd.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                return;
            }

            let _ = read_line_tls(&mut tls_s, per).await;

            let pass_cmd = format!("PASS {}\r\n", pass);
            if timeout(per, tls_s.write_all(pass_cmd.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                return;
            }

            let pass_resp = read_line_tls(&mut tls_s, per).await;
            let login_ok = pass_resp
                .as_deref()
                .map(|s| s.starts_with("+OK"))
                .unwrap_or(false);

            if login_ok {
                let _ = timeout(per, tls_s.write_all(b"QUIT\r\n")).await;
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
