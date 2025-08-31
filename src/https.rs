use crate::init::PortSpec;
use base64::{Engine as _, engine::general_purpose};
use native_tls::TlsConnector as NativeTlsConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};
use tokio_native_tls::TlsConnector;

pub async fn handle_https(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
    let per = Duration::from_secs(time);

    let conn = timeout(per, TcpStream::connect((host, p.port))).await;

    match conn {
        Ok(Ok(stream)) => {
            if !p.init {
                p.result = false;
                drop(stream);
                return;
            }

            // wrap with TLS
            let native = match NativeTlsConnector::builder().build() {
                Ok(n) => n,
                Err(_) => {
                    p.result = false;
                    return;
                }
            };
            let tls_connector = TlsConnector::from(native);

            let mut tls_stream = match timeout(per, tls_connector.connect(host, stream)).await {
                Ok(Ok(s)) => s,
                _ => {
                    p.result = false;
                    return;
                }
            };

            // build HEAD request
            let mut req = String::new();
            req.push_str("HEAD / HTTP/1.0\r\n");
            req.push_str(&format!("Host: {}\r\n", host));
            if let Some(a) = auth
                && let Some((u, pass)) = a.split_once(':')
            {
                let cred = format!("{}:{}", u, pass);
                let b64 = general_purpose::STANDARD.encode(cred.as_bytes());
                req.push_str(&format!("Authorization: Basic {}\r\n", b64));
            }
            req.push_str("Connection: close\r\n\r\n");

            // send HEAD; if write fails it's NG
            if timeout(per, tls_stream.write_all(req.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                drop(tls_stream);
                return;
            }

            // If no auth requested, successful write => OK per requirement
            if auth.is_none() {
                p.result = true;
                drop(tls_stream);
                return;
            }

            // auth present: read headers fully (until CRLFCRLF) or timeout, then parse status
            let mut collected = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match timeout(per, tls_stream.read(&mut buf)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        collected.extend_from_slice(&buf[..n]);
                        if collected.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                        // continue reading until CRLFCRLF or timeout
                    }
                    _ => {
                        p.result = false;
                        drop(tls_stream);
                        return;
                    }
                }
            }

            let s = String::from_utf8_lossy(&collected);
            let status = s.lines().next().and_then(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    parts[1].parse::<u16>().ok()
                } else {
                    None
                }
            });

            let ok = match status {
                Some(code) => code < 400,
                None => false,
            };

            p.result = ok;

            drop(tls_stream);
        }
        Ok(Err(_)) => {
            p.result = !p.init;
        }
        Err(_) => {
            p.result = !p.init;
        }
    }
}
