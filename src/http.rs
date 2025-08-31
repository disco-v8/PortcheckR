use crate::init::PortSpec;
use base64::{Engine as _, engine::general_purpose};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

/// Simple HTTP HEAD checker:
/// - connect to host:port with timeout `time`
/// - send HEAD / HTTP/1.0 with Host header
/// - if auth provided (userid:passwd) add Basic Authorization header
/// - read status line and treat status < 400 as success
pub async fn handle_http(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
    let per = Duration::from_secs(time);

    let conn = timeout(per, TcpStream::connect((host, p.port))).await;

    match conn {
        Ok(Ok(mut stream)) => {
            if !p.init {
                p.result = false;
                drop(stream);
                return;
            }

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

            if timeout(per, stream.write_all(req.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                drop(stream);
                return;
            }

            // read first chunk and parse status line
            let mut buf = [0u8; 1024];
            let n = match timeout(per, stream.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    p.result = false;
                    drop(stream);
                    return;
                }
                Ok(Ok(n)) => n,
                _ => {
                    p.result = false;
                    drop(stream);
                    return;
                }
            };

            let s = String::from_utf8_lossy(&buf[..n]);
            // parse status line "HTTP/1.1 200 OK"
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

            // Requirement: if no auth provided, successful TCP connect + HEAD => OK
            // If auth is present, use status code to determine whether login succeeded
            p.result = if auth.is_some() { ok } else { true };

            drop(stream);
        }
        Ok(Err(_)) => {
            // immediate connection error
            p.result = !p.init;
        }
        Err(_) => {
            // timeout
            p.result = !p.init;
        }
    }
}
