use crate::init::PortSpec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

/// FTP login checker:
/// - Attempts TCP connect to host:port within `time` seconds.
/// - If connected and p.init == true, attempts a simple FTP login sequence:
///     * read server greeting
///     * send USER <userid>\r\n ("anonymous" if no auth provided)
///     * read response
///     * send PASS <passwd>\r\n ("anonymous@" or provided passwd)
///     * read response and decide if login succeeded (2xx or 3xx welcome)
/// - Sets p.result according to init semantics:
///     * init == true: login success -> p.result = true, otherwise false
///     * init == false: if connection succeeds -> p.result = false (unexpected open), otherwise true
pub async fn handle_ftp(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
    let per = Duration::from_secs(time);

    // Attempt TCP connect with timeout
    let addr = (host, p.port);
    let conn = timeout(per, TcpStream::connect(addr)).await;

    match conn {
        Ok(Ok(mut stream)) => {
            // Connected
            if !p.init {
                // expected closed but connected -> NG
                p.result = false;
                // close socket and return
                drop(stream);
                return;
            }

            // p.init == true: expected open -> if no auth provided, send QUIT and treat as OK
            if auth.is_none() {
                let _ = timeout(per, stream.write_all(b"QUIT\r\n")).await;
                p.result = true;
                drop(stream);
                return;
            }

            // auth provided: attempt FTP login with supplied credentials
            let (user, pass) = match auth {
                Some(a) => match a.split_once(':') {
                    Some((u, pss)) => (u.to_string(), pss.to_string()),
                    None => (a.to_string(), "".to_string()),
                },
                None => ("".to_string(), "".to_string()), // unreachable due to check above
            };

            // set small read buffer and timeouts for the handshake
            let mut buf = vec![0u8; 1024];

            // helper to read a single reply line with timeout
            async fn read_reply(
                stream: &mut TcpStream,
                buf: &mut [u8],
                per: Duration,
            ) -> Option<String> {
                // read until newline or timeout
                let mut collected = Vec::new();
                loop {
                    match timeout(per, stream.read(buf)).await {
                        Ok(Ok(0)) => break, // EOF
                        Ok(Ok(n)) => {
                            collected.extend_from_slice(&buf[..n]);
                            if collected.ends_with(b"\n") {
                                break;
                            }
                            // continue reading
                        }
                        _ => return None, // timeout or error
                    }
                }
                String::from_utf8(collected).ok()
            }

            // read greeting
            let greeting = read_reply(&mut stream, &mut buf, per).await;
            if greeting.is_none() {
                p.result = false;
                drop(stream);
                return;
            }

            // send USER
            let user_cmd = format!("USER {}\r\n", user);
            if timeout(per, stream.write_all(user_cmd.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                drop(stream);
                return;
            }

            // read user response
            let _ = read_reply(&mut stream, &mut buf, per).await;

            // send PASS
            let pass_cmd = format!("PASS {}\r\n", pass);
            if timeout(per, stream.write_all(pass_cmd.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                let _ = stream.shutdown().await;
                return;
            }

            // read final response
            let final_r = read_reply(&mut stream, &mut buf, per).await;
            let login_ok = if let Some(resp) = final_r {
                // FTP success responses start with 2xx (e.g., 230) or 3xx for password needed etc.
                resp.lines()
                    .next()
                    .map(|line| line.starts_with('2') || line.starts_with('3'))
                    .unwrap_or(false)
            } else {
                false
            };

            p.result = login_ok;

            drop(stream);
        }
        Ok(Err(_e)) => {
            // connection refused or immediate error
            if p.init {
                // expected open but couldn't connect -> NG
                p.result = false;
            } else {
                // expected closed and couldn't connect -> OK
                p.result = true;
            }
        }
        Err(_) => {
            // timeout
            p.result = !p.init;
        }
    }
}
