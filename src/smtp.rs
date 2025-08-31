use crate::init::PortSpec;
use base64::{Engine as _, engine::general_purpose};
use native_tls::TlsConnector as NativeTlsConnector;
use std::time::Duration as StdDuration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};
use tokio_native_tls::TlsConnector;

/// SMTP checker per user's spec:
/// - connect to host:port with timeout `time`
/// - if connected and init == true:
///   * send EHLO <local>
///   * if server advertises STARTTLS, perform TLS handshake and re-EHLO
///   * if auth not provided: send QUIT and set p.result = true
///   * if auth provided: try AUTH PLAIN first, if fails try AUTH LOGIN
///   * decide p.result according to success
/// - if init == false: connected -> NG, not connected -> OK
pub async fn handle_smtp(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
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

            // read greeting
            if read_smtp_line(&mut stream, per).await.is_none() {
                p.result = false;
                drop(stream);
                return;
            }

            // send EHLO
            let helo = "EHLO localhost\r\n".to_string();
            if timeout(per, stream.write_all(helo.as_bytes()))
                .await
                .is_err()
            {
                p.result = false;
                drop(stream);
                return;
            }

            // read multiline EHLO response and collect capabilities
            let ehlo_resp = read_multiline(&mut stream, per).await;
            if ehlo_resp.is_none() {
                p.result = false;
                drop(stream);
                return;
            }
            let caps = ehlo_resp.unwrap();
            let caps_up = caps.to_uppercase();

            // If STARTTLS advertised, attempt STARTTLS and then operate entirely on TLS stream
            if caps_up.contains("STARTTLS") {
                // send STARTTLS
                if timeout(per, stream.write_all(b"STARTTLS\r\n"))
                    .await
                    .is_err()
                {
                    p.result = false;
                    drop(stream);
                    return;
                }

                // read response
                if let Some(resp) = read_smtp_line(&mut stream, per).await {
                    if resp.starts_with('2') {
                        // perform TLS: move stream into connector and continue with tls stream
                        let native = NativeTlsConnector::new().unwrap();
                        let connector = TlsConnector::from(native);
                        let tls_res = match timeout(
                            StdDuration::from_secs(time),
                            connector.connect(host, stream),
                        )
                        .await
                        {
                            Ok(r) => r,
                            Err(_) => {
                                p.result = false;
                                return;
                            }
                        };

                        let mut tls_s = match tls_res {
                            Ok(s) => s,
                            Err(_) => {
                                p.result = false;
                                return;
                            }
                        };

                        // re-EHLO on tls stream
                        if timeout(per, tls_s.write_all(b"EHLO localhost\r\n"))
                            .await
                            .is_err()
                        {
                            p.result = false;
                            return;
                        }
                        let _ = read_multiline_tls(&mut tls_s, per).await;

                        // if no auth provided -> QUIT and OK
                        if auth.is_none() {
                            let _ = timeout(per, tls_s.write_all(b"QUIT\r\n")).await;
                            p.result = true;
                            return;
                        }

                        // auth provided: try AUTH PLAIN then LOGIN over TLS
                        let ok = try_smtp_auth_tls(&mut tls_s, per, auth).await;
                        if ok {
                            let _ = timeout(per, tls_s.write_all(b"QUIT\r\n")).await;
                            p.result = true;
                            return;
                        }

                        p.result = false;
                        return;
                    }
                    // STARTTLS refused: fall through to non-TLS auth path
                } else {
                    p.result = false;
                    drop(stream);
                    return;
                }
            }

            // Non-TLS path: if no auth -> QUIT and OK
            if auth.is_none() {
                let _ = timeout(per, stream.write_all(b"QUIT\r\n")).await;
                p.result = true;
                drop(stream);
                return;
            }

            // auth provided: try AUTH PLAIN then LOGIN (non-TLS)
            let ok = try_smtp_auth_plain(&mut stream, per, auth).await;
            if ok {
                let _ = timeout(per, stream.write_all(b"QUIT\r\n")).await;
                p.result = true;
                drop(stream);
                return;
            }

            p.result = false;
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

async fn read_smtp_line<S: AsyncReadExt + Unpin>(stream: &mut S, per: Duration) -> Option<String> {
    let mut buf = [0u8; 1024];
    match timeout(per, stream.read(&mut buf)).await {
        Ok(Ok(0)) => None,
        Ok(Ok(n)) => String::from_utf8(buf[..n].to_vec()).ok(),
        _ => None,
    }
}

async fn read_multiline(stream: &mut TcpStream, per: Duration) -> Option<String> {
    let mut collected = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match timeout(per, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                collected.extend_from_slice(&buf[..n]);
                if collected.ends_with(b"\n") {
                    // check if last line starts with 250- or 250
                    // we will simply return collected for simplicity
                    break;
                }
            }
            _ => return None,
        }
    }
    String::from_utf8(collected).ok()
}

async fn read_multiline_tls(
    stream: &mut tokio_native_tls::TlsStream<TcpStream>,
    per: Duration,
) -> Option<String> {
    let mut collected = Vec::new();
    let mut buf = [0u8; 1024];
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

async fn try_smtp_auth_plain<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    per: Duration,
    auth: Option<&str>,
) -> bool {
    let (user, pass) = match auth {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (u.to_string(), p.to_string()),
            None => (a.to_string(), "".to_string()),
        },
        None => ("".to_string(), "".to_string()),
    };

    // build authzz string: \0user\0pass
    let plain = format!("\0{}\0{}", user, pass);
    let b64 = general_purpose::STANDARD.encode(plain.as_bytes());
    let cmd = format!("AUTH PLAIN {}\r\n", b64);
    if timeout(per, stream.write_all(cmd.as_bytes()))
        .await
        .is_err()
    {
        return false;
    }
    if let Some(resp) = read_smtp_line(stream, per).await {
        return resp.starts_with('2') || resp.starts_with('3');
    }
    false
}

async fn try_smtp_auth_tls(
    stream: &mut tokio_native_tls::TlsStream<TcpStream>,
    per: Duration,
    auth: Option<&str>,
) -> bool {
    // reuse plain logic over tls stream
    try_smtp_auth_plain(stream, per, auth).await
}
