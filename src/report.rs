use base64::{Engine as _, engine::general_purpose};
use chrono::Utc;
use native_tls::TlsConnector as NativeTlsConnector;
use std::net::ToSocketAddrs;
use std::time::Duration as StdDuration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};
use tokio_native_tls::TlsConnector;

async fn read_line<S: AsyncReadExt + Unpin>(stream: &mut S, per: Duration) -> Option<String> {
    let mut buf = [0u8; 1024];
    match timeout(per, stream.read(&mut buf)).await {
        Ok(Ok(0)) => None,
        Ok(Ok(n)) => String::from_utf8(buf[..n].to_vec()).ok(),
        _ => None,
    }
}

/// Send report body as email to `to` using server/from/auth.
/// server: Option<&str> - host or host:port (if None use localhost:25)
/// from: e.g. "portcheck" or "portcheck@domain"
/// auth: Option<"user:pass"> for SMTP-AUTH
pub async fn send_report(
    server: Option<&str>,
    from: &str,
    to: &str,
    auth: Option<&str>,
    subject: &str,
    body: &str,
    timeout_secs: u64,
) -> Result<(), String> {
    let serv = server.unwrap_or("localhost:25");

    // Resolve server to socket addr
    let addr_iter = match serv.to_socket_addrs() {
        Ok(it) => it,
        Err(e) => return Err(format!("failed to resolve mail server {}: {}", serv, e)),
    };
    let addr = match addr_iter.into_iter().next() {
        Some(a) => a,
        None => return Err(format!("no socket addresses for {}", serv)),
    };

    let per = Duration::from_secs(timeout_secs);
    let date_hdr = Utc::now().to_rfc2822();
    let x_mailer = format!(
        "Portcheck/{} (T.Kabu/BiG-NET/MyDNS.JP)",
        env!("CARGO_PKG_VERSION")
    );

    // If server port is 465 -> implicit TLS
    let use_implicit_tls = addr.port() == 465;

    // Connect TCP
    let conn = timeout(per, TcpStream::connect(addr)).await;
    let mut stream = match conn {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("tcp connect error: {}", e)),
        Err(_) => return Err("tcp connect timeout".to_string()),
    };

    // If implicit TLS, perform TLS handshake now
    if use_implicit_tls {
        let native = NativeTlsConnector::new().map_err(|e| format!("tls init error: {}", e))?;
        let connector = TlsConnector::from(native);
        let tls_res = match timeout(
            StdDuration::from_secs(timeout_secs),
            connector.connect(serv.split(':').next().unwrap(), stream),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => return Err("tls connect timeout".to_string()),
        };
        let mut tls_s = match tls_res {
            Ok(s) => s,
            Err(e) => return Err(format!("tls handshake error: {}", e)),
        };

        // read greeting
        if read_line(&mut tls_s, per).await.is_none() {
            return Err("no greeting from smtps server".to_string());
        }

        if timeout(per, tls_s.write_all(b"EHLO localhost\r\n"))
            .await
            .is_err()
        {
            return Err("write EHLO failed".to_string());
        }
        let _ = read_line(&mut tls_s, per).await;

        // AUTH if provided
        if let Some(a) = auth
            && !try_smtp_auth_tls(&mut tls_s, per, Some(a)).await
        {
            return Err("smtp auth failed".to_string());
        }

        // MAIL FROM
        let mail_from_cmd = format!("MAIL FROM:<{}>\r\n", from);
        if timeout(per, tls_s.write_all(mail_from_cmd.as_bytes()))
            .await
            .is_err()
        {
            return Err("MAIL FROM failed".to_string());
        }
        let _ = read_line(&mut tls_s, per).await;

        // RCPT TO
        let rcpt_cmd = format!("RCPT TO:<{}>\r\n", to);
        if timeout(per, tls_s.write_all(rcpt_cmd.as_bytes()))
            .await
            .is_err()
        {
            return Err("RCPT TO failed".to_string());
        }
        let _ = read_line(&mut tls_s, per).await;

        // DATA
        if timeout(per, tls_s.write_all(b"DATA\r\n")).await.is_err() {
            return Err("DATA cmd failed".to_string());
        }
        let _ = read_line(&mut tls_s, per).await;

        let data = format!(
            "Date: {}\r\nFrom: {}\r\nTo: {}\r\nSubject: {}\r\nX-Priority: 1\r\nX-MSMail-Priority: High\r\nX-Mailer: {}\r\n\r\n{}\r\n.\r\n",
            date_hdr, from, to, subject, x_mailer, body
        );
        if timeout(per, tls_s.write_all(data.as_bytes()))
            .await
            .is_err()
        {
            return Err("send data failed".to_string());
        }
        let _ = read_line(&mut tls_s, per).await;

        // QUIT
        let _ = timeout(per, tls_s.write_all(b"QUIT\r\n")).await;

        return Ok(());
    }

    // Non-implicit TLS path: plain connection
    // read greeting
    if read_line(&mut stream, per).await.is_none() {
        return Err("no greeting from smtp server".to_string());
    }

    // EHLO
    if timeout(per, stream.write_all(b"EHLO localhost\r\n"))
        .await
        .is_err()
    {
        return Err("EHLO write failed".to_string());
    }
    let caps = read_line(&mut stream, per).await.unwrap_or_default();
    let caps_up = caps.to_uppercase();

    // If STARTTLS offered, try STARTTLS
    if caps_up.contains("STARTTLS") {
        if timeout(per, stream.write_all(b"STARTTLS\r\n"))
            .await
            .is_err()
        {
            return Err("STARTTLS write failed".to_string());
        }
        if let Some(resp) = read_line(&mut stream, per).await
            && resp.starts_with('2')
        {
            // upgrade to TLS
            let native = NativeTlsConnector::new().map_err(|e| format!("tls init error: {}", e))?;
            let connector = TlsConnector::from(native);
            let tls_res = match timeout(
                StdDuration::from_secs(timeout_secs),
                connector.connect(serv.split(':').next().unwrap(), stream),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => return Err("tls connect timeout".to_string()),
            };
            let mut tls_s = match tls_res {
                Ok(s) => s,
                Err(e) => return Err(format!("tls handshake error: {}", e)),
            };

            // re-EHLO
            if timeout(per, tls_s.write_all(b"EHLO localhost\r\n"))
                .await
                .is_err()
            {
                return Err("EHLO after STARTTLS failed".to_string());
            }
            let _ = read_line(&mut tls_s, per).await;

            // AUTH if provided
            if let Some(a) = auth
                && !try_smtp_auth_tls(&mut tls_s, per, Some(a)).await
            {
                return Err("smtp auth failed".to_string());
            }

            // MAIL FROM
            let mail_from_cmd = format!("MAIL FROM:<{}>\r\n", from);
            if timeout(per, tls_s.write_all(mail_from_cmd.as_bytes()))
                .await
                .is_err()
            {
                return Err("MAIL FROM failed".to_string());
            }
            let _ = read_line(&mut tls_s, per).await;

            // RCPT TO
            let rcpt_cmd = format!("RCPT TO:<{}>\r\n", to);
            if timeout(per, tls_s.write_all(rcpt_cmd.as_bytes()))
                .await
                .is_err()
            {
                return Err("RCPT TO failed".to_string());
            }
            let _ = read_line(&mut tls_s, per).await;

            // DATA
            if timeout(per, tls_s.write_all(b"DATA\r\n")).await.is_err() {
                return Err("DATA cmd failed".to_string());
            }
            let _ = read_line(&mut tls_s, per).await;

            let data = format!(
                "Date: {}\r\nFrom: {}\r\nTo: {}\r\nSubject: {}\r\nX-Priority: 1\r\nX-MSMail-Priority: High\r\nX-Mailer: {}\r\n\r\n{}\r\n.\r\n",
                date_hdr, from, to, subject, x_mailer, body
            );
            if timeout(per, tls_s.write_all(data.as_bytes()))
                .await
                .is_err()
            {
                return Err("send data failed".to_string());
            }
            let _ = read_line(&mut tls_s, per).await;

            let _ = timeout(per, tls_s.write_all(b"QUIT\r\n")).await;

            return Ok(());
        }
    }

    // Non-TLS path continue on plain stream
    // If auth provided -> try AUTH PLAIN
    if let Some(a) = auth
        && !try_smtp_auth_plain(&mut stream, per, Some(a)).await
    {
        return Err("smtp auth failed".to_string());
    }

    // MAIL FROM
    let mail_from_cmd = format!("MAIL FROM:<{}>\r\n", from);
    if timeout(per, stream.write_all(mail_from_cmd.as_bytes()))
        .await
        .is_err()
    {
        return Err("MAIL FROM failed".to_string());
    }
    let _ = read_line(&mut stream, per).await;

    // RCPT TO
    let rcpt_cmd = format!("RCPT TO:<{}>\r\n", to);
    if timeout(per, stream.write_all(rcpt_cmd.as_bytes()))
        .await
        .is_err()
    {
        return Err("RCPT TO failed".to_string());
    }
    let _ = read_line(&mut stream, per).await;

    // DATA
    if timeout(per, stream.write_all(b"DATA\r\n")).await.is_err() {
        return Err("DATA cmd failed".to_string());
    }
    let _ = read_line(&mut stream, per).await;

    let data = format!(
        "Date: {}\r\nFrom: {}\r\nTo: {}\r\nSubject: {}\r\nX-Priority: 1\r\nX-MSMail-Priority: High\r\nX-Mailer: {}\r\n\r\n{}\r\n.\r\n",
        date_hdr, from, to, subject, x_mailer, body
    );
    if timeout(per, stream.write_all(data.as_bytes()))
        .await
        .is_err()
    {
        return Err("send data failed".to_string());
    }
    let _ = read_line(&mut stream, per).await;

    let _ = timeout(per, stream.write_all(b"QUIT\r\n")).await;

    Ok(())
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

    let plain = format!("\0{}\0{}", user, pass);
    let b64 = general_purpose::STANDARD.encode(plain.as_bytes());
    let cmd = format!("AUTH PLAIN {}\r\n", b64);
    if timeout(per, stream.write_all(cmd.as_bytes()))
        .await
        .is_err()
    {
        return false;
    }
    if let Some(resp) = read_line(stream, per).await {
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
