use chrono::Local;
use clap::Parser;

mod ftp;
mod http;
mod https;
mod init;
mod ping;
mod tcp;
use init::PortSpec;
mod imap;
mod imaps;
mod pop3;
mod pop3s;
mod report;
mod smtp;
mod smtps;
mod ssh;
mod telnet;

/// PortcheckR: argument parser
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// host: hogehoge.mydns.jp or 210.197.74.200
    #[arg(short = 'H', long = "host")]
    host: String,

    /// time in seconds (1-30)
    #[arg(short = 'T', long = "time")]
    time: u64,

    /// port spec(s): port:proto:init (e.g. 21:FTP:1). Multiple values allowed.
    #[arg(short = 'P', long = "port", value_name = "PORTSPEC", num_args = 1..)]
    ports: Vec<PortSpec>,

    /// unit: BiG-NET, MyDNS, or other
    #[arg(short = 'U', long = "unit")]
    unit: String,

    /// auth in form userid:passwd for services (opt)
    #[arg(short = 'A', long = "auth")]
    auth: Option<String>,

    /// mail addr, if port NG. (opt)
    #[arg(short = 'M', long = "mail")]
    mail: Option<String>,

    /// mail from address (optional). If absent use "portcheck" (no domain)
    #[arg(short = 'F', long = "mail-from")]
    mail_from: Option<String>,

    /// mail server to use for sending (host or host:port). If absent use localhost:25
    #[arg(short = 'S', long = "mail-server")]
    mail_server: Option<String>,

    /// mail auth in form userid:passwd for SMTP-AUTH (optional)
    #[arg(short = 'X', long = "mail-auth")]
    mail_auth: Option<String>,
    /// when present, send mail even if no NG (no short option)
    #[arg(long = "mail-test")]
    mail_test: bool,
}

#[tokio::main]
async fn main() {
    // Pre-validate raw args for unknown options or '-?'
    init::prevalidate_args();

    let mut args = Args::parse();

    // Validate semantic constraints; on error print reason + usage and exit
    if let Err(reason) = init::validate_args(&args) {
        println!("NG: {}", reason);
        init::print_usage_and_exit();
    }

    // Build report string (header + rows) so it can be printed and reused (e.g. for mailing)
    let now = Local::now();
    let mut report = String::new();
    report.push_str(&format!("# {}:{}\n", args.unit, args.host));
    match args.mail {
        Some(ref m) => report.push_str(&format!("# MAIL: {}\n", m)),
        None => report.push_str("# MAIL: <none>\n"),
    }
    report.push_str(&format!("# DATE: {}\n", now.format("%Y/%m/%d %H:%M:%S")));
    report.push_str("[PORT] [SERVICE] [INIT] [RESULT] [JUDGE]\n");

    // Process pingable ports (port == 0 and proto ECHO/PING)
    for p in &mut args.ports {
        if p.port == 0 {
            let proto_up = p.proto.to_uppercase();
            if proto_up == "PING" || proto_up == "ECHO" {
                // delegate ping handling to src/ping.rs
                crate::ping::handle_ping(&args.host, args.time, p).await;
            }
        } else {
            // non-zero ports: dispatch by protocol
            let proto_up = p.proto.to_uppercase();
            if proto_up == "FTP" {
                // FTP-specific check (may perform login when init==1)
                crate::ftp::handle_ftp(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "SMTP" {
                crate::smtp::handle_smtp(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "SMTPS" {
                crate::smtps::handle_smtps(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "POP3" {
                crate::pop3::handle_pop3(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "IMAP" || proto_up == "IMAP4" {
                crate::imap::handle_imap(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "POP3S" {
                crate::pop3s::handle_pop3s(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "IMAPS" || proto_up == "IMAP4S" {
                crate::imaps::handle_imaps(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "SSH" {
                crate::ssh::handle_ssh(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "TELNET" {
                crate::telnet::handle_telnet(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "HTTP" || proto_up == "WWW" {
                crate::http::handle_http(&args.host, args.time, p, args.auth.as_deref()).await;
            } else if proto_up == "HTTPS" {
                crate::https::handle_https(&args.host, args.time, p, args.auth.as_deref()).await;
            } else {
                // fallback: basic TCP connect check
                crate::tcp::handle_tcp(&args.host, args.time, p).await;
            }
        }
    }

    for p in &args.ports {
        // Map init and measured result and judge text per user's desired presentation
        let init_txt = if p.init { "OPEN" } else { "CLOSE" };
        // measured state: if p.result == true then measured == init, else measured == !init
        let measured = if p.result { p.init } else { !p.init };
        let result_txt = if measured { "OPEN" } else { "CLOSE" };
        let service = p.proto.as_str();
        let judge = if p.result { "OK" } else { "NG!?" };

        // Append formatted row to report
        report.push_str(&format!(
            " {:<5}  {:<7}   {:<5}  {:<5}    {}\n",
            p.port, service, init_txt, result_txt, judge
        ));
    }

    // Print the assembled report once (this is what can be mailed later)
    println!("{}", report);

    // Decide whether NG present and whether to send mail. If --mail-test is set, send regardless of NG.
    let ng_present = args.ports.iter().any(|p| !p.result);

    if let Some(m) = args.mail.as_deref() && (ng_present || args.mail_test) {
        // determine from, server, auth
        let from = args.mail_from.as_deref().unwrap_or("portcheck");
        let server = args.mail_server.as_deref();
        let auth = args.mail_auth.as_deref();
        let subject = format!("WARN! {}:{}", args.unit, args.host);
        match report::send_report(server, from, m, auth, &subject, &report, args.time).await {
            Ok(()) => eprintln!("report sent to {}", m),
            Err(e) => eprintln!("failed to send report: {}", e),
        }
    }

    // Exit non-zero only when there was an actual NG
    if ng_present {
        eprintln!("One or more ports reported NG");
        std::process::exit(1);
    }
}
