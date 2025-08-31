use crate::init;
use crate::init::PortSpec;
use std::io::ErrorKind;
use std::net::ToSocketAddrs;
use surge_ping::{SurgeError, ping};
use tokio::time::{Duration, sleep, timeout};

pub async fn handle_ping(host: &str, time: u64, p: &mut PortSpec) {
    let proto_up = p.proto.to_uppercase();
    if proto_up != "PING" && proto_up != "ECHO" {
        return;
    }

    // number of pings: init 0 -> 1, init 1 -> 3
    let count = if p.init { 3 } else { 1 };
    // per-ping timeout
    let per = Duration::from_secs(time);

    // resolve host to IP
    let target = match (host, 0).to_socket_addrs() {
        Ok(mut it) => match it.next() {
            Some(sa) => sa.ip(),
            None => {
                println!("could not resolve host: {}", host);
                p.result = false;
                return;
            }
        },
        Err(_) => {
            println!("could not resolve host: {}", host);
            p.result = false;
            return;
        }
    };

    let mut got_reply = false;
    let payload = [0u8; 8];
    for _ in 0..count {
        let fut = ping(target, &payload);
        match timeout(per, fut).await {
            Ok(Ok((_reply, _dur))) => {
                got_reply = true;
                if !p.init {
                    p.result = false;
                    break;
                }
                if p.init {
                    p.result = true;
                    break;
                }
            }
            Ok(Err(err)) => {
                if let SurgeError::IOError(io_err) = err
                    && io_err.kind() == ErrorKind::PermissionDenied
                {
                    eprintln!(
                        r#"ICMP ping needs raw-socket permission (CAP_NET_RAW) or root.
    If you want to run as a non-root user, grant the capability to the binary:
        sudo setcap cap_net_raw+ep ./target/release/portcheck
    Or run with sufficient privileges (sudo) or add --cap-add=NET_RAW in Docker."#,
                    );
                    init::print_usage_and_exit();
                }
                // treat as no reply for this attempt
            }
            Err(_) => {
                // timeout
            }
        }
        sleep(Duration::from_millis(100)).await;
    }

    if p.init && !got_reply {
        p.result = false;
    }
}
