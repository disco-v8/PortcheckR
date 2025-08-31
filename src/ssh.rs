use crate::init::PortSpec;
use ssh2::Session;
use std::net::{TcpStream as StdTcpStream, ToSocketAddrs};
use std::time::Duration as StdDuration;

/// SSH check:
/// - connect to host:port with timeout `time` (uses std TcpStream for blocking connect)
/// - establish ssh2::Session over the socket
/// - if init == false: connected -> NG, not connected -> OK
/// - if init == true:
///   * if no auth provided -> set OK (per user's request: QUIT semantics don't apply to SSH, we close)
///   * if auth provided userid:passwd -> try password auth; success -> OK, failure -> NG
pub async fn handle_ssh(host: &str, time: u64, p: &mut PortSpec, auth: Option<&str>) {
    // We'll perform blocking connect with a small timeout using std::net::TcpStream
    let timeout = StdDuration::from_secs(time);

    // resolve host:port to SocketAddr(s)
    let mut addrs_iter = match (host, p.port).to_socket_addrs() {
        Ok(it) => it,
        Err(_) => {
            p.result = !p.init;
            return;
        }
    };

    // attempt to connect to first resolved address with timeout
    let sock_addr = match addrs_iter.next() {
        Some(a) => a,
        None => {
            p.result = !p.init;
            return;
        }
    };

    match StdTcpStream::connect_timeout(&sock_addr, timeout) {
        Ok(sock) => {
            // set read/write timeouts
            let _ = sock.set_read_timeout(Some(timeout));
            let _ = sock.set_write_timeout(Some(timeout));

            if !p.init {
                p.result = false;
                return;
            }

            // start SSH session over the connected socket
            let mut sess = Session::new().unwrap();
            sess.set_tcp_stream(sock);
            if sess.handshake().is_err() {
                p.result = false;
                return;
            }

            if auth.is_none() {
                // no auth: per user's instruction treat as OK
                p.result = true;
                return;
            }

            // parse auth
            let (user, pass) = match auth.unwrap().split_once(':') {
                Some((u, p)) => (u, p),
                None => (auth.unwrap(), ""),
            };

            match sess.userauth_password(user, pass) {
                Ok(()) => {
                    p.result = sess.authenticated();
                }
                Err(_) => {
                    p.result = false;
                }
            }
        }
        Err(_) => {
            p.result = !p.init;
        }
    }
}
