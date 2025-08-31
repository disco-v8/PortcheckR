use crate::init::PortSpec;
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

/// Attempt a TCP connect to host:port with per-attempt timeout `time` seconds.
/// Set `p.result` according to init semantics:
/// - init == false (0 = CLOSE expected): cannot connect -> OK (true), can connect -> NG (false)
/// - init == true  (1 = OPEN expected): can connect -> OK (true), cannot connect or timeout -> NG (false)
pub async fn handle_tcp(host: &str, time: u64, p: &mut PortSpec) {
    // build address (host, port) and attempt connect with timeout
    let per = Duration::from_secs(time);

    let conn = timeout(per, TcpStream::connect((host, p.port))).await;

    match conn {
        Ok(Ok(stream)) => {
            // connected
            // drop/close the stream
            drop(stream);
            if p.init {
                // expected open, success -> OK
                p.result = true;
            } else {
                // expected closed, but connected -> NG
                p.result = false;
            }
        }
        Ok(Err(_e)) => {
            // immediate connection error (refused, unreachable etc.)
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
            if p.init {
                // expected open, timeout -> NG
                p.result = false;
            } else {
                // expected closed, timeout -> OK
                p.result = true;
            }
        }
    }
}
