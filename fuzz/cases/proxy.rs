//! The bytes a sandboxed child sends to the egress proxy, without sockets.
//! The including crate root imports `kekkai::AllowHost` for `request.rs`.

use std::io::{self, Read};

use crate::AllowHost;

#[path = "../../crates/kekkai/src/proxy/request.rs"]
mod request;
use request::{Request, read_request};

/// Returns at most `size` bytes per read, as a peer that splits its writes.
struct Chunks<'a> {
    data: &'a [u8],
    size: usize,
}

impl Read for Chunks<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.size.min(buf.len());
        self.data.read(&mut buf[..n])
    }
}

/// The allowlist in `check`, written out again so that the check does not rely
/// on the matcher it tests. Short names let a short run find allowed targets.
fn expected(host: &str, port: u16) -> bool {
    match host.to_ascii_lowercase().as_str() {
        "a" => port == 443,
        "::1" => port == 8080,
        "b" => port != 0,
        _ => false,
    }
}

/// The first byte is the read size. The rest is sent twice: as the whole
/// request, and as the target of a well-formed CONNECT so that short runs
/// reach the target parser.
pub fn run(data: &[u8]) {
    let Some((&size, data)) = data.split_first() else {
        return;
    };
    let size = usize::from(size).max(1);
    check(data, size);
    check(&[b"CONNECT ", data, b"\r\n\r\n"].concat(), size);
}

fn check(data: &[u8], size: usize) {
    let allow =
        [("a", Some(443)), ("::1", Some(8080)), ("b", None)].map(|(host, port)| AllowHost {
            host: host.into(),
            port,
        });
    match read_request(&mut Chunks { data, size }, &allow) {
        Request::Allowed { host, port } => {
            assert!(expected(&host, port), "allowed a target off the allowlist");
        }
        Request::Denied { host, port } => {
            assert!(!expected(&host, port), "denied a target on the allowlist");
        }
        Request::Malformed => {}
    }
}
