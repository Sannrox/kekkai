//! Parent-side HTTP CONNECT proxy on a unix socket in the scratch directory.
//! The child may only create `AF_UNIX` sockets; cooperating clients use the
//! injected `*_PROXY` variables. Denied CONNECT targets are recorded.

use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::{AllowHost, SandboxViolation, ViolationKind};

mod request;
use request::{Request, read_request};

pub(super) struct EgressProxy {
    pub(super) path: PathBuf,
    denials: Arc<Mutex<Vec<SandboxViolation>>>,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    wake: Mutex<Option<UnixListener>>,
}

impl std::fmt::Debug for EgressProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressProxy")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl EgressProxy {
    pub(super) fn start(path: PathBuf, allow: Vec<AllowHost>) -> io::Result<Arc<Self>> {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        let wake = listener.try_clone()?;
        let denials = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let allow = Arc::new(allow);
        let denials_thread = denials.clone();
        let stop_thread = stop.clone();
        let thread =
            thread::spawn(move || accept_loop(listener, allow, denials_thread, stop_thread));
        Ok(Arc::new(Self {
            path,
            denials,
            stop,
            thread: Mutex::new(Some(thread)),
            wake: Mutex::new(Some(wake)),
        }))
    }

    pub(super) fn violations(&self) -> Vec<SandboxViolation> {
        self.denials.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The socket path may already be gone (scratch cleanup unlinks it
        // while the listen fd is still in accept). Wake that fd directly.
        if let Ok(mut wake) = self.wake.lock()
            && let Some(listener) = wake.take()
        {
            // SAFETY: `listener` is a dup of the accept thread's listen fd.
            // SHUT_RDWR unblocks a blocking accept without a client connect.
            let _ = unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
        }
        let _ = UnixStream::connect(&self.path);
        if let Ok(mut thread) = self.thread.lock()
            && let Some(handle) = thread.take()
        {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn accept_loop(
    listener: UnixListener,
    allow: Arc<Vec<AllowHost>>,
    denials: Arc<Mutex<Vec<SandboxViolation>>>,
    stop: Arc<AtomicBool>,
) {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let allow = allow.clone();
                let denials = denials.clone();
                thread::spawn(move || handle_client(stream, &allow, &denials));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn handle_client(
    mut client: UnixStream,
    allow: &[AllowHost],
    denials: &Mutex<Vec<SandboxViolation>>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));
    let (host, port) = match read_request(&mut client, allow) {
        Request::Allowed { host, port } => (host, port),
        Request::Denied { host, port } => {
            record_denial(denials, &host, port);
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        Request::Malformed => {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };
    let upstream = match connect_upstream(&host, port) {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        }
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);
    splice(client, upstream);
}

fn connect_upstream(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut last = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses")))
}

fn record_denial(denials: &Mutex<Vec<SandboxViolation>>, host: &str, port: u16) {
    let detail = format!("{host}:{port}");
    let Ok(mut list) = denials.lock() else {
        return;
    };
    if let Some(existing) = list.iter_mut().find(|v| v.detail == detail) {
        existing.count = existing.count.saturating_add(1);
        return;
    }
    list.push(SandboxViolation {
        kind: ViolationKind::Network,
        detail,
        count: 1,
    });
}

fn splice(mut a: UnixStream, mut b: TcpStream) {
    let Ok(mut a2) = a.try_clone() else {
        return;
    };
    let Ok(mut b2) = b.try_clone() else {
        return;
    };
    let up = thread::spawn(move || {
        let _ = io::copy(&mut a, &mut b);
        let _ = b.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut b2, &mut a2);
    let _ = a2.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
}

#[cfg(test)]
mod tests {
    use super::request::{host_allowed, parse_target};
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parse_target_host_port_and_v6() {
        assert_eq!(
            parse_target("example.com:443"),
            Some(("example.com".into(), 443))
        );
        assert_eq!(parse_target("[::1]:80"), Some(("::1".into(), 80)));
        assert_eq!(parse_target("127.0.0.1:9"), Some(("127.0.0.1".into(), 9)));
        assert_eq!(parse_target("no-port"), None);
        assert_eq!(parse_target("example.com:0"), None);
    }

    #[test]
    fn allowlist_matches_host_and_optional_port() {
        let allow = vec![
            AllowHost {
                host: "Example.COM".into(),
                port: Some(443),
            },
            AllowHost {
                host: "127.0.0.1".into(),
                port: None,
            },
        ];
        assert!(host_allowed(&allow, "example.com", 443));
        assert!(!host_allowed(&allow, "example.com", 80));
        assert!(!host_allowed(&allow, "93.184.216.34", 443));
        assert!(host_allowed(&allow, "127.0.0.1", 9));
        assert!(!host_allowed(&allow, "8.8.8.8", 53));
    }

    fn proxy_sock(label: &str) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .join(format!("proxy-{}-{label}.sock", std::process::id()));
        (tmp, path)
    }

    #[test]
    fn drop_unblocks_blocking_accept() {
        let (_tmp, path) = proxy_sock("drop");
        let proxy = EgressProxy::start(path.clone(), Vec::new()).unwrap();
        assert!(path.exists(), "proxy socket should exist after start");
        drop(proxy);
        assert!(
            !path.exists(),
            "drop must join the accept thread and remove the socket"
        );
    }

    #[test]
    fn drop_joins_after_socket_path_unlinked() {
        let (_tmp, path) = proxy_sock("unlink");
        let proxy = EgressProxy::start(path.clone(), Vec::new()).unwrap();
        std::fs::remove_file(&path).unwrap();
        drop(proxy);
    }
}
