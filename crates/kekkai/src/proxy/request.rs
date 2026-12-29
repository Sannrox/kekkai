//! Reads the sandboxed child's CONNECT request and checks it against the
//! allowlist. The fuzz case `fuzz/cases/proxy.rs` compiles this file too, so
//! it depends only on `crate::AllowHost`.

use std::io::Read;

use crate::AllowHost;

/// What the proxy does with one request.
pub(crate) enum Request {
    Allowed { host: String, port: u16 },
    Denied { host: String, port: u16 },
    Malformed,
}

/// Read one request from the untrusted `client` and decide on its target.
pub(crate) fn read_request(client: &mut impl Read, allow: &[AllowHost]) -> Request {
    match read_connect_target(client) {
        Some((host, port)) if host_allowed(allow, &host, port) => Request::Allowed { host, port },
        Some((host, port)) => Request::Denied { host, port },
        None => Request::Malformed,
    }
}

pub(super) fn host_allowed(allow: &[AllowHost], host: &str, port: u16) -> bool {
    allow.iter().any(|entry| {
        entry.host.eq_ignore_ascii_case(host) && entry.port.is_none_or(|want| want == port)
    })
}

/// Parse `host:port` or `[v6]:port` from a CONNECT target.
pub(super) fn parse_target(target: &str) -> Option<(String, u16)> {
    let target = target.trim();
    if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port) = target.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if host.is_empty() || port == 0 || host.contains(':') {
        return None;
    }
    Some((host.to_string(), port))
}

fn read_connect_target(client: &mut impl Read) -> Option<(String, u16)> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 512];
    loop {
        let n = client.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 8192 {
            return None;
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = std::str::from_utf8(&buf).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    if parts.next()?.eq_ignore_ascii_case("CONNECT") {
        return parse_target(parts.next()?);
    }
    None
}
