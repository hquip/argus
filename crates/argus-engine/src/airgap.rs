//! Strict offline mode: outbound connections may only reach this machine and
//! private networks. Once on, it stays on for the life of the process.

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};

static ENABLED: AtomicBool = AtomicBool::new(false);

pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Loopback, RFC 1918, link-local and unique local addresses.
pub fn is_internal(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

fn denied(host: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("严格离线模式：禁止访问公网主机 {host}（仅允许本机和内网地址）"),
    )
}

/// Every address of the host, refused unless all of them are internal.
fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addresses: Vec<SocketAddr> = (bare, port)
        .to_socket_addrs()
        .map_err(|_| denied(host))?
        .collect();
    if addresses.is_empty() || !addresses.iter().all(|a| is_internal(a.ip())) {
        return Err(denied(host));
    }
    Ok(addresses)
}

/// Fails in strict offline mode when `host` is, or may be, on the internet.
pub fn check_host(host: &str) -> io::Result<()> {
    if enabled() {
        resolve(host, 0)?;
    }
    Ok(())
}

/// The host of `scheme://user@host:port/…` or of git's `user@host:path`.
fn host_of(url: &str) -> Option<&str> {
    let (rest, scp) = match url.split_once("://") {
        Some((_, rest)) => (rest, false),
        None => (url, true),
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split_once(']')?.0
    } else if scp {
        host.split(':').next()?
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    (!host.is_empty()).then_some(host)
}

/// [`check_host`] for the host of a URL.
pub fn check_url(url: &str) -> io::Result<()> {
    if !enabled() {
        return Ok(());
    }
    // a backslash is read as `/` by URL parsers, which would move the host
    let host = host_of(url)
        .filter(|_| !url.contains('\\'))
        .ok_or_else(|| denied(url))?;
    check_host(host)
}

/// The HTTP client every outbound request starts from: it re-checks each
/// address it connects to, redirects included.
pub fn agent() -> ureq::AgentBuilder {
    ureq::AgentBuilder::new().resolver(|netloc: &str| -> io::Result<Vec<SocketAddr>> {
        if !enabled() {
            return netloc.to_socket_addrs().map(Iterator::collect);
        }
        let (host, port) = netloc.rsplit_once(':').ok_or_else(|| denied(netloc))?;
        resolve(host, port.parse().map_err(|_| denied(netloc))?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_addresses() {
        for (url, host) in [
            ("https://api.osv.dev/v1/query", "api.osv.dev"),
            ("http://user:p@ss@10.0.0.5:8080/x", "10.0.0.5"),
            ("ssh://git@[fd00::1]:22/r.git", "fd00::1"),
            ("git@github.com:org/repo.git", "github.com"),
            ("ldap://ldap.corp:389", "ldap.corp"),
        ] {
            assert_eq!(host_of(url), Some(host), "{url}");
        }
        for ip in ["127.0.0.1", "10.1.2.3", "172.31.0.1", "192.168.1.1", "::1"] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "0.0.0.0", "2001:4860:4860::8888"] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }
}
