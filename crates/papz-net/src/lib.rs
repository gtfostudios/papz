//! Zero-dependency networking, connect-time DNS-rebinding SSRF guards, and GCRA rate limiters.
//! Normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) before classification so dual-stack sockets
//! cannot bypass private-network blocks.

#![forbid(unsafe_code)]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetGuardError {
    BlockedHostname(String),
    BlockedPrivateAddress { host: String, addr: IpAddr },
    EmptyResolution(String),
}

impl fmt::Display for NetGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockedHostname(h) => {
                write!(f, "SSRF guard blocked internal hostname '{h}'")
            }
            Self::BlockedPrivateAddress { host, addr } => {
                write!(
                    f,
                    "SSRF guard blocked private or reserved IP {addr} for host '{host}'"
                )
            }
            Self::EmptyResolution(h) => write!(f, "DNS resolution returned no addresses for '{h}'"),
        }
    }
}

impl std::error::Error for NetGuardError {}

/// Unwraps IPv4-mapped (`::ffff:a.b.c.d`) and legacy IPv4-compatible (`::a.b.c.d`, excluding `::` and `::1`)
/// IPv6 addresses to canonical `IpAddr::V4`.
#[must_use]
pub const fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                IpAddr::V4(mapped)
            } else {
                let segs = v6.segments();
                // Legacy IPv4-compatible `::a.b.c.d` (`0:0:0:0:0:0:w6:w7`, excluding `::` and `::1`).
                if segs[0] == 0
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && segs[5] == 0
                    && (segs[6] != 0 || segs[7] > 1)
                {
                    let [a, b] = segs[6].to_be_bytes();
                    let [c, d] = segs[7].to_be_bytes();
                    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
                } else {
                    IpAddr::V6(v6)
                }
            }
        }
    }
}

/// Returns `true` if `ip` belongs to loopback, RFC 1918 private, RFC 6598 CGNAT,
/// link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), unique-local (`fc00::/7`),
/// multicast, broadcast, documentation, or unspecified ranges.
#[must_use]
pub const fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_v6(v6),
    }
}

const fn is_private_or_reserved_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    a == 0 // 0.0.0.0/8 current network
        || a == 10 // 10.0.0.0/8 RFC 1918
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 100 && (b & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local & cloud metadata
        || (a == 172 && b >= 16 && b <= 31) // 172.16.0.0/12 RFC 1918
        || (a == 192 && b == 168) // 192.168.0.0/16 RFC 1918
        || (a == 192 && b == 0 && (c == 0 || c == 2)) // IETF protocol / TEST-NET-1
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // TEST-NET-3
        || a >= 224 // multicast (224/4) + reserved/broadcast (240/4)
}

const fn is_private_or_reserved_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Extract embedded IPv4 from NAT64 (`64:ff9b::/96`), local NAT64 (`64:ff9b:1::/48`),
    // 6to4 (`2002::/16`), and Teredo (`2001:0000::/32`) — fail-closed on transition ranges.
    let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b;
    let is_6to4 = segs[0] == 0x2002;
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    let is_discard =
        segs[0] == 0x0100 && segs[1] == 0x0000 && segs[2] == 0x0000 && segs[3] == 0x0000;

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 documentation
        || is_nat64
        || is_6to4
        || is_teredo
        || is_discard
}

/// Returns `true` if `host` is a local/internal domain suffix that must not be resolved in public-only mode.
#[must_use]
pub fn is_blocked_internal_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    h == "localhost"
        || h == "metadata.google.internal"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
}

/// Validates resolved socket addresses right before `TcpStream::connect` to defeat DNS-rebinding TOCTOU.
///
/// # Errors
/// Returns `NetGuardError` when `block_private` is enabled and `host` or any resolved IP is private/reserved.
pub fn validate_connect_addrs(
    host: &str,
    addrs: &[SocketAddr],
    block_private: bool,
) -> Result<Vec<SocketAddr>, NetGuardError> {
    if addrs.is_empty() {
        return Err(NetGuardError::EmptyResolution(host.to_string()));
    }
    if !block_private {
        return Ok(addrs.to_vec());
    }
    if is_blocked_internal_host(host) {
        return Err(NetGuardError::BlockedHostname(host.to_string()));
    }
    for sa in addrs {
        if is_private_or_reserved_ip(sa.ip()) {
            return Err(NetGuardError::BlockedPrivateAddress {
                host: host.to_string(),
                addr: sa.ip(),
            });
        }
    }
    Ok(addrs.to_vec())
}

/// Single-flow Generic Cell Rate Algorithm (GCRA) limiter using integer nanosecond virtual scheduling.
#[derive(Debug, Clone)]
pub struct GcraLimiter {
    emission_interval_ns: u64,
    burst_tolerance_ns: u64,
    tat_ns: u64,
}

impl GcraLimiter {
    #[must_use]
    pub fn new(rate_per_sec: u32, burst: u32) -> Self {
        let rate = u64::from(rate_per_sec.max(1));
        let emission_interval_ns = 1_000_000_000 / rate;
        let burst_tolerance_ns =
            emission_interval_ns.saturating_mul(u64::from(burst.saturating_sub(1)));
        Self {
            emission_interval_ns,
            burst_tolerance_ns,
            tat_ns: 0,
        }
    }

    pub fn check_at_ns(&mut self, now_ns: u64) -> bool {
        let new_tat = self
            .tat_ns
            .max(now_ns)
            .saturating_add(self.emission_interval_ns);
        let allow_at = new_tat.saturating_sub(
            self.emission_interval_ns
                .saturating_add(self.burst_tolerance_ns),
        );
        if now_ns >= allow_at {
            self.tat_ns = new_tat;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ipv4_mapped_ipv6_metadata_and_loopback() {
        let mapped_meta: IpAddr = "::ffff:169.254.169.254".parse().expect("ip");
        let mapped_loop: IpAddr = "::ffff:127.0.0.1".parse().expect("ip");
        let public_v4: IpAddr = "93.184.216.34".parse().expect("ip");
        assert!(is_private_or_reserved_ip(mapped_meta));
        assert!(is_private_or_reserved_ip(mapped_loop));
        assert!(!is_private_or_reserved_ip(public_v4));

        let sa = SocketAddr::new(mapped_meta, 80);
        assert!(validate_connect_addrs("evil.example", &[sa], true).is_err());
        assert!(validate_connect_addrs("evil.example", &[sa], false).is_ok());
    }

    #[test]
    fn gcra_enforces_burst_and_recovery() {
        let mut lim = GcraLimiter::new(10, 2); // 100ms interval, burst 2
        assert!(lim.check_at_ns(0));
        assert!(lim.check_at_ns(10_000_000));
        assert!(!lim.check_at_ns(20_000_000));
        assert!(lim.check_at_ns(200_000_000));
    }
}
