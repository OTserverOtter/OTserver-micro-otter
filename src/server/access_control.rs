//! Pre-TLS IP CIDR allowlist enforcement.
//!
//! Operates strictly on the TCP peer socket IP address before the TLS handshake begins,
//! normalizing IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) and never trusting HTTP
//! forwarding headers.

use std::net::IpAddr;

use ipnet::IpNet;

/// Normalizes an IP address, converting IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`)
/// into their canonical IPv4 form so IPv4 CIDR rules match dual-stack sockets.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Network CIDR allowlist checked before TLS handshakes.
#[derive(Debug, Clone)]
pub struct IpAllowlist {
    networks: Vec<IpNet>,
}

impl IpAllowlist {
    /// Creates a new allowlist from validated [`IpNet`] entries.
    pub fn new(networks: Vec<IpNet>) -> Self {
        Self { networks }
    }

    /// Returns `true` if the normalized peer IP address falls within any allowed CIDR.
    pub fn is_allowed(&self, peer_ip: IpAddr) -> bool {
        let normalized = normalize_ip(peer_ip);
        self.networks.iter().any(|net| net.contains(&normalized))
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn normalizes_ipv4_mapped_ipv6() {
        let mapped = IpAddr::from_str("::ffff:192.168.10.5").unwrap();
        assert_eq!(
            normalize_ip(mapped),
            IpAddr::from_str("192.168.10.5").unwrap()
        );
    }

    #[test]
    fn allowlist_enforces_cidr_and_mapped_ipv4() {
        let list = IpAllowlist::new(vec![
            IpNet::from_str("10.0.0.0/8").unwrap(),
            IpNet::from_str("fd00::/8").unwrap(),
        ]);
        assert!(list.is_allowed(IpAddr::from_str("10.1.2.3").unwrap()));
        assert!(list.is_allowed(IpAddr::from_str("::ffff:10.1.2.3").unwrap()));
        assert!(list.is_allowed(IpAddr::from_str("fd12::1").unwrap()));
        assert!(!list.is_allowed(IpAddr::from_str("192.168.1.1").unwrap()));
        assert!(!list.is_allowed(IpAddr::from_str("::ffff:192.168.1.1").unwrap()));
        assert!(!list.is_allowed(IpAddr::from_str("2001:db8::1").unwrap()));
    }
}
