//! IP address helpers built on `std::net`.

pub use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Unwrap IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

pub fn is_loopback(ip: &IpAddr) -> bool {
    match normalize(*ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub fn is_private(ip: &IpAddr) -> bool {
    match normalize(*ip) {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_broadcast() || v4.is_documentation(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

pub fn is_multicast(ip: &IpAddr) -> bool {
    match normalize(*ip) {
        IpAddr::V4(v4) => v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

pub fn is_unspecified(ip: &IpAddr) -> bool {
    match normalize(*ip) {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

/// A globally routable address (i.e. traffic leaving the local network).
pub fn is_global(ip: &IpAddr) -> bool {
    let ip = normalize(*ip);
    !(is_loopback(&ip) || is_private(&ip) || is_multicast(&ip) || is_unspecified(&ip))
}

/// Parse `a.b.c.d/prefix` or `xxxx::/prefix`.
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = s.split_once('/')?;
    let ip: IpAddr = addr.trim().parse().ok()?;
    let p: u8 = prefix.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if p > max {
        return None;
    }
    Some((ip, p))
}

/// Is `ip` inside the network `net/prefix`?
pub fn in_cidr(ip: &IpAddr, net: &IpAddr, prefix: u8) -> bool {
    let ip = normalize(*ip);
    let net = normalize(*net);
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Parse `host:port`, `[v6]:port` or `v6` (port defaults to 0).
pub fn parse_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = if let Some(p) = tail.strip_prefix(':') { p.parse().ok()? } else { 0 };
        return Some((host.to_string(), port));
    }
    if let Ok(ip) = s.parse::<Ipv6Addr>() {
        return Some((ip.to_string(), 0));
    }
    if let Some((host, p)) = s.rsplit_once(':') {
        if !host.contains(':') {
            let port: u16 = p.parse().ok()?;
            return Some((host.to_string(), port));
        }
    }
    Some((s.to_string(), 0))
}

/// True when the text is a valid IPv4 or IPv6 literal.
pub fn is_ip_literal(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

/// True when the text looks like a domain name (not an IP, has a dot).
pub fn is_domain(s: &str) -> bool {
    !s.is_empty() && s.contains('.') && !is_ip_literal(s) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        let v4 = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(is_loopback(&v4("127.0.0.1")));
        assert!(is_loopback(&v4("::1")));
        assert!(is_private(&v4("192.168.1.5")));
        assert!(is_private(&v4("10.1.2.3")));
        assert!(is_private(&v4("169.254.1.1")));
        assert!(is_private(&v4("fd00::1")));
        assert!(!is_private(&v4("8.8.8.8")));
        assert!(is_global(&v4("8.8.8.8")));
        assert!(is_global(&v4("2606:4700::1111")));
        assert!(!is_global(&v4("127.0.0.1")));
        assert!(is_multicast(&v4("224.0.0.1")));
        assert!(is_unspecified(&v4("0.0.0.0")));
        assert_eq!(normalize(v4("::ffff:1.2.3.4")), v4("1.2.3.4"));
    }

    #[test]
    fn cidr() {
        let net = parse_cidr("10.0.0.0/8").unwrap();
        assert!(in_cidr(&"10.5.4.3".parse().unwrap(), &net.0, net.1));
        assert!(!in_cidr(&"11.5.4.3".parse().unwrap(), &net.0, net.1));
        let net = parse_cidr("2001:db8::/32").unwrap();
        assert!(in_cidr(&"2001:db8::1".parse().unwrap(), &net.0, net.1));
        assert!(!in_cidr(&"2001:db9::1".parse().unwrap(), &net.0, net.1));
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("garbage").is_none());
        let all = parse_cidr("0.0.0.0/0").unwrap();
        assert!(in_cidr(&"1.2.3.4".parse().unwrap(), &all.0, all.1));
    }

    #[test]
    fn host_port() {
        assert_eq!(parse_host_port("1.2.3.4:80").unwrap(), ("1.2.3.4".to_string(), 80));
        assert_eq!(parse_host_port("[::1]:443").unwrap(), ("::1".to_string(), 443));
        assert_eq!(parse_host_port("example.com").unwrap(), ("example.com".to_string(), 0));
        assert_eq!(parse_host_port("::1").unwrap(), ("::1".to_string(), 0));
        assert!(parse_host_port("host:notaport").is_none());
    }

    #[test]
    fn literals() {
        assert!(is_ip_literal("1.2.3.4"));
        assert!(is_ip_literal("::1"));
        assert!(!is_ip_literal("example.com"));
        assert!(is_domain("c2.example.test"));
        assert!(!is_domain("1.2.3.4"));
    }
}
