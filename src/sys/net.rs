//! Network socket enumeration.

use crate::core::ip as cip;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// One socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub proto: Proto,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    /// `ESTABLISHED`, `LISTEN`, … (`""` for UDP).
    pub state: String,
    /// Owning process, when it can be determined.
    pub pid: Option<u32>,
    pub inode: u64,
}

impl Connection {
    pub fn local(&self) -> String {
        format!("{}:{}", self.local_addr, self.local_port)
    }

    pub fn remote(&self) -> String {
        format!("{}:{}", self.remote_addr, self.remote_port)
    }

    /// A live connection to an address outside the local network.
    pub fn is_external(&self) -> bool {
        if self.state != "ESTABLISHED" || self.remote_port == 0 {
            return false;
        }
        match self.remote_addr.parse::<IpAddr>() {
            Ok(ip) => !cip::is_loopback(&ip) && !cip::is_private(&ip) && !cip::is_unspecified(&ip) && !cip::is_multicast(&ip),
            Err(_) => false,
        }
    }

    pub fn is_listening(&self) -> bool {
        self.state == "LISTEN"
    }
}

fn state_name(code: u8) -> &'static str {
    match code {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// Decode `HEXADDR:HEXPORT` as used by `/proc/net/*`.
pub fn decode_addr(s: &str) -> Option<(String, u16)> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match addr.len() {
        8 => {
            let w = u32::from_str_radix(addr, 16).ok()?;
            IpAddr::from(w.to_le_bytes())
        }
        32 => {
            // Four little-endian 32-bit words.
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let w = u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16).ok()?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            IpAddr::from(bytes)
        }
        _ => return None,
    };
    Some((ip.to_string(), port))
}

/// Parse the contents of one `/proc/net/{tcp,tcp6,udp,udp6}` file.
pub fn parse_proc_net(text: &str, proto: Proto) -> Vec<Connection> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let Some((local_addr, local_port)) = decode_addr(f[1]) else { continue };
        let Some((remote_addr, remote_port)) = decode_addr(f[2]) else { continue };
        let state = u8::from_str_radix(f[3], 16).map(state_name).unwrap_or("UNKNOWN");
        out.push(Connection {
            proto,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state: if proto == Proto::Udp { String::new() } else { state.to_string() },
            pid: None,
            inode: f[9].parse().unwrap_or(0),
        });
    }
    out
}

/// Parse the output of `netstat -ano` (Windows) and `netstat -an` (macOS).
pub fn parse_netstat(text: &str) -> Vec<Connection> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let proto = match f[0].to_ascii_lowercase().as_str() {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            _ => continue,
        };
        let split = |s: &str| -> Option<(String, u16)> {
            // IPv6 addresses contain colons; the port follows the last one.
            let (host, port) = s.rsplit_once(':')?;
            let host = host.trim_matches(|c| c == '[' || c == ']');
            let port: u16 = if let Some(stripped) = port.strip_prefix('*') {
                let _ = stripped;
                0
            } else {
                port.parse().ok()?
            };
            Some((host.to_string(), port))
        };
        let Some((local_addr, local_port)) = split(f[1]) else { continue };
        let Some((remote_addr, remote_port)) = split(f[2]) else { continue };
        // Windows:  Proto Local Foreign State PID
        // macOS:    Proto Local Foreign State (rhiwat shiwat pid on macOS -anv)
        let (state, pid) = if proto == Proto::Tcp {
            let st = f[3].to_ascii_uppercase();
            let pid = f.get(4).and_then(|p| p.parse::<u32>().ok());
            (st, pid)
        } else {
            (String::new(), f.last().and_then(|p| p.parse::<u32>().ok()))
        };
        out.push(Connection {
            proto,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state: if proto == Proto::Udp { String::new() } else { state },
            pid,
            inode: 0,
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn inode_owners() -> std::collections::HashMap<u64, u32> {
    use std::collections::HashMap;
    let mut map = HashMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return map };
    for entry in rd.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Some(inode) = rest.strip_suffix(']').and_then(|s| s.parse::<u64>().ok()) {
                        map.insert(inode, pid);
                    }
                }
            }
        }
    }
    map
}

/// Every socket the current user can see.
pub fn connections() -> Vec<Connection> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        for (file, proto) in [
            ("/proc/net/tcp", Proto::Tcp),
            ("/proc/net/tcp6", Proto::Tcp),
            ("/proc/net/udp", Proto::Udp),
            ("/proc/net/udp6", Proto::Udp),
        ] {
            if let Ok(text) = std::fs::read_to_string(file) {
                out.extend(parse_proc_net(&text, proto));
            }
        }
        let owners = inode_owners();
        for c in out.iter_mut() {
            c.pid = owners.get(&c.inode).copied();
        }
        out
    }
    #[cfg(windows)]
    {
        run_netstat(&["-ano"])
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        run_netstat(&["-anv"])
    }
}

#[cfg(not(target_os = "linux"))]
fn run_netstat(args: &[&str]) -> Vec<Connection> {
    match std::process::Command::new("netstat").args(args).output() {
        Ok(o) => parse_netstat(&String::from_utf8_lossy(&o.stdout)),
        Err(_) => Vec::new(),
    }
}

/// Established connections to the outside world.
pub fn external_connections() -> Vec<Connection> {
    connections().into_iter().filter(|c| c.is_external()).collect()
}

/// Distinct remote endpoints with the number of sockets and owning pids.
pub fn remote_endpoints() -> Vec<(String, usize, Vec<u32>)> {
    use std::collections::BTreeMap;
    let mut m: BTreeMap<String, (usize, Vec<u32>)> = BTreeMap::new();
    for c in connections().into_iter().filter(|c| c.remote_port != 0 && c.state != "LISTEN") {
        let e = m.entry(c.remote()).or_insert((0, Vec::new()));
        e.0 += 1;
        if let Some(pid) = c.pid {
            if !e.1.contains(&pid) {
                e.1.push(pid);
            }
        }
    }
    m.into_iter().map(|(k, (n, pids))| (k, n, pids)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_proc_addresses() {
        assert_eq!(decode_addr("0100007F:1F90"), Some(("127.0.0.1".into(), 8080)));
        assert_eq!(decode_addr("00000000:0000"), Some(("0.0.0.0".into(), 0)));
        assert_eq!(decode_addr("0A00020F:0050"), Some(("15.2.0.10".into(), 80)));
        assert_eq!(
            decode_addr("00000000000000000000000001000000:0016"),
            Some(("::1".into(), 22))
        );
        assert!(decode_addr("zz:1").is_none());
        assert!(decode_addr("0100007F").is_none());
        assert!(decode_addr("0100007F:ZZZZ").is_none());
    }

    #[test]
    fn parses_proc_net() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                    0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 20 4 30 10 -1\n\
                    1: 0A00020F:C350 5B01CB84:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 54321 1 0000000000000000 20 4 30 10 -1\n";
        let v = parse_proc_net(text, Proto::Tcp);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].local(), "127.0.0.1:8080");
        assert_eq!(v[0].state, "LISTEN");
        assert!(v[0].is_listening());
        assert_eq!(v[0].inode, 12345);
        assert_eq!(v[1].remote(), "132.203.1.91:443");
        assert_eq!(v[1].state, "ESTABLISHED");
        assert!(v[1].is_external());
        assert!(!v[0].is_external());
        assert!(parse_proc_net("header only\n", Proto::Tcp).is_empty());
        assert!(parse_proc_net("0: bad line\n", Proto::Tcp).is_empty());
        // UDP has no state.
        let u = parse_proc_net(text, Proto::Udp);
        assert_eq!(u[0].state, "");
    }

    #[test]
    fn private_and_loopback_remotes_are_not_external() {
        let base = Connection {
            proto: Proto::Tcp,
            local_addr: "10.0.0.5".into(),
            local_port: 50000,
            remote_addr: "192.168.1.10".into(),
            remote_port: 445,
            state: "ESTABLISHED".into(),
            pid: Some(4),
            inode: 0,
        };
        assert!(!base.is_external());
        assert!(!Connection { remote_addr: "127.0.0.1".into(), ..base.clone() }.is_external());
        assert!(Connection { remote_addr: "8.8.8.8".into(), ..base.clone() }.is_external());
        assert!(!Connection { state: "TIME_WAIT".into(), ..base.clone() }.is_external());
        assert!(!Connection { remote_port: 0, ..base.clone() }.is_external());
        assert!(!Connection { remote_addr: "garbage".into(), ..base }.is_external());
    }

    #[test]
    fn parses_netstat_output() {
        let text = "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n\
                    TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       924\r\n\
                    TCP    192.168.1.5:49712     93.184.216.34:443      ESTABLISHED     4321\r\n\
                    TCP    [::1]:445             [::]:0                 LISTENING       4\r\n\
                    UDP    0.0.0.0:5353           *:*                                    1500\r\n";
        let v = parse_netstat(text);
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].state, "LISTENING");
        assert_eq!(v[0].pid, Some(924));
        assert_eq!(v[1].remote(), "93.184.216.34:443");
        assert_eq!(v[2].local(), "::1:445");
        assert_eq!(v[3].proto, Proto::Udp);
        assert_eq!(v[3].pid, Some(1500));
        assert_eq!(v[3].remote_port, 0);
        assert!(parse_netstat("noise\nmore noise\n").is_empty());
    }

    #[test]
    fn live_enumeration_does_not_panic() {
        let all = connections();
        // A machine without network access has no sockets; the important
        // thing is that parsing never fails.
        for c in &all {
            assert!(!c.local_addr.is_empty());
            assert!(c.local_port > 0 || c.local_addr == "0.0.0.0" || c.local_addr == "::");
        }
        let ext = external_connections();
        assert!(ext.len() <= all.len());
        let eps = remote_endpoints();
        assert!(eps.len() <= all.len());
    }
}
