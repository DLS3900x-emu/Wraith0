//! RAT configuration extraction.
//!
//! Many RAT families keep their command-and-control details in an encrypted
//! block inside the binary. Recovering it turns a heuristic suspicion into a
//! precise detection and yields indicators (C2 hosts, ports, mutexes) that
//! can be used to find other infected machines.
//!
//! Supported families:
//!
//! | Family        | Protection                                              |
//! |---------------|---------------------------------------------------------|
//! | AsyncRAT      | AES-256-CBC, PBKDF2-SHA1 key, salt‖iv‖ciphertext        |
//! | Quasar        | same scheme, different field order                      |
//! | njRAT         | plain text, `imNNN\|'\|'\|` delimited                    |
//! | Cobalt Strike | single-byte XOR over a TLV list                         |
//! | Remcos        | RC4 (or single-byte XOR) length-prefixed strings         |
//! | Gh0st         | five-byte tag, host, little-endian port                 |
//! | DarkComet     | RC4 with the key stored next to the `KCMDDC` marker     |
//! | generic       | single-byte XOR hiding a URL                            |

use crate::core::crypto;
use crate::core::{ip as cip, strings as cstrings};
use crate::scan::dotnet::DotNetInfo;
use crate::scan::models::{Category, ExtractedConfig, Finding, Ioc, IocKind};
use crate::scan::pe::PeFile;

/// Inputs for configuration extraction.
pub struct ConfigInput<'a> {
    pub data: &'a [u8],
    pub pe: Option<&'a PeFile>,
    pub dotnet: Option<&'a DotNetInfo>,
    /// Embedded managed resources of a .NET assembly.
    pub managed: &'a [(String, Vec<u8>)],
}

fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let ok = data.iter().filter(|b| (0x20..0x7f).contains(*b) || matches!(**b, b'\n' | b'\r' | b'\t')).count();
    ok as f64 / data.len() as f64
}

fn is_host(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.len() > 253 || s.contains(' ') {
        return false;
    }
    if cip::is_ip_literal(s) || s.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if !cip::is_domain(s) {
        return false;
    }
    // The last label of a host name is never all-numeric (RFC 1123), which
    // keeps version strings such as "0.7.0" out of the host list.
    let tld = s.rsplit('.').next().unwrap_or("");
    !tld.is_empty() && !tld.bytes().all(|b| b.is_ascii_digit())
}

fn parse_port(s: &str) -> Option<u16> {
    let s = s.trim();
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let p: u32 = s.parse().ok()?;
    if (1..=65535).contains(&p) {
        Some(p as u16)
    } else {
        None
    }
}

fn looks_like_version(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.len() <= 16
        && s.contains('.')
        && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && s.bytes().next().map_or(false, |b| b.is_ascii_digit())
}

fn push_host_ioc(cfg: &mut ExtractedConfig, host: &str, context: &str, confidence: u8) {
    let host = host.trim();
    if host.is_empty() {
        return;
    }
    let kind = if cip::is_ip_literal(host) { IocKind::Ip } else { IocKind::Domain };
    cfg.iocs.push(Ioc::new(kind, host, context, confidence));
}

fn push_port_ioc(cfg: &mut ExtractedConfig, port: u16, context: &str, confidence: u8) {
    cfg.iocs.push(Ioc::new(IocKind::Port, port.to_string(), context, confidence));
}

fn contains_ci(haystack: &[u8], needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() || haystack.len() < n.len() {
        return false;
    }
    haystack.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

// ---------------------------------------------------------------------------
// AsyncRAT / Quasar
// ---------------------------------------------------------------------------

const AES_PASSWORDS: &[&str] = &[
    "0123456789abcdef",
    "1234567890123456",
    "0123456789",
    "123456789",
    "quasar",
    "Quasar",
    "asyncrat",
    "AsyncRAT",
    "password",
    "mysecretpassword",
    "1234",
    "abc123",
];

const PBKDF2_ITERATIONS: &[u32] = &[50_000, 20_000, 1_000];

fn try_aes_config(blob: &[u8], password: &str) -> Option<Vec<u8>> {
    if blob.len() < 48 || blob.len() > (1 << 20) || (blob.len() - 32) % 16 != 0 {
        return None;
    }
    let salt = &blob[..16];
    let iv = &blob[16..32];
    let ct = &blob[32..];
    for &iters in PBKDF2_ITERATIONS {
        let key = crypto::pbkdf2_hmac_sha1(password.as_bytes(), salt, iters, 32);
        if let Some(pt) = crypto::aes_cbc_decrypt(&key, iv, ct) {
            if let Some(unpadded) = crypto::pkcs7_unpad(&pt) {
                if printable_ratio(unpadded) >= 0.9 && unpadded.len() >= 8 {
                    return Some(unpadded.to_vec());
                }
            }
        }
    }
    None
}

fn parse_aes_fields(plain: &[u8], family_hint: &str) -> Option<ExtractedConfig> {
    let text = String::from_utf8_lossy(plain);
    let fields: Vec<&str> = text.split('\n').map(|f| f.trim_end_matches('\r').trim()).collect();
    if fields.len() < 6 {
        return None;
    }
    let booleans = fields.iter().filter(|f| f.eq_ignore_ascii_case("true") || f.eq_ignore_ascii_case("false")).count();
    let ports: Vec<u16> = fields.iter().filter_map(|f| parse_port(f)).collect();
    let hosts: Vec<&str> = fields.iter().copied().filter(|f| is_host(f)).collect();
    if booleans < 2 || ports.is_empty() || hosts.is_empty() {
        return None;
    }
    let mut cfg = ExtractedConfig {
        family: if family_hint.is_empty() { "AsyncRAT".into() } else { family_hint.to_string() },
        confidence: 70,
        method: "AES-256-CBC, PBKDF2-SHA1".into(),
        ..Default::default()
    };
    const NAMES: &[&str] = &[
        "Host", "Port", "Tag", "Mutex", "Install", "Startup", "Keylogger", "Hide", "USB spread", "Group", "Anti-VM",
        "Pastebin", "Anti-debug", "Server signature",
    ];
    for (i, f) in fields.iter().enumerate() {
        let name = NAMES.get(i).copied().unwrap_or("Field");
        cfg.set(name, *f);
    }
    cfg.confidence = 88;
    if fields.iter().any(|f| f.to_ascii_lowercase().contains("mutex")) {
        cfg.confidence = 93;
    }
    push_host_ioc(&mut cfg, hosts[0], "c2 host", 95);
    push_port_ioc(&mut cfg, ports[0], "c2 port", 90);
    for f in fields.iter().filter(|f| f.starts_with("http://") || f.starts_with("https://")) {
        cfg.iocs.push(Ioc::new(IocKind::Url, *f, "config url", 85));
    }
    for f in fields.iter().filter(|f| f.to_ascii_lowercase().contains("mutex") && f.len() < 120) {
        cfg.iocs.push(Ioc::new(IocKind::Mutex, *f, "mutex", 85));
    }
    Some(cfg)
}

fn extract_aes(input: &ConfigInput) -> Option<ExtractedConfig> {
    let sample = &input.data[..input.data.len().min(8 << 20)];
    let markers = ["asyncclient", "quasar", "aes256", "abortexit", "handlepacket", "asyncrat", "quasarrat"];
    if !markers.iter().any(|m| contains_ci(sample, m)) {
        return None;
    }
    let family = if contains_ci(sample, "quasar") { "Quasar" } else { "AsyncRAT" };

    // Candidate key material.
    let mut passwords: Vec<String> = AES_PASSWORDS.iter().map(|s| s.to_string()).collect();
    if let Some(dn) = input.dotnet {
        for s in dn.user_strings.iter().filter(|s| (8..=32).contains(&s.len()) && !s.contains(' ') && !s.contains('\\')) {
            if passwords.len() < 20 && !passwords.contains(s) {
                passwords.push(s.clone());
            }
        }
    }

    // Candidate blobs.
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    for (_, r) in input.managed {
        blobs.push(r.clone());
    }
    if let Some(pe) = input.pe {
        for r in pe.resources_of_type(10) {
            if let Some(d) = &r.data {
                blobs.push(d.clone());
            }
        }
    }
    for (_, decoded) in cstrings::find_base64_blobs(sample, 64, 12) {
        blobs.push(decoded);
    }
    if blobs.is_empty() {
        return None;
    }
    for blob in &blobs {
        for pw in &passwords {
            if let Some(plain) = try_aes_config(blob, pw) {
                if let Some(mut cfg) = parse_aes_fields(&plain, family) {
                    cfg.method = format!("AES-256-CBC, PBKDF2-SHA1, password \"{}\"", pw);
                    return Some(cfg);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// njRAT
// ---------------------------------------------------------------------------

fn extract_njrat(input: &ConfigInput) -> Option<ExtractedConfig> {
    let sample = &input.data[..input.data.len().min(16 << 20)];
    let sep = b"|'|'|";
    let mut pos = 0usize;
    while let Some(rel) = cstrings::find_bytes(&sample[pos..], sep) {
        let at = pos + rel;
        // The marker `imNNN` precedes the first separator.
        let start = at.saturating_sub(8);
        let prefix = &sample[start..at];
        let marker = match prefix.iter().rposition(|b| !b.is_ascii_alphanumeric()) {
            Some(i) => &prefix[i + 1..],
            None => prefix,
        };
        if marker.len() == 5
            && marker[..2].eq_ignore_ascii_case(b"im")
            && marker[2..].iter().all(|b| b.is_ascii_digit())
        {
            let end = at + sep.len();
            let rest = &sample[end..];
            let stop = rest.iter().position(|b| !(0x20..0x7f).contains(b)).unwrap_or(rest.len().min(2048));
            let text = String::from_utf8_lossy(&rest[..stop]);
            let fields: Vec<&str> = text.split("|'|'|").map(|f| f.trim()).collect();
            let mut cfg = ExtractedConfig {
                family: "njRAT".into(),
                confidence: 92,
                method: format!("pipe-delimited marker {}", String::from_utf8_lossy(marker)),
                ..Default::default()
            };
            cfg.set("Marker", String::from_utf8_lossy(marker).to_string());
            const NAMES: &[&str] = &["Version", "Port", "Host", "Campaign", "USB spread", "Name", "Install"];
            for (i, f) in fields.iter().take(12).enumerate() {
                cfg.set(NAMES.get(i).copied().unwrap_or("Field"), *f);
            }
            if let Some(p) = fields.iter().find_map(|f| parse_port(f)) {
                push_port_ioc(&mut cfg, p, "c2 port", 92);
            }
            if let Some(h) = fields.iter().find(|f| is_host(f)) {
                push_host_ioc(&mut cfg, h, "c2 host", 95);
            }
            return Some(cfg);
        }
        pos = at + sep.len();
        if pos >= sample.len() {
            break;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Cobalt Strike
// ---------------------------------------------------------------------------

fn cs_field_name(id: u16) -> &'static str {
    match id {
        1 => "Beacon type",
        2 => "Port",
        3 => "Sleep time (ms)",
        4 => "Max get size",
        5 => "Jitter",
        6 => "Max DNS",
        7 => "Public key",
        8 => "Server",
        9 => "User agent",
        10 => "Post URI",
        11 => "Malleable C2 instructions",
        12 => "Malleable C2 recovery",
        13 => "Spawn to x86",
        14 => "Spawn to x64",
        15 => "Crypto scheme",
        19 => "Retry count",
        20 => "Retry wait",
        26 => "Proxy server",
        27 => "Proxy username",
        28 => "Proxy password",
        29 => "Proxy access type",
        36 => "Watermark",
        37 => "Stage cleanup",
        38 => "CFG caution",
        39 => "Kill date",
        40 => "Obfuscate sections",
        50 => "Pipe name",
        51 => "DNS idle",
        _ => "Option",
    }
}

fn parse_cs_tlv(plain: &[u8]) -> Option<ExtractedConfig> {
    let mut cfg = ExtractedConfig {
        family: "CobaltStrike".into(),
        confidence: 0,
        method: String::new(),
        ..Default::default()
    };
    let mut i = 0usize;
    let mut known = 0usize;
    let mut text_fields = 0usize;
    let mut has_type = false;
    let mut has_port = false;
    let mut last_ty = 0u16;
    while i + 4 <= plain.len() && cfg.fields.len() < 64 {
        let ty = u16::from_le_bytes([plain[i], plain[i + 1]]);
        let len = u16::from_le_bytes([plain[i + 2], plain[i + 3]]) as usize;
        // A beacon stores its options in ascending order, each with a
        // non-empty value. Random bytes that happen to look like a TLV list
        // almost never keep that up for more than a few entries.
        if ty <= last_ty || ty > 100 || len == 0 || len > 1024 || i + 4 + len > plain.len() {
            break;
        }
        last_ty = ty;
        let v = &plain[i + 4..i + 4 + len];
        let value = match len {
            2 => u16::from_le_bytes([v[0], v[1]]).to_string(),
            4 => u32::from_le_bytes([v[0], v[1], v[2], v[3]]).to_string(),
            _ => {
                let s = String::from_utf8_lossy(v).trim_end_matches('\0').to_string();
                if printable_ratio(v) < 0.8 {
                    crate::core::hash::hex(v)
                } else {
                    s
                }
            }
        };
        if cs_field_name(ty) != "Option" {
            known += 1;
        }
        if len >= 4 && printable_ratio(v) >= 0.9 {
            text_fields += 1;
        }
        if ty == 1 {
            // 0 = HTTP, 1 = HTTPS, 8 = DNS, 10 = SMB, 12 = TCP.
            if len != 2 || u16::from_le_bytes([v[0], v[1]]) > 20 {
                return None;
            }
            has_type = true;
        }
        if ty == 2 {
            if len != 2 {
                return None;
            }
            let p = u16::from_le_bytes([v[0], v[1]]);
            if p == 0 {
                return None;
            }
            has_port = true;
            push_port_ioc(&mut cfg, p, "c2 port", 95);
        }
        if ty == 8 {
            for host in value.split(',') {
                if is_host(host) {
                    push_host_ioc(&mut cfg, host, "c2 host", 98);
                }
            }
        }
        if ty == 50 {
            cfg.iocs.push(Ioc::new(IocKind::Other, value.clone(), "named pipe", 70));
        }
        cfg.set(cs_field_name(ty), value);
        i += 4 + len;
    }
    // A real configuration carries a beacon type, a port, a server, a user
    // agent and a URI, which is far more structure than chance produces.
    if cfg.fields.len() < 8 || known < 6 || text_fields < 2 || !has_type || !has_port {
        return None;
    }
    cfg.confidence = 96;
    Some(cfg)
}

fn extract_cobalt_strike(input: &ConfigInput) -> Option<ExtractedConfig> {
    let sample = &input.data[..input.data.len().min(32 << 20)];
    // A TLV list starts with (type=1,len=2), (type=2,len=2) or (type=3,len=4).
    // Those bytes satisfy d[i]^d[i+1] == type and d[i+2]^d[i+3] == len.
    let mut candidates = 0usize;
    let mut best: Option<ExtractedConfig> = None;
    for i in 0..sample.len().saturating_sub(8) {
        let d0 = sample[i] ^ sample[i + 1];
        let d1 = sample[i + 2] ^ sample[i + 3];
        if !((d0 == 1 && d1 == 2) || (d0 == 2 && d1 == 2) || (d0 == 3 && d1 == 4)) {
            continue;
        }
        let key = sample[i] ^ d0;
        if key == 0 {
            continue;
        }
        let end = (i + 8192).min(sample.len());
        let plain = crypto::xor_single(&sample[i..end], key);
        if let Some(mut cfg) = parse_cs_tlv(&plain) {
            cfg.method = format!("single-byte XOR key 0x{:02x}", key);
            if best.as_ref().map_or(true, |b| cfg.fields.len() > b.fields.len()) {
                best = Some(cfg);
            }
        }
        candidates += 1;
        if candidates >= 200 {
            break;
        }
    }
    best
}

// ---------------------------------------------------------------------------
// Remcos
// ---------------------------------------------------------------------------

fn parse_remcos_plain(pt: &[u8]) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut i = 0usize;
    while i < pt.len() && fields.len() < 64 {
        let n = pt[i] as usize;
        if n == 0 || i + 1 + n > pt.len() {
            break;
        }
        let s = &pt[i + 1..i + 1 + n];
        if printable_ratio(s) < 0.9 {
            break;
        }
        fields.push(String::from_utf8_lossy(s).into_owned());
        i += 1 + n;
    }
    if fields.len() < 4 || !looks_like_version(&fields[0]) {
        return None;
    }
    if !fields.iter().any(|f| parse_port(f).is_some()) || !fields.iter().any(|f| is_host(f)) {
        return None;
    }
    Some(fields)
}

fn remcos_config(fields: &[String], method: &str) -> ExtractedConfig {
    let mut cfg = ExtractedConfig {
        family: "Remcos".into(),
        confidence: 90,
        method: method.to_string(),
        ..Default::default()
    };
    const NAMES: &[&str] = &["Version", "Host", "Port", "Mutex", "Group", "Keylogger", "Screenshot", "Hidden"];
    for (i, f) in fields.iter().enumerate() {
        cfg.set(NAMES.get(i).copied().unwrap_or("Field"), f.clone());
    }
    if let Some(h) = fields.iter().find(|f| is_host(f)) {
        push_host_ioc(&mut cfg, h, "c2 host", 95);
    }
    if let Some(p) = fields.iter().find_map(|f| parse_port(f)) {
        push_port_ioc(&mut cfg, p, "c2 port", 92);
    }
    if let Some(m) = fields.iter().find(|f| f.to_ascii_lowercase().contains("mutex")) {
        cfg.iocs.push(Ioc::new(IocKind::Mutex, m.clone(), "mutex", 85));
    }
    cfg
}

fn extract_remcos(input: &ConfigInput) -> Option<ExtractedConfig> {
    let pe = input.pe?;
    let mut blobs: Vec<&Vec<u8>> = Vec::new();
    for r in pe.resources_of_type(10) {
        if let Some(d) = &r.data {
            blobs.push(d);
        }
    }
    if blobs.is_empty() {
        return None;
    }
    let mut keys: Vec<Vec<u8>> = vec![b"Remcos".to_vec(), b"remcos".to_vec(), b"Breaking-Security".to_vec()];
    for b in &blobs {
        if !b.is_empty() {
            let n = b[0] as usize;
            if (1..=32).contains(&n) && b.len() > n + 8 {
                keys.push(b[1..1 + n].to_vec());
            }
        }
    }
    for blob in &blobs {
        // The first byte is sometimes the key length.
        let variants: Vec<(&[u8], &[u8], String)> = {
            let mut v: Vec<(&[u8], &[u8], String)> = vec![(&blob[..], &blob[..], "whole resource".to_string())];
            if !blob.is_empty() {
                let n = blob[0] as usize;
                if (1..=32).contains(&n) && blob.len() > n + 8 {
                    v.push((&blob[1..1 + n], &blob[1 + n..], format!("key length prefix ({})", n)));
                }
            }
            v
        };
        for (key, body, desc) in &variants {
            if key.is_empty() {
                continue;
            }
            if let Some(fields) = parse_remcos_plain(&crypto::rc4(key, body)) {
                return Some(remcos_config(&fields, &format!("RC4 key from {}", desc)));
            }
        }
        for key in &keys {
            if let Some(fields) = parse_remcos_plain(&crypto::rc4(key, blob)) {
                return Some(remcos_config(&fields, "RC4 with known key"));
            }
        }
        // Older builds use a single-byte XOR.
        for k in 1u8..=255 {
            if let Some(fields) = parse_remcos_plain(&crypto::xor_single(blob, k)) {
                return Some(remcos_config(&fields, &format!("single-byte XOR key 0x{:02x}", k)));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Gh0st
// ---------------------------------------------------------------------------

fn extract_gh0st(input: &ConfigInput) -> Option<ExtractedConfig> {
    let sample = &input.data[..input.data.len().min(16 << 20)];
    for i in 0..sample.len().saturating_sub(16) {
        // Look for an ASCII IPv4 address preceded by a five byte tag.
        if !sample[i].is_ascii_digit() || i < 5 {
            continue;
        }
        let mut j = i;
        let mut dots = 0;
        let mut digits = 0;
        let mut ok = true;
        while j < sample.len() && (sample[j].is_ascii_digit() || sample[j] == b'.') {
            if sample[j] == b'.' {
                dots += 1;
            } else {
                digits += 1;
            }
            j += 1;
            if digits > 15 {
                ok = false;
                break;
            }
        }
        if !ok || dots != 3 || digits < 4 || j + 4 > sample.len() {
            continue;
        }
        let host = String::from_utf8_lossy(&sample[i..j]);
        if !cip::is_ip_literal(&host) {
            continue;
        }
        let tag = &sample[i - 5..i];
        if !tag.iter().all(|b| (0x21..0x7f).contains(b)) {
            continue;
        }
        let port = u32::from_le_bytes([sample[j], sample[j + 1], sample[j + 2], sample[j + 3]]);
        if port == 0 || port > 65535 {
            continue;
        }
        let tag_s = String::from_utf8_lossy(tag).to_string();
        let mut cfg = ExtractedConfig {
            family: "Gh0st".into(),
            confidence: if tag_s.eq_ignore_ascii_case("Gh0st") { 95 } else { 82 },
            method: "five-byte protocol tag".into(),
            ..Default::default()
        };
        cfg.set("Tag", tag_s);
        cfg.set("Host", host.clone());
        cfg.set("Port", port.to_string());
        let conf = cfg.confidence;
        push_host_ioc(&mut cfg, &host, "c2 host", conf);
        push_port_ioc(&mut cfg, port as u16, "c2 port", conf);
        return Some(cfg);
    }
    None
}

// ---------------------------------------------------------------------------
// DarkComet
// ---------------------------------------------------------------------------

fn extract_darkcomet(input: &ConfigInput) -> Option<ExtractedConfig> {
    let sample = &input.data[..input.data.len().min(16 << 20)];
    let at = cstrings::find_bytes(sample, b"KCMDDC")?;
    let rest = &sample[at + 6..sample.len().min(at + 512)];
    let text = String::from_utf8_lossy(rest);
    let mut parts = text.split("#-#");
    let version = parts.next().unwrap_or("").trim().to_string();
    let key = parts.next().unwrap_or("").trim().to_string();
    if key.is_empty() || key.len() > 64 {
        return None;
    }
    // The encrypted block lives in a resource or a data section.
    let mut blobs: Vec<&[u8]> = Vec::new();
    if let Some(pe) = input.pe {
        for r in pe.resources_of_type(10) {
            if let Some(d) = &r.data {
                blobs.push(d);
            }
        }
        for s in &pe.sections {
            let n = s.name.to_ascii_lowercase();
            if n == ".cdata" || n == ".data" || n == ".rdata" {
                let start = s.raw_offset as usize;
                let end = (start + s.raw_size as usize).min(input.data.len());
                if start < end && end - start <= (4 << 20) {
                    blobs.push(&input.data[start..end]);
                }
            }
        }
    }
    for blob in blobs {
        let plain = crypto::rc4(key.as_bytes(), blob);
        if !contains_ci(&plain, "MUTEX=") || !contains_ci(&plain, "SERVER=") {
            continue;
        }
        let mut cfg = ExtractedConfig {
            family: "DarkComet".into(),
            confidence: 92,
            method: format!("RC4 key \"{}\" from KCMDDC marker", key),
            ..Default::default()
        };
        cfg.set("Version", version.clone());
        let text = String::from_utf8_lossy(&plain);
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let (k, v) = (k.trim(), v.trim());
                if k.is_empty() || v.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    continue;
                }
                cfg.set(k, v);
                if k.eq_ignore_ascii_case("SERVER") {
                    for host in v.split(':') {
                        if is_host(host) {
                            push_host_ioc(&mut cfg, host, "c2 host", 95);
                        }
                    }
                }
                if k.eq_ignore_ascii_case("PORT") {
                    if let Some(p) = parse_port(v) {
                        push_port_ioc(&mut cfg, p, "c2 port", 92);
                    }
                }
                if k.eq_ignore_ascii_case("MUTEX") {
                    cfg.iocs.push(Ioc::new(IocKind::Mutex, v, "mutex", 88));
                }
            }
        }
        if cfg.fields.len() >= 4 {
            return Some(cfg);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Generic XOR
// ---------------------------------------------------------------------------

fn extract_xor_url(input: &ConfigInput) -> Option<ExtractedConfig> {
    let sample = &input.data[..input.data.len().min(32 << 20)];
    for needle in [b"http://".as_slice(), b"https://".as_slice()] {
        for (off, key) in cstrings::xor_find_all(sample, needle, 6) {
            let start = off.saturating_sub(64);
            let end = (off + 1024).min(sample.len());
            let plain = crypto::xor_single(&sample[start..end], key);
            if printable_ratio(&plain) < 0.85 {
                continue;
            }
            let urls = cstrings::find_urls_in_bytes(&plain);
            if urls.is_empty() {
                continue;
            }
            let mut cfg = ExtractedConfig {
                family: "Unknown".into(),
                confidence: 65,
                method: format!("single-byte XOR key 0x{:02x}", key),
                ..Default::default()
            };
            for (i, u) in urls.iter().enumerate() {
                cfg.set(&format!("URL {}", i + 1), u.clone());
                cfg.iocs.push(Ioc::new(IocKind::Url, u.clone(), "xor-encoded url", 70));
                if let Some(rest) = u.split_once("://").map(|x| x.1) {
                    let host = rest.split('/').next().unwrap_or("").split(':').next().unwrap_or("");
                    if is_host(host) {
                        push_host_ioc(&mut cfg, host, "c2 host", 70);
                    }
                }
            }
            return Some(cfg);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Try every extractor and return the most confident result.
pub fn extract(input: &ConfigInput) -> Option<ExtractedConfig> {
    fn consider(best: &mut Option<ExtractedConfig>, cfg: Option<ExtractedConfig>) {
        if let Some(c) = cfg {
            if best.as_ref().map_or(true, |b| c.confidence > b.confidence) {
                *best = Some(c);
            }
        }
    }
    let mut best: Option<ExtractedConfig> = None;
    consider(&mut best, extract_njrat(input));
    consider(&mut best, extract_cobalt_strike(input));
    consider(&mut best, extract_gh0st(input));
    consider(&mut best, extract_remcos(input));
    consider(&mut best, extract_darkcomet(input));
    consider(&mut best, extract_aes(input));
    if best.as_ref().map_or(true, |b| b.confidence < 80) {
        consider(&mut best, extract_xor_url(input));
    }
    best
}

/// The finding that reports an extracted configuration.
pub fn to_finding(cfg: &ExtractedConfig) -> Finding {
    let score = if cfg.confidence >= 80 { 100 } else { cfg.confidence as u32 };
    let mut f = Finding::new(
        &format!("CONFIG.{}", cfg.family.to_ascii_uppercase()),
        &format!("{} configuration extracted", cfg.family),
        score,
        Category::Config,
    )
    .desc("The command-and-control configuration of a known RAT family was recovered from the file.")
    .mitre(&["T1219", "T1071"]);
    f.severity = crate::scan::models::Severity::from_score(score);
    f = f.evidence(format!("method: {} ({}% confidence)", cfg.method, cfg.confidence));
    for (k, v) in cfg.fields.iter().take(10) {
        f = f.evidence(format!("{} = {}", k, crate::core::text::truncate(v, 80)));
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::models::FileKind;
    use crate::scan::{dotnet, filetype, pe};
    use crate::selftest::{self, generate_samples, PeBuilder};
    use std::path::PathBuf;

    fn full(data: &[u8]) -> (Option<pe::PeFile>, Option<DotNetInfo>, Vec<(String, Vec<u8>)>) {
        let ft = filetype::detect(data, &PathBuf::from("x.exe"));
        let pe = if ft.kind == FileKind::Pe { pe::parse(data) } else { None };
        let dn = pe.as_ref().filter(|p| p.has_clr).and_then(|p| selftest::clr_metadata(p, data)).and_then(|m| dotnet::parse(&m));
        let managed = match (&pe, &dn) {
            (Some(p), Some(d)) => dotnet::managed_resources(data, p, d),
            _ => Vec::new(),
        };
        (pe, dn, managed)
    }

    fn run(data: &[u8]) -> Option<ExtractedConfig> {
        let (pe, dn, managed) = full(data);
        extract(&ConfigInput { data, pe: pe.as_ref(), dotnet: dn.as_ref(), managed: &managed })
    }

    #[test]
    fn asyncrat_blob_decrypts() {
        let plain = "c2.example.test\n8808\ntrue\nAsyncMutex_9f3a\ntrue\nfalse\nGroupName\nhttps://pastebin.com/raw/abc\nfalse\nfalse\ntrue\nfalse\ntrue\n";
        let blob = selftest::asyncrat_config_blob("0123456789abcdef", plain);
        let pt = try_aes_config(&blob, "0123456789abcdef").expect("decrypts");
        assert_eq!(String::from_utf8_lossy(&pt).trim(), plain.trim());
        assert!(try_aes_config(&blob, "wrong").is_none());
        let cfg = parse_aes_fields(&pt, "AsyncRAT").unwrap();
        assert_eq!(cfg.get("Host"), Some("c2.example.test"));
        assert_eq!(cfg.get("Port"), Some("8808"));
        assert_eq!(cfg.get("Mutex"), Some("AsyncMutex_9f3a"));
        assert!(cfg.confidence >= 90);
        assert!(cfg.iocs.iter().any(|i| i.kind == IocKind::Domain && i.value == "c2.example.test"));
        assert!(cfg.iocs.iter().any(|i| i.kind == IocKind::Port && i.value == "8808"));
        // Malformed inputs.
        assert!(parse_aes_fields(b"a\nb\nc", "AsyncRAT").is_none());
        assert!(try_aes_config(&blob[..40], "0123456789abcdef").is_none());
        assert!(try_aes_config(&vec![0u8; 1 << 21], "x").is_none());
    }

    #[test]
    fn njrat_marker_is_parsed() {
        let data = b"\0\0im523|'|'|0.7.0|'|'|1177|'|'|192.0.2.10|'|'|campaign|'|'|\0";
        let cfg = extract_njrat(&ConfigInput { data, pe: None, dotnet: None, managed: &[] }).unwrap();
        assert_eq!(cfg.family, "njRAT");
        assert_eq!(cfg.get("Version"), Some("0.7.0"));
        assert_eq!(cfg.get("Port"), Some("1177"));
        assert_eq!(cfg.get("Host"), Some("192.0.2.10"));
        assert!(cfg.iocs.iter().any(|i| i.value == "192.0.2.10"));
        // A pipe sequence without the imNNN marker is not njRAT.
        assert!(extract_njrat(&ConfigInput { data: b"x|'|'|y", pe: None, dotnet: None, managed: &[] }).is_none());
    }

    #[test]
    fn cobalt_strike_tlv_is_parsed() {
        let cfg = parse_cs_tlv(&selftest::cobalt_strike_config("c2.example.test", 443, 5000, 0x1234, 0)).unwrap();
        assert_eq!(cfg.get("Server"), Some("c2.example.test"));
        assert_eq!(cfg.get("Port"), Some("443"));
        assert_eq!(cfg.get("Sleep time (ms)"), Some("5000"));
        assert_eq!(cfg.get("Watermark"), Some("4660"));
        assert!(cfg.iocs.iter().any(|i| i.kind == IocKind::Domain));
        assert!(parse_cs_tlv(b"\x01\x00\x02\x00").is_none());
    }

    #[test]
    fn remcos_plaintext_is_parsed() {
        let fields = ["2.6.0", "c2.example.test", "2404", "Remcos_Mutex_ABC", "Campaign"].map(|s| s.to_string());
        let cfg = remcos_config(&fields, "test");
        assert_eq!(cfg.get("Version"), Some("2.6.0"));
        assert_eq!(cfg.get("Mutex"), Some("Remcos_Mutex_ABC"));
        assert!(cfg.iocs.iter().any(|i| i.kind == IocKind::Port && i.value == "2404"));
        let mut plain = Vec::new();
        for f in &fields {
            plain.push(f.len() as u8);
            plain.extend_from_slice(f.as_bytes());
        }
        assert_eq!(parse_remcos_plain(&plain).unwrap().len(), 5);
        assert!(parse_remcos_plain(&[0xff, 0xff]).is_none());
        assert!(parse_remcos_plain(b"\x03abc\x03def").is_none());
    }

    #[test]
    fn gh0st_header_is_parsed() {
        let mut data = vec![0u8; 16];
        data.extend_from_slice(&selftest::gh0st_header("Gh0st", "10.10.10.5", 8000));
        let cfg = extract_gh0st(&ConfigInput { data: &data, pe: None, dotnet: None, managed: &[] }).unwrap();
        assert_eq!(cfg.get("Tag"), Some("Gh0st"));
        assert_eq!(cfg.get("Host"), Some("10.10.10.5"));
        assert_eq!(cfg.get("Port"), Some("8000"));
        assert!(cfg.confidence >= 95);
        // A different five-byte tag is still recognised, with less confidence.
        let mut data = vec![0u8; 16];
        data.extend_from_slice(&selftest::gh0st_header("LURK0", "10.10.10.5", 443));
        let cfg = extract_gh0st(&ConfigInput { data: &data, pe: None, dotnet: None, managed: &[] }).unwrap();
        assert_eq!(cfg.get("Tag"), Some("LURK0"));
        assert!(cfg.confidence < 95);
    }

    #[test]
    fn xor_hidden_url() {
        let plain = b"junk junk http://hidden.example.test/gate.php more junk";
        let data = crypto::xor_single(plain, 0x5a);
        let cfg = extract_xor_url(&ConfigInput { data: &data, pe: None, dotnet: None, managed: &[] }).unwrap();
        assert_eq!(cfg.family, "Unknown");
        assert!(cfg.method.contains("0x5a"));
        assert!(cfg.iocs.iter().any(|i| i.kind == IocKind::Url));
        assert!(extract_xor_url(&ConfigInput { data: b"nothing here", pe: None, dotnet: None, managed: &[] }).is_none());
    }

    #[test]
    fn generated_samples_yield_configs() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("wraith-cfg-{}", crate::core::rng::hex_id(6)));
        let samples = generate_samples(&dir).unwrap();
        let want: &[(&str, &str)] = &[
            ("AsyncRAT_sim.exe", "AsyncRAT"),
            ("njRAT_sim.exe", "njRAT"),
            ("beacon_sim.dll", "CobaltStrike"),
            ("Remcos_sim.exe", "Remcos"),
            ("Gh0st_sim.exe", "Gh0st"),
        ];
        for (name, family) in want {
            let s = samples.iter().find(|s| crate::core::fs::file_name(&s.path) == *name).unwrap();
            let data = std::fs::read(&s.path).unwrap();
            let cfg = run(&data).unwrap_or_else(|| panic!("no config for {}", name));
            assert_eq!(&cfg.family, family, "{}", name);
            assert!(cfg.confidence >= 80, "{} confidence {}", name, cfg.confidence);
            assert!(cfg.iocs.iter().any(|i| matches!(i.kind, IocKind::Ip | IocKind::Domain)), "{} has no host ioc", name);
            let f = to_finding(&cfg);
            assert_eq!(f.score, 100);
        }
        // Nothing for benign files.
        for name in ["clean.exe", "clean.txt", "injector_sim.exe", "eicar.com"] {
            let s = samples.iter().find(|s| crate::core::fs::file_name(&s.path) == *name).unwrap();
            let data = std::fs::read(&s.path).unwrap();
            assert!(run(&data).is_none(), "{} should not yield a config", name);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn darkcomet_style_config() {
        // Build a stub with a KCMDDC marker and an RC4 encrypted .cdata section.
        let key = "s3cr3t";
        let mut plain = Vec::new();
        for line in ["MUTEX=DC_MUTEX-ABC", "SERVER=dc.example.test:1604", "PORT=1604", "PWD=letmein", "OFFLINEK=1"] {
            plain.extend_from_slice(line.as_bytes());
            plain.push(b'\n');
        }
        let enc = crypto::rc4(key.as_bytes(), &plain);
        let mut marker = b"KCMDDC51#-#".to_vec();
        marker.extend_from_slice(key.as_bytes());
        marker.extend_from_slice(b"#-#");
        let data = PeBuilder::new().section(".cdata", 0xC000_0040, enc).section(".rdata", 0x4000_0040, marker).build();
        let cfg = run(&data).expect("darkcomet config");
        assert_eq!(cfg.family, "DarkComet");
        assert_eq!(cfg.get("MUTEX"), Some("DC_MUTEX-ABC"));
        assert_eq!(cfg.get("PORT"), Some("1604"));
        assert!(cfg.iocs.iter().any(|i| i.kind == IocKind::Domain && i.value == "dc.example.test"));
    }

    #[test]
    fn helpers() {
        assert!(is_host("example.com"));
        assert!(is_host("10.0.0.1"));
        assert!(is_host("localhost"));
        assert!(!is_host("0.7.0"));
        assert!(!is_host("not a host"));
        assert!(!is_host(""));
        assert_eq!(parse_port("443"), Some(443));
        assert_eq!(parse_port("0"), None);
        assert_eq!(parse_port("70000"), None);
        assert_eq!(parse_port("80x"), None);
        assert!(looks_like_version("2.6.0"));
        assert!(!looks_like_version("abc"));
        assert!(contains_ci(b"Hello World", "hello"));
        assert!(!contains_ci(b"Hello", "helloo"));
    }
}
