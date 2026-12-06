//! String extraction and indicator harvesting from binary blobs.

use std::collections::HashSet;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Extract printable ASCII runs as `(offset, string)`.
pub fn extract_ascii(data: &[u8], min_len: usize, max_count: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let flush = |start: usize, end: usize, out: &mut Vec<(usize, String)>| {
        if end - start >= min_len && out.len() < max_count {
            // Safe: only printable ASCII bytes are in the range.
            let s = String::from_utf8_lossy(&data[start..end]).into_owned();
            out.push((start, s));
        }
    };
    while i < data.len() {
        let b = data[i];
        if (0x20..0x7f).contains(&b) {
            i += 1;
        } else {
            flush(start, i, &mut out);
            if out.len() >= max_count {
                return out;
            }
            i += 1;
            start = i;
        }
    }
    flush(start, i, &mut out);
    out
}

/// Extract UTF-16LE strings (ASCII range only) as `(offset, string)`.
pub fn extract_utf16(data: &[u8], min_len: usize, max_count: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && (0x20..0x7f).contains(&lo) {
            if cur.is_empty() {
                start = i;
            }
            cur.push(lo as char);
            i += 2;
        } else {
            if cur.len() >= min_len && out.len() < max_count {
                out.push((start, std::mem::take(&mut cur)));
            } else {
                cur.clear();
            }
            i += 1;
        }
    }
    if cur.len() >= min_len && out.len() < max_count {
        out.push((start, cur));
    }
    out
}

/// Combined, de-duplicated string set (ASCII first, then UTF-16).
pub fn extract(data: &[u8], min_len: usize, max_count: usize) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, s) in extract_ascii(data, min_len, max_count) {
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    if out.len() < max_count {
        for (_, s) in extract_utf16(data, min_len, max_count - out.len()) {
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
    }
    out
}

/// First offset of `needle` in `data`.
pub fn find_bytes(data: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || data.len() < needle.len() {
        return None;
    }
    data.windows(needle.len()).position(|w| w == needle)
}

/// Encode bytes as standard base64 with padding.
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode base64 (standard or URL-safe), ignoring whitespace. Returns `None`
/// when the input is not valid base64.
pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 3);
    let mut padding = 0usize;
    let mut data_chars = 0usize;
    for &c in s.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return None;
        }
        let v = b64_val(c)? as u32;
        data_chars += 1;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if padding > 2 {
        return None;
    }
    if padding > 0 && (data_chars + padding) % 4 != 0 {
        return None; // padded base64 must be a whole number of quartets
    }
    if bits >= 6 {
        return None; // dangling sextet
    }
    Some(out)
}

/// True when the string is a plausible base64 blob.
pub fn is_base64(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 16 {
        return false;
    }
    let mut pad = 0;
    for (i, &c) in b.iter().enumerate() {
        if c == b'=' {
            pad += 1;
            if i < b.len() - 2 {
                return false;
            }
        } else if b64_val(c).is_none() {
            return false;
        }
    }
    pad <= 2 && b.len() % 4 == 0
}

/// Find base64 blobs in binary data and decode them: `(offset, decoded)`.
pub fn find_base64_blobs(data: &[u8], min_len: usize, max: usize) -> Vec<(usize, Vec<u8>)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let finish = |start: usize, end: usize, out: &mut Vec<(usize, Vec<u8>)>| {
        let len = end - start;
        if len >= min_len && out.len() < max {
            if let Ok(s) = std::str::from_utf8(&data[start..end]) {
                if let Some(dec) = decode_base64(s) {
                    if dec.len() >= 16 {
                        out.push((start, dec));
                    }
                }
            }
        }
    };
    while i < data.len() {
        let c = data[i];
        if b64_val(c).is_some() || c == b'=' {
            i += 1;
        } else {
            finish(start, i, &mut out);
            i += 1;
            start = i;
        }
    }
    finish(start, i, &mut out);
    out
}

/// Decode a hex string (whitespace allowed).
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let compact: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if compact.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(compact.len() / 2);
    for pair in compact.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

pub fn hex_encode(data: &[u8]) -> String {
    crate::core::hash::hex(data)
}

fn is_url_byte(b: u8) -> bool {
    (0x21..=0x7e).contains(&b)
        && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'`' | b'|' | b'\\' | b'^')
}

/// Find `http://` and `https://` URLs in arbitrary bytes.
pub fn find_urls_in_bytes(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for scheme in ["http://", "https://"] {
        let s = scheme.as_bytes();
        let mut i = 0usize;
        while i + s.len() < data.len() {
            if data[i..i + s.len()].eq_ignore_ascii_case(s) {
                let mut end = i + s.len();
                while end < data.len() && is_url_byte(data[end]) {
                    end += 1;
                }
                while end > i + s.len() && matches!(data[end - 1], b'.' | b',' | b';' | b')' | b']' | b'}' | b':') {
                    end -= 1;
                }
                if end - i > s.len() + 2 {
                    let url = String::from_utf8_lossy(&data[i..end]).into_owned();
                    if seen.insert(url.clone()) {
                        out.push(url);
                    }
                }
                i = end;
            } else {
                i += 1;
            }
        }
    }
    out
}

fn is_label_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// True when position `i` starts a fresh token (not inside a longer
/// alphanumeric or dotted run).
fn token_start(data: &[u8], i: usize) -> bool {
    i == 0 || !(is_label_char(data[i - 1]) || data[i - 1] == b'.')
}

fn valid_ipv4_at(data: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut pos = i;
    let mut octets = 0;
    let mut value = 0u32;
    let mut digits = 0;
    let start = i;
    while pos < data.len() {
        let b = data[pos];
        if b.is_ascii_digit() {
            value = value * 10 + (b - b'0') as u32;
            digits += 1;
            if digits > 3 || value > 255 {
                return None;
            }
        } else if b == b'.' && octets < 3 && digits > 0 {
            octets += 1;
            value = 0;
            digits = 0;
        } else {
            break;
        }
        pos += 1;
    }
    if octets == 3 && digits > 0 {
        // Reject things like "1.2.3.4.5" or "1.2.3.4x".
        if pos < data.len() && (is_label_char(data[pos]) || data[pos] == b'.') {
            return None;
        }
        Some((start, pos))
    } else {
        None
    }
}

/// Find IPv4 addresses (optionally with `:port`) in bytes.
pub fn find_ipv4_in_bytes(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0usize;
    while i < data.len() {
        if data[i].is_ascii_digit() && token_start(data, i) {
            if let Some((s, e)) = valid_ipv4_at(data, i) {
                let ip = String::from_utf8_lossy(&data[s..e]).into_owned();
                if seen.insert(ip.clone()) {
                    out.push(ip);
                }
                i = e;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Find `IPv4:port` pairs in bytes.
pub fn find_ipv4_port_in_bytes(data: &[u8]) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if data[i].is_ascii_digit() && token_start(data, i) {
            if let Some((s, e)) = valid_ipv4_at(data, i) {
                if e < data.len() && data[e] == b':' && data.get(e + 1).map_or(false, |b| b.is_ascii_digit()) {
                    let mut p = e + 1;
                    let mut port = 0u32;
                    while p < data.len() && data[p].is_ascii_digit() && port < 100_000 {
                        port = port * 10 + (data[p] - b'0') as u32;
                        p += 1;
                    }
                    if port > 0 && port <= 65535 && (p >= data.len() || !is_label_char(data[p])) {
                        out.push((String::from_utf8_lossy(&data[s..e]).into_owned(), port as u16));
                    }
                }
                i = e;
                continue;
            }
        }
        i += 1;
    }
    out
}

const TLDS: &[&str] = &[
    "com", "net", "org", "io", "ru", "cn", "tk", "xyz", "top", "info", "biz", "me", "cc", "su", "pw", "ws",
    "to", "online", "site", "shop", "live", "cloud", "dev", "app", "co", "us", "uk", "de", "fr", "nl", "br",
    "in", "jp", "kr", "au", "ca", "it", "es", "pl", "ua", "ir", "tr", "vn", "id", "th", "my", "ph", "sg",
    "hk", "tw", "za", "mx", "ar", "cl", "pe", "ve", "ec", "bo", "py", "uy", "cr", "pa", "do", "gt", "sv",
    "hn", "ni", "cu", "pr", "eu", "asia", "mobi", "name", "pro", "tech", "store", "space", "website", "fun",
    "icu", "buzz", "monster", "click", "link", "work", "support", "host", "press", "ltd", "gq", "ml", "cf",
    "ga", "onion", "test", "local", "internal", "lan", "home", "corp",
];

fn is_known_tld(t: &str) -> bool {
    TLDS.contains(&t)
}

/// Find domain names in bytes. Tokens that look like IPv4 addresses are
/// excluded.
pub fn find_domains_in_bytes(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0usize;
    while i < data.len() {
        if !is_label_char(data[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < data.len() && (is_label_char(data[i]) || data[i] == b'.') {
            i += 1;
        }
        let tok = &data[start..i];
        if tok.len() < 4 || tok.len() > 253 {
            continue;
        }
        let s = String::from_utf8_lossy(tok).to_ascii_lowercase();
        let s = s.trim_matches('.').to_string();
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() < 2 {
            continue;
        }
        let tld = parts[parts.len() - 1];
        if !is_known_tld(tld) || tld.len() < 2 {
            continue;
        }
        if parts.iter().any(|p| {
            p.is_empty() || p.len() > 63 || p.starts_with('-') || p.ends_with('-') || p.chars().all(|c| c.is_ascii_digit())
        }) {
            continue;
        }
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

/// Find single-byte XOR encoded occurrences of `needle`: `(offset, key)`.
pub fn xor_find_all(data: &[u8], needle: &[u8], max: usize) -> Vec<(usize, u8)> {
    let mut out = Vec::new();
    if needle.len() < 2 || data.len() < needle.len() {
        return out;
    }
    let last = data.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        let key = data[i] ^ needle[0];
        if key != 0 && data[i + 1] ^ key == needle[1] {
            let mut ok = true;
            for k in 2..needle.len() {
                if data[i + k] ^ key != needle[k] {
                    ok = false;
                    break;
                }
            }
            if ok {
                out.push((i, key));
                if out.len() >= max {
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

/// True when the buffer decodes to mostly printable text.
pub fn looks_like_text(data: &[u8]) -> bool {
    crate::core::entropy::printable_ratio(data) > 0.9
}

/// Strip a UTF-8 BOM and return the text.
pub fn bytes_to_text(data: &[u8]) -> String {
    let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    String::from_utf8_lossy(data).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_extraction() {
        let data = b"\x00\x01hello world\x00\xffabcd\x00";
        let got = extract_ascii(data, 4, 100);
        assert_eq!(got, vec![(2, "hello world".to_string()), (15, "abcd".to_string())]);
        assert!(extract_ascii(b"ab", 4, 100).is_empty());
    }

    #[test]
    fn utf16_extraction() {
        let mut data = Vec::new();
        for b in b"Mutex" {
            data.push(*b);
            data.push(0);
        }
        data.extend_from_slice(&[0x00, 0x00, 0x41, 0x00]);
        let got = extract_utf16(&data, 4, 10);
        assert_eq!(got[0].1, "Mutex");
    }

    #[test]
    fn base64_roundtrip() {
        for input in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let enc = base64_encode(input);
            assert_eq!(decode_base64(&enc).unwrap(), input);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(decode_base64("Zm9v YmFy").unwrap(), b"foobar");
        assert!(decode_base64("Zm9vYmFy=").is_none()); // dangling sextet
        assert!(decode_base64("!!!!").is_none());
    }

    #[test]
    fn base64_blobs() {
        let mut data = Vec::new();
        data.extend_from_slice(b"\x00\x01");
        let payload = b"this is a decoded configuration payload 12345";
        data.extend_from_slice(base64_encode(payload).as_bytes());
        data.extend_from_slice(b"\x00\x02");
        let blobs = find_base64_blobs(&data, 20, 10);
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].1, payload);
    }

    #[test]
    fn urls_and_ips() {
        let text = b"connect to http://c2.example.test:8080/gate.php and 10.0.0.5 or 192.168.1.10:4444.";
        let urls = find_urls_in_bytes(text);
        assert_eq!(urls, vec!["http://c2.example.test:8080/gate.php".to_string()]);
        let ips = find_ipv4_in_bytes(text);
        assert!(ips.contains(&"10.0.0.5".to_string()));
        assert!(ips.contains(&"192.168.1.10".to_string()));
        let pairs = find_ipv4_port_in_bytes(text);
        assert_eq!(pairs, vec![("192.168.1.10".to_string(), 4444)]);
        // Invalid octets and version-like strings must be rejected.
        assert!(find_ipv4_in_bytes(b"999.1.1.1").is_empty());
        assert!(find_ipv4_in_bytes(b"1.2.3.4.5").is_empty());
    }

    #[test]
    fn domains() {
        let text = b"host=evil-domain.xyz; other = sub.example.co.uk, ip=1.2.3.4";
        let doms = find_domains_in_bytes(text);
        assert!(doms.contains(&"evil-domain.xyz".to_string()));
        assert!(doms.contains(&"sub.example.co.uk".to_string()));
        assert!(!doms.iter().any(|d| d == "1.2.3.4"));
    }

    #[test]
    fn xor_search() {
        let plain = b"MZ\x90\x00\x03\x00\x00\x00";
        let enc: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
        let mut data = vec![0u8; 5];
        data.extend_from_slice(&enc);
        data.extend_from_slice(b"tail");
        let hits = xor_find_all(&data, b"MZ\x90", 5);
        assert_eq!(hits, vec![(5, 0x5a)]);
    }

    #[test]
    fn hex_helpers() {
        assert_eq!(decode_hex("4d 5a").unwrap(), vec![0x4d, 0x5a]);
        assert!(decode_hex("abc").is_none());
        assert_eq!(hex_encode(&[1, 255]), "01ff");
    }
}
