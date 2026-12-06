//! Shannon entropy and byte distribution helpers.

/// Shannon entropy in bits per byte (0.0 for uniform data, 8.0 for random).
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let hist = histogram(data);
    let len = data.len() as f64;
    let mut h = 0.0;
    for &c in hist.iter() {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

/// Byte histogram.
pub fn histogram(data: &[u8]) -> [u32; 256] {
    let mut hist = [0u32; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    hist
}

/// Fraction of bytes that are printable ASCII, tab, CR or LF.
pub fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let n = data
        .iter()
        .filter(|&&b| (0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r')
        .count();
    n as f64 / data.len() as f64
}

/// True when a blob looks encrypted or compressed (high entropy, no structure).
pub fn looks_random(data: &[u8]) -> bool {
    data.len() >= 256 && shannon(data) > 7.2
}

/// Longest run of identical bytes (a crude packing/zero-fill indicator).
pub fn longest_run(data: &[u8]) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    let mut prev = None;
    for &b in data {
        if Some(b) == prev {
            cur += 1;
        } else {
            cur = 1;
            prev = Some(b);
        }
        if cur > best {
            best = cur;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon(b""), 0.0);
        assert_eq!(shannon(&[0u8; 100]), 0.0);
        let two = [0u8, 1u8].repeat(50);
        assert!((shannon(&two) - 1.0).abs() < 1e-9);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((shannon(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn printable_and_runs() {
        assert!(printable_ratio(b"hello world") > 0.99);
        assert!(printable_ratio(&[0u8; 10]) < 0.01);
        assert_eq!(longest_run(b"aaabbbbcc"), 4);
        assert_eq!(longest_run(b""), 0);
        let randomish: Vec<u8> = (0..1024u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        assert!(shannon(&randomish) > 7.0);
    }
}
