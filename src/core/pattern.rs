//! Byte pattern matching.
//!
//! Two matchers are provided:
//!
//! * [`AhoCorasick`] — one pass over a buffer for any number of fixed byte
//!   patterns. All literal signature strings are compiled into a single
//!   automaton so that a 100 MB file is scanned once, not once per rule.
//! * [`Wildcard`] — a byte pattern with `??` holes, for stub signatures.

use std::collections::VecDeque;

#[derive(Default)]
struct Node {
    edges: Vec<(u8, u32)>,
    fail: u32,
    out: Vec<u32>,
}

/// Multi-pattern automaton over raw bytes.
pub struct AhoCorasick {
    nodes: Vec<Node>,
    root_next: [u32; 256],
    patterns: Vec<Vec<u8>>,
}

impl AhoCorasick {
    /// Build an automaton. Empty patterns are ignored but keep their index.
    pub fn new(patterns: Vec<Vec<u8>>) -> AhoCorasick {
        let mut nodes: Vec<Node> = vec![Node::default()];
        for (idx, p) in patterns.iter().enumerate() {
            if p.is_empty() {
                continue;
            }
            let mut cur = 0u32;
            for &b in p {
                let next = nodes[cur as usize].edges.iter().find(|(c, _)| *c == b).map(|(_, n)| *n);
                cur = match next {
                    Some(n) => n,
                    None => {
                        nodes.push(Node::default());
                        let n = (nodes.len() - 1) as u32;
                        nodes[cur as usize].edges.push((b, n));
                        n
                    }
                };
            }
            nodes[cur as usize].out.push(idx as u32);
        }
        for node in nodes.iter_mut() {
            node.edges.sort_by_key(|(c, _)| *c);
        }
        let mut root_next = [0u32; 256];
        for &(c, n) in &nodes[0].edges {
            root_next[c as usize] = n;
        }

        // Failure links via breadth-first search.
        let mut queue: VecDeque<u32> = VecDeque::new();
        let children: Vec<u32> = nodes[0].edges.iter().map(|(_, n)| *n).collect();
        for c in children {
            queue.push_back(c);
        }
        while let Some(n) = queue.pop_front() {
            let edges = nodes[n as usize].edges.clone();
            for (b, child) in edges {
                let mut f = nodes[n as usize].fail;
                loop {
                    let next = if f == 0 { root_next[b as usize] } else { step(&nodes, f, b) };
                    if next != 0 {
                        nodes[child as usize].fail = next;
                        break;
                    }
                    if f == 0 {
                        nodes[child as usize].fail = 0;
                        break;
                    }
                    f = nodes[f as usize].fail;
                }
                let inherited = nodes[nodes[child as usize].fail as usize].out.clone();
                let out = &mut nodes[child as usize].out;
                for i in inherited {
                    if !out.contains(&i) {
                        out.push(i);
                    }
                }
                queue.push_back(child);
            }
        }
        AhoCorasick { nodes, root_next, patterns }
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    /// Number of automaton states (useful for diagnostics).
    pub fn state_count(&self) -> usize {
        self.nodes.len()
    }

    /// Report every match as `(pattern index, end offset)` where the end
    /// offset is exclusive.
    pub fn find_all<F: FnMut(usize, usize)>(&self, data: &[u8], f: F) {
        self.scan(data, false, f);
    }

    /// Like [`find_all`](Self::find_all) but ASCII case-insensitive: input
    /// bytes are folded on the fly, so patterns must already be lower-case.
    pub fn find_all_fold<F: FnMut(usize, usize)>(&self, data: &[u8], f: F) {
        self.scan(data, true, f);
    }

    /// Indices of all patterns that occur at least once, case-insensitively.
    pub fn matched_fold(&self, data: &[u8]) -> Vec<usize> {
        let mut hits: Vec<usize> = Vec::new();
        self.find_all_fold(data, |p, _| hits.push(p));
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    fn scan<F: FnMut(usize, usize)>(&self, data: &[u8], fold: bool, mut f: F) {
        let mut state = 0u32;
        for (i, &raw) in data.iter().enumerate() {
            let b = if fold { raw.to_ascii_lowercase() } else { raw };
            loop {
                let next = if state == 0 { self.root_next[b as usize] } else { step(&self.nodes, state, b) };
                if next != 0 || state == 0 {
                    state = next;
                    break;
                }
                state = self.nodes[state as usize].fail;
            }
            let out = &self.nodes[state as usize].out;
            if !out.is_empty() {
                for &p in out {
                    f(p as usize, i + 1);
                }
            }
        }
    }

    /// First match as `(pattern index, end offset)`.
    pub fn find(&self, data: &[u8]) -> Option<(usize, usize)> {
        let mut found = None;
        self.find_all(data, |p, e| {
            if found.is_none() {
                found = Some((p, e));
            }
        });
        found
    }

    /// True when any pattern occurs.
    pub fn is_match(&self, data: &[u8]) -> bool {
        self.find(data).is_some()
    }

    /// Indices of all patterns that occur at least once, in ascending order.
    pub fn matched(&self, data: &[u8]) -> Vec<usize> {
        let mut hits: Vec<usize> = Vec::new();
        self.find_all(data, |p, _| hits.push(p));
        hits.sort_unstable();
        hits.dedup();
        hits
    }
}

fn step(nodes: &[Node], node: u32, b: u8) -> u32 {
    let edges = &nodes[node as usize].edges;
    match edges.binary_search_by_key(&b, |(c, _)| *c) {
        Ok(i) => edges[i].1,
        Err(_) => 0,
    }
}

/// Build an automaton that matches case-insensitively: every pattern is
/// lower-cased and the input is folded on the fly.
pub fn case_fold(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b.to_ascii_lowercase()).collect()
}

/// A byte pattern with holes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wildcard {
    pat: Vec<Option<u8>>,
    anchor: Option<(usize, u8)>,
}

impl Wildcard {
    /// Parse a hex pattern such as `"4D 5A ?? 90 00 03"`. Whitespace is
    /// ignored; `??` (or `**`) matches any single byte.
    pub fn parse(hex: &str) -> Result<Wildcard, String> {
        let mut pat = Vec::new();
        let compact: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() % 2 != 0 {
            return Err(format!("odd number of hex digits in pattern '{}'", hex));
        }
        let b = compact.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let tok = &compact[i..i + 2];
            if tok == "??" || tok == "**" {
                pat.push(None);
            } else {
                let v = u8::from_str_radix(tok, 16).map_err(|_| format!("bad hex token '{}'", tok))?;
                pat.push(Some(v));
            }
            i += 2;
        }
        if pat.is_empty() {
            return Err("empty pattern".into());
        }
        if pat.iter().all(|p| p.is_none()) {
            return Err("pattern is all wildcards".into());
        }
        let anchor = pat.iter().enumerate().find_map(|(i, p)| p.map(|v| (i, v)));
        Ok(Wildcard { pat, anchor })
    }

    pub fn len(&self) -> usize {
        self.pat.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pat.is_empty()
    }

    fn matches_at(&self, data: &[u8], start: usize) -> bool {
        for (k, p) in self.pat.iter().enumerate() {
            if let Some(v) = p {
                if data[start + k] != *v {
                    return false;
                }
            }
        }
        true
    }

    /// First offset where the pattern matches.
    pub fn find(&self, data: &[u8]) -> Option<usize> {
        self.find_all(data, 1).into_iter().next()
    }

    /// Up to `max` offsets where the pattern matches.
    pub fn find_all(&self, data: &[u8], max: usize) -> Vec<usize> {
        let n = self.pat.len();
        if n == 0 || data.len() < n || max == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let last_start = data.len() - n;
        match self.anchor {
            None => {
                for i in 0..=last_start {
                    if self.matches_at(data, i) {
                        out.push(i);
                        if out.len() >= max {
                            break;
                        }
                    }
                }
            }
            Some((ai, ab)) => {
                let mut pos = ai; // absolute index of the anchor byte
                let anchor_end = last_start + ai + 1; // exclusive
                while pos < anchor_end {
                    match data[pos..anchor_end].iter().position(|&b| b == ab) {
                        Some(off) => {
                            let p = pos + off;
                            let start = p - ai;
                            if self.matches_at(data, start) {
                                out.push(start);
                                if out.len() >= max {
                                    break;
                                }
                            }
                            pos = p + 1;
                        }
                        None => break,
                    }
                }
            }
        }
        out
    }

    pub fn is_match(&self, data: &[u8]) -> bool {
        self.find(data).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ac_basic() {
        let ac = AhoCorasick::new(vec![b"he".to_vec(), b"she".to_vec(), b"hers".to_vec(), b"his".to_vec()]);
        assert_eq!(ac.matched(b"ushers"), vec![0, 1, 2]);
        assert!(ac.is_match(b"this"));
        assert!(!ac.is_match(b"nothing at all"));
    }

    #[test]
    fn ac_overlapping_and_repeats() {
        let ac = AhoCorasick::new(vec![b"aa".to_vec(), b"aab".to_vec(), b"b".to_vec()]);
        let mut hits = Vec::new();
        ac.find_all(b"aaab", |p, e| hits.push((p, e)));
        // "aa"@0, "aa"@1, "aab"@1, "b"@3
        assert!(hits.contains(&(0, 2)));
        assert!(hits.contains(&(0, 3)));
        assert!(hits.contains(&(1, 4)));
        assert!(hits.contains(&(2, 4)));
    }

    #[test]
    fn ac_empty_and_duplicates() {
        let ac = AhoCorasick::new(vec![vec![], b"x".to_vec(), b"x".to_vec()]);
        assert_eq!(ac.matched(b"axb"), vec![1, 2]);
        assert!(!ac.is_match(b"abc"));
    }

    #[test]
    fn ac_binary_patterns() {
        let ac = AhoCorasick::new(vec![vec![0x00, 0xff, 0x00], vec![0xff, 0x00]]);
        assert_eq!(ac.matched(&[1, 0, 0xff, 0, 2]), vec![0, 1]);
    }

    #[test]
    fn wildcard_parse_and_find() {
        let w = Wildcard::parse("4D 5A ?? 90").unwrap();
        assert_eq!(w.len(), 4);
        assert_eq!(w.find(b"\x00\x4d\x5a\x12\x90\x00"), Some(1));
        assert!(w.find(b"\x4d\x5a\x12\x91").is_none());
        assert_eq!(Wildcard::parse("4D5").is_err(), true);
        assert!(Wildcard::parse("?? ?? ??").is_err());
    }

    #[test]
    fn wildcard_anchor_is_used() {
        let w = Wildcard::parse("?? ?? 41 ?? ?? 42").unwrap();
        let data = b"xxAxxBxxAyyB";
        assert_eq!(w.find_all(data, 10), vec![0, 6]);
        let lead = Wildcard::parse("?? 7A 7A").unwrap();
        assert_eq!(lead.find(b"..zz"), Some(1));
    }

    #[test]
    fn case_fold_works() {
        assert_eq!(case_fold(b"AbC1"), b"abc1");
        let ac = AhoCorasick::new(vec![b"asyncrat".to_vec(), b"mz".to_vec()]);
        assert_eq!(ac.matched_fold(b"AsyncRAT and MZ and mz"), vec![0, 1]);
        assert_eq!(ac.matched(b"AsyncRAT"), Vec::<usize>::new());
        assert_eq!(ac.matched_fold(b"nothing"), Vec::<usize>::new());
    }
}
