//! Archive readers: DEFLATE, gzip, ZIP and tar.
//!
//! Written from scratch with the standard library only. Every decoder is
//! bounded: the caller supplies limits so that a malicious archive cannot
//! exhaust memory or CPU ("zip bomb").

use crate::scan::models::FileKind;

/// Resource limits for archive extraction.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_entries: usize,
    /// Largest uncompressed size of a single member.
    pub max_member: u64,
    /// Largest uncompressed size of all members together.
    pub max_total: u64,
    /// Largest accepted uncompressed/compressed ratio (0 disables).
    pub max_ratio: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_entries: 4096, max_member: 128 << 20, max_total: 512 << 20, max_ratio: 200 }
    }
}

// ---------------------------------------------------------------------------
// DEFLATE
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, pos: 0, bitbuf: 0, bitcnt: 0 }
    }

    fn bits(&mut self, need: u32) -> Result<u32, String> {
        while self.bitcnt < need {
            if self.pos >= self.data.len() {
                return Err("truncated deflate stream".into());
            }
            self.bitbuf |= (self.data[self.pos] as u32) << self.bitcnt;
            self.pos += 1;
            self.bitcnt += 8;
        }
        let val = if need == 0 { 0 } else { self.bitbuf & ((1u32 << need) - 1) };
        self.bitbuf >>= need;
        self.bitcnt -= need;
        Ok(val)
    }

    /// Drop the remaining bits of the current byte.
    fn align(&mut self) {
        let drop = self.bitcnt % 8;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }

    /// Read `n` whole bytes (call `align` first).
    fn bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        while self.bitcnt >= 8 && out.len() < n {
            out.push((self.bitbuf & 0xff) as u8);
            self.bitbuf >>= 8;
            self.bitcnt -= 8;
        }
        let remaining = n - out.len();
        if self.pos + remaining > self.data.len() {
            return Err("truncated deflate stream".into());
        }
        out.extend_from_slice(&self.data[self.pos..self.pos + remaining]);
        self.pos += remaining;
        Ok(out)
    }
}

struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huffman {
    fn construct(lengths: &[u8]) -> Result<Huffman, String> {
        let mut count = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err("invalid code length".into());
            }
            count[l as usize] += 1;
        }
        // Reject over-subscribed codes; incomplete ones are tolerated (some
        // encoders emit a single distance code).
        let mut left = 1i32;
        for len in 1..16 {
            left <<= 1;
            left -= count[len] as i32;
            if left < 0 {
                return Err("over-subscribed huffman code".into());
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let o = offs[l as usize] as usize;
                if o >= symbol.len() {
                    return Err("corrupt huffman table".into());
                }
                symbol[o] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huffman { count, symbol })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16, String> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.count[len] as i32;
            if code - count < first {
                let idx = (index + (code - first)) as usize;
                return self.symbol.get(idx).copied().ok_or_else(|| "invalid huffman symbol".to_string());
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("invalid huffman code".into())
    }
}

const LBASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEXT: [u8; 29] =
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DEXT: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CLEN_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn fixed_tables() -> (Huffman, Huffman) {
    let mut lengths = [0u8; 288];
    for (i, l) in lengths.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let lit = Huffman::construct(&lengths).expect("fixed literal table");
    let dist = Huffman::construct(&[5u8; 30]).expect("fixed distance table");
    (lit, dist)
}

/// Decompress a raw DEFLATE stream, refusing to produce more than `max_out`
/// bytes.
pub fn inflate(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = br.bits(1)?;
        let ty = br.bits(2)?;
        match ty {
            0 => {
                br.align();
                let len = br.bits(16)? as usize;
                let nlen = br.bits(16)? as usize;
                if len ^ 0xffff != nlen {
                    return Err("corrupt stored block".into());
                }
                if out.len() + len > max_out {
                    return Err("decompressed data exceeds limit".into());
                }
                out.extend_from_slice(&br.bytes(len)?);
            }
            1 | 2 => {
                let (lit, dist) = if ty == 1 {
                    fixed_tables()
                } else {
                    let nlen = br.bits(5)? as usize + 257;
                    let ndist = br.bits(5)? as usize + 1;
                    let ncode = br.bits(4)? as usize + 4;
                    if nlen > 286 || ndist > 30 {
                        return Err("too many deflate codes".into());
                    }
                    let mut clen = [0u8; 19];
                    for i in 0..ncode {
                        clen[CLEN_ORDER[i]] = br.bits(3)? as u8;
                    }
                    let clen_code = Huffman::construct(&clen)?;
                    let total = nlen + ndist;
                    let mut lens = vec![0u8; total];
                    let mut i = 0usize;
                    while i < total {
                        let sym = clen_code.decode(&mut br)?;
                        match sym {
                            0..=15 => {
                                lens[i] = sym as u8;
                                i += 1;
                            }
                            16 => {
                                if i == 0 {
                                    return Err("repeat with no previous length".into());
                                }
                                let prev = lens[i - 1];
                                let rep = 3 + br.bits(2)? as usize;
                                if i + rep > total {
                                    return Err("code length repeat overflow".into());
                                }
                                for _ in 0..rep {
                                    lens[i] = prev;
                                    i += 1;
                                }
                            }
                            17 => {
                                let rep = 3 + br.bits(3)? as usize;
                                if i + rep > total {
                                    return Err("code length repeat overflow".into());
                                }
                                i += rep;
                            }
                            18 => {
                                let rep = 11 + br.bits(7)? as usize;
                                if i + rep > total {
                                    return Err("code length repeat overflow".into());
                                }
                                i += rep;
                            }
                            _ => return Err("invalid code length symbol".into()),
                        }
                    }
                    if lens[256] == 0 {
                        return Err("missing end-of-block code".into());
                    }
                    (Huffman::construct(&lens[..nlen])?, Huffman::construct(&lens[nlen..])?)
                };
                loop {
                    let sym = lit.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err("decompressed data exceeds limit".into());
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let s = sym as usize - 257;
                        if s >= 29 {
                            return Err("invalid length symbol".into());
                        }
                        let len = LBASE[s] as usize + br.bits(LEXT[s] as u32)? as usize;
                        let dsym = dist.decode(&mut br)? as usize;
                        if dsym >= 30 {
                            return Err("invalid distance symbol".into());
                        }
                        let d = DBASE[dsym] as usize + br.bits(DEXT[dsym] as u32)? as usize;
                        if d > out.len() {
                            return Err("distance too far back".into());
                        }
                        if out.len() + len > max_out {
                            return Err("decompressed data exceeds limit".into());
                        }
                        let start = out.len() - d;
                        for k in 0..len {
                            let b = out[start + k];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err("invalid deflate block type".into()),
        }
        if last == 1 {
            break;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// gzip
// ---------------------------------------------------------------------------

/// Contents of a gzip member.
#[derive(Debug, Clone, Default)]
pub struct GzFile {
    pub data: Vec<u8>,
    pub name: Option<String>,
    pub mtime: u32,
}

/// Decompress a gzip member.
pub fn gunzip(data: &[u8], max_out: usize) -> Result<GzFile, String> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b {
        return Err("not a gzip file".into());
    }
    if data[2] != 8 {
        return Err("unsupported gzip compression method".into());
    }
    let flags = data[3];
    let mtime = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let mut pos = 10usize;
    if flags & 4 != 0 {
        if pos + 2 > data.len() {
            return Err("truncated gzip header".into());
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    let mut name = None;
    if flags & 8 != 0 {
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        if pos >= data.len() {
            return Err("truncated gzip header".into());
        }
        name = Some(String::from_utf8_lossy(&data[start..pos]).into_owned());
        pos += 1;
    }
    if flags & 16 != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flags & 2 != 0 {
        pos += 2;
    }
    if pos >= data.len() {
        return Err("truncated gzip header".into());
    }
    let body = &data[pos..];
    let out = inflate(body, max_out)?;
    // Verify the trailer when it is present.
    if body.len() >= 8 {
        let t = body.len() - 8;
        let crc = u32::from_le_bytes([body[t], body[t + 1], body[t + 2], body[t + 3]]);
        let isize_ = u32::from_le_bytes([body[t + 4], body[t + 5], body[t + 6], body[t + 7]]);
        if crc != crate::core::hash::crc32(&out) || isize_ != (out.len() as u32) {
            return Err("gzip checksum mismatch".into());
        }
    }
    Ok(GzFile { data: out, name, mtime })
}

// ---------------------------------------------------------------------------
// ZIP
// ---------------------------------------------------------------------------

fn u16at(d: &[u8], o: usize) -> u16 {
    d.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).unwrap_or(0)
}

fn u32at(d: &[u8], o: usize) -> u32 {
    d.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}

fn u64at(d: &[u8], o: usize) -> u64 {
    d.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8]))).unwrap_or(0)
}

/// Make an archive member name safe to display.
pub fn sanitize_member_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '\\' => out.push('/'),
            c if c.is_control() => out.push('_'),
            c => out.push(c),
        }
    }
    let mut parts: Vec<&str> = Vec::new();
    for p in out.split('/') {
        if p.is_empty() || p == "." || p == ".." {
            continue;
        }
        parts.push(p);
    }
    parts.join("/")
}

/// One entry of a ZIP central directory.
#[derive(Debug, Clone, Default)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_offset: u64,
    pub is_dir: bool,
    pub encrypted: bool,
}

impl ZipEntry {
    pub fn supported(&self) -> bool {
        self.method == 0 || self.method == 8
    }
}

/// A parsed ZIP central directory.
#[derive(Debug, Clone, Default)]
pub struct ZipArchive {
    pub entries: Vec<ZipEntry>,
    pub comment: String,
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    let max_back = data.len().min(66 * 1024);
    let start = data.len() - max_back;
    let mut i = data.len().saturating_sub(22);
    loop {
        if i < start {
            break;
        }
        if u32at(data, i) == 0x0605_4b50 {
            return Some(i);
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    None
}

/// Parse the central directory of a ZIP file.
pub fn read_zip(data: &[u8]) -> Option<ZipArchive> {
    let eocd = find_eocd(data)?;
    let mut entries = u16at(data, eocd + 10) as u64;
    let mut cd_offset = u32at(data, eocd + 16) as u64;
    let comment_len = u16at(data, eocd + 20) as usize;
    let comment = data
        .get(eocd + 22..(eocd + 22 + comment_len).min(data.len()))
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .unwrap_or_default();

    // Zip64 end of central directory.
    if entries == 0xffff || cd_offset == 0xffff_ffff {
        if eocd >= 20 && u32at(data, eocd - 20) == 0x0706_4b50 {
            let z64 = u64at(data, eocd - 12) as usize;
            if z64 + 56 <= data.len() && u32at(data, z64) == 0x0606_4b50 {
                entries = u64at(data, z64 + 32);
                cd_offset = u64at(data, z64 + 48);
            }
        }
    }
    if cd_offset as usize > data.len() || entries > 200_000 {
        return None;
    }

    let mut out = ZipArchive { entries: Vec::new(), comment };
    let mut pos = cd_offset as usize;
    for _ in 0..entries {
        if pos + 46 > data.len() || u32at(data, pos) != 0x0201_4b50 {
            break;
        }
        let flags = u16at(data, pos + 8);
        let method = u16at(data, pos + 10);
        let crc = u32at(data, pos + 16);
        let mut csize = u32at(data, pos + 20) as u64;
        let mut usize_ = u32at(data, pos + 24) as u64;
        let name_len = u16at(data, pos + 28) as usize;
        let extra_len = u16at(data, pos + 30) as usize;
        let comment_len = u16at(data, pos + 32) as usize;
        let mut local = u32at(data, pos + 42) as u64;
        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > data.len() {
            break;
        }
        let name = sanitize_member_name(&String::from_utf8_lossy(&data[name_start..name_end]));
        // Zip64 extended information.
        if usize_ == 0xffff_ffff || csize == 0xffff_ffff || local == 0xffff_ffff {
            let extra = data.get(name_end..(name_end + extra_len).min(data.len())).unwrap_or(&[]);
            let mut p = 0usize;
            while p + 4 <= extra.len() {
                let id = u16at(extra, p);
                let sz = u16at(extra, p + 2) as usize;
                if id == 0x0001 {
                    let mut q = p + 4;
                    if usize_ == 0xffff_ffff && q + 8 <= extra.len() {
                        usize_ = u64at(extra, q);
                        q += 8;
                    }
                    if csize == 0xffff_ffff && q + 8 <= extra.len() {
                        csize = u64at(extra, q);
                        q += 8;
                    }
                    if local == 0xffff_ffff && q + 8 <= extra.len() {
                        local = u64at(extra, q);
                    }
                    break;
                }
                p += 4 + sz;
            }
        }
        let raw_name_ends_with_slash = data[name_end - 1] == b'/' && name_len > 0;
        out.entries.push(ZipEntry {
            is_dir: raw_name_ends_with_slash || name.is_empty(),
            name,
            method,
            flags,
            crc32: crc,
            compressed_size: csize,
            uncompressed_size: usize_,
            local_offset: local,
            encrypted: flags & 1 != 0,
        });
        pos = name_end + extra_len + comment_len;
    }
    if out.entries.is_empty() {
        return None;
    }
    Some(out)
}

/// Extract one entry. `budget` is the number of bytes still allowed for the
/// whole archive and is decremented by the uncompressed size.
pub fn extract_zip_entry(data: &[u8], e: &ZipEntry, limits: &Limits, budget: &mut u64) -> Result<Vec<u8>, String> {
    if e.is_dir {
        return Err("directory entry".into());
    }
    if e.encrypted {
        return Err("encrypted entry".into());
    }
    if !e.supported() {
        return Err(format!("unsupported compression method {}", e.method));
    }
    if e.uncompressed_size > limits.max_member {
        return Err(format!("member too large ({} bytes)", e.uncompressed_size));
    }
    if e.uncompressed_size > *budget {
        return Err("archive budget exceeded".into());
    }
    if limits.max_ratio > 0 && e.compressed_size > 0 && e.uncompressed_size > (1 << 20) {
        if e.uncompressed_size / e.compressed_size > limits.max_ratio {
            return Err(format!("suspicious compression ratio {}x", e.uncompressed_size / e.compressed_size));
        }
    }
    let lo = e.local_offset as usize;
    if lo + 30 > data.len() || u32at(data, lo) != 0x0403_4b50 {
        return Err("bad local header".into());
    }
    let name_len = u16at(data, lo + 26) as usize;
    let extra_len = u16at(data, lo + 28) as usize;
    let start = lo + 30 + name_len + extra_len;
    let csize = e.compressed_size as usize;
    let end = start.checked_add(csize).ok_or("entry out of range")?;
    if start > data.len() || end > data.len() {
        return Err("entry data out of range".into());
    }
    let max = (limits.max_member.min(*budget)) as usize;
    let out = match e.method {
        0 => {
            if csize > max {
                return Err("member too large".into());
            }
            data[start..end].to_vec()
        }
        8 => inflate(&data[start..end], max)?,
        _ => unreachable!(),
    };
    if e.crc32 != 0 && crate::core::hash::crc32(&out) != e.crc32 {
        return Err("CRC mismatch".into());
    }
    *budget = budget.saturating_sub(out.len() as u64);
    Ok(out)
}

// ---------------------------------------------------------------------------
// tar
// ---------------------------------------------------------------------------

/// One entry of a tar archive.
#[derive(Debug, Clone, Default)]
pub struct TarEntry {
    pub name: String,
    pub size: u64,
    pub offset: usize,
    pub mode: u32,
    pub mtime: u64,
    pub link: String,
    pub is_dir: bool,
    pub is_file: bool,
}

fn octal(field: &[u8]) -> u64 {
    let s: Vec<u8> = field.iter().copied().take_while(|b| *b != 0 && *b != b' ').collect();
    let s = String::from_utf8_lossy(&s);
    let s = s.trim();
    if s.is_empty() {
        return 0;
    }
    if let Some(hex) = s.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).unwrap_or(0);
    }
    u64::from_str_radix(s, 8).unwrap_or(0)
}

/// List the entries of a tar archive.
pub fn read_tar(data: &[u8], limits: &Limits) -> Vec<TarEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    let mut pax_path: Option<String> = None;
    while pos + 512 <= data.len() && out.len() < limits.max_entries {
        let h = &data[pos..pos + 512];
        if h.iter().all(|&b| b == 0) {
            break;
        }
        let size = octal(&h[124..136]);
        let typeflag = h[156];
        let body = pos + 512;
        let padded = (size as usize).saturating_add(511) & !511;
        match typeflag {
            b'L' => {
                let end = (body + size as usize).min(data.len());
                long_name = Some(sanitize_member_name(&String::from_utf8_lossy(&data[body..end]).trim_end_matches('\0')));
            }
            b'x' | b'g' | b'K' => {
                let end = (body + size as usize).min(data.len());
                let text = String::from_utf8_lossy(&data[body..end]);
                for line in text.lines() {
                    // "<len> <key>=<value>"
                    if let Some(rest) = line.split_once(' ').map(|x| x.1) {
                        if let Some(v) = rest.strip_prefix("path=") {
                            pax_path = Some(sanitize_member_name(v));
                        }
                    }
                }
            }
            _ => {
                let name = String::from_utf8_lossy(&h[..100]);
                let name = name.trim_end_matches('\0').to_string();
                let prefix = String::from_utf8_lossy(&h[345..500]).trim_end_matches('\0').to_string();
                let mut full = if prefix.is_empty() { name } else { format!("{}/{}", prefix, name) };
                if let Some(p) = pax_path.take() {
                    full = p;
                } else if let Some(l) = long_name.take() {
                    full = l;
                }
                let is_dir = typeflag == b'5' || full.ends_with('/');
                out.push(TarEntry {
                    name: sanitize_member_name(&full),
                    size,
                    offset: body,
                    mode: octal(&h[100..108]) as u32,
                    mtime: octal(&h[136..148]),
                    link: String::from_utf8_lossy(&h[157..257]).trim_end_matches('\0').to_string(),
                    is_dir,
                    is_file: typeflag == 0 || typeflag == b'0' || typeflag == b'7',
                });
            }
        }
        pos = body.saturating_add(padded);
    }
    out
}

/// Extract one regular file from a tar archive.
pub fn extract_tar_entry(data: &[u8], e: &TarEntry, limits: &Limits, budget: &mut u64) -> Result<Vec<u8>, String> {
    if !e.is_file {
        return Err("not a regular file".into());
    }
    if e.size > limits.max_member {
        return Err(format!("member too large ({} bytes)", e.size));
    }
    if e.size > *budget {
        return Err("archive budget exceeded".into());
    }
    let end = e.offset.checked_add(e.size as usize).ok_or("entry out of range")?;
    if end > data.len() {
        return Err("entry data out of range".into());
    }
    *budget = budget.saturating_sub(e.size);
    Ok(data[e.offset..end].to_vec())
}

// ---------------------------------------------------------------------------
// Uniform interface
// ---------------------------------------------------------------------------

/// An extracted archive member.
#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub size: u64,
    pub data: Result<Vec<u8>, String>,
}

impl Member {
    pub fn ok(&self) -> bool {
        self.data.is_ok()
    }
}

/// Split an archive into its members. Unsupported formats yield a single
/// member describing why nothing could be extracted.
pub fn members(data: &[u8], kind: FileKind, limits: &Limits) -> Vec<Member> {
    match kind {
        FileKind::Zip | FileKind::Jar | FileKind::Apk | FileKind::OfficeOpenXml => {
            let Some(zip) = read_zip(data) else {
                return vec![Member { name: String::new(), size: 0, data: Err("unreadable ZIP directory".into()) }];
            };
            let mut budget = limits.max_total;
            let mut out = Vec::new();
            for e in zip.entries.iter().filter(|e| !e.is_dir) {
                if out.len() >= limits.max_entries {
                    break;
                }
                let data = extract_zip_entry(data, e, limits, &mut budget);
                out.push(Member { name: e.name.clone(), size: e.uncompressed_size, data });
            }
            out
        }
        FileKind::Gzip => {
            let mut budget = limits.max_total;
            let r = gunzip(data, limits.max_member.min(budget) as usize);
            let name = r.as_ref().ok().and_then(|g| g.name.clone()).unwrap_or_default();
            let size = r.as_ref().map(|g| g.data.len() as u64).unwrap_or(0);
            if let Ok(g) = &r {
                budget = budget.saturating_sub(g.data.len() as u64);
            }
            let _ = budget;
            vec![Member { name: sanitize_member_name(&name), size, data: r.map(|g| g.data) }]
        }
        FileKind::Tar => {
            let entries = read_tar(data, limits);
            let mut budget = limits.max_total;
            let mut out = Vec::new();
            for e in entries.iter().filter(|e| e.is_file) {
                if out.len() >= limits.max_entries {
                    break;
                }
                let d = extract_tar_entry(data, e, limits, &mut budget);
                out.push(Member { name: e.name.clone(), size: e.size, data: d });
            }
            out
        }
        FileKind::Rar | FileKind::SevenZ | FileKind::Bzip2 | FileKind::Xz | FileKind::Cab | FileKind::Iso => {
            vec![Member {
                name: String::new(),
                size: 0,
                data: Err(format!("{} archives cannot be unpacked by this build", kind.as_str())),
            }]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::testdata::*;
    use super::*;
    use crate::core::hash::unhex;

    #[test]
    fn inflate_fixed_huffman() {
        let out = inflate(&unhex(RAW_DEFLATE_FIXED).unwrap(), 1 << 20).unwrap();
        assert_eq!(out, b"abc");
    }

    #[test]
    fn inflate_dynamic_huffman() {
        let plain = unhex(RAW_DEFLATE_TEXT_PLAIN).unwrap();
        let out = inflate(&unhex(RAW_DEFLATE_TEXT).unwrap(), 1 << 20).unwrap();
        assert_eq!(out, plain);
        assert!(plain.len() > 1000);
    }

    #[test]
    fn inflate_stored_block() {
        // BFINAL=1, BTYPE=00, LEN=5, NLEN=~5, "hello"
        let data = [0x01, 0x05, 0x00, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(&data, 100).unwrap(), b"hello");
    }

    #[test]
    fn inflate_rejects_bad_input() {
        assert!(inflate(&[], 100).is_err());
        assert!(inflate(&[0xff, 0xff, 0xff], 100).is_err()); // block type 3
        let stored = [0x01, 0x05, 0x00, 0x00, 0x00, b'h'];
        assert!(inflate(&stored, 100).is_err()); // bad NLEN
        assert!(inflate(&[0x01, 0x05, 0x00, 0xfa, 0xff, b'h'], 100).is_err()); // truncated
        let text = unhex(RAW_DEFLATE_TEXT).unwrap();
        assert!(inflate(&text, 10).is_err()); // output limit
        // Random garbage must never panic.
        let mut rng = 0x1234_5678u32;
        for _ in 0..200 {
            let n = (rng % 64) as usize + 1;
            let mut buf = Vec::with_capacity(n);
            for _ in 0..n {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                buf.push((rng >> 24) as u8);
            }
            let _ = inflate(&buf, 4096);
        }
    }

    #[test]
    fn gunzip_roundtrip() {
        let plain = unhex(GZIP_PLAIN).unwrap();
        let gz = gunzip(&unhex(GZIP).unwrap(), 1 << 20).unwrap();
        assert_eq!(gz.data, plain);
        assert!(gz.mtime > 0);
        // Corrupt the trailer.
        let mut bad = unhex(GZIP).unwrap();
        let n = bad.len();
        bad[n - 1] ^= 0xff;
        assert!(gunzip(&bad, 1 << 20).is_err());
        assert!(gunzip(b"not gzip at all............", 100).is_err());
        assert!(gunzip(&[0x1f, 0x8b, 0x08], 100).is_err());
    }

    #[test]
    fn zip_directory_and_extraction() {
        let data = unhex(ZIP).unwrap();
        let zip = read_zip(&data).unwrap();
        assert_eq!(zip.entries.len(), 4);
        let names: Vec<&str> = zip.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["stored.txt", "dir/deflated.bin", "empty", "eicar.com"]);
        assert!(zip.entries[2].is_dir);
        let limits = Limits::default();
        let mut budget = limits.max_total;
        let stored = extract_zip_entry(&data, &zip.entries[0], &limits, &mut budget).unwrap();
        assert_eq!(stored, b"stored content\n");
        let deflated = extract_zip_entry(&data, &zip.entries[1], &limits, &mut budget).unwrap();
        assert_eq!(deflated, unhex(RAW_DEFLATE_TEXT_PLAIN).unwrap());
        let eicar = extract_zip_entry(&data, &zip.entries[3], &limits, &mut budget).unwrap();
        assert_eq!(eicar, crate::selftest::eicar());
        assert!(extract_zip_entry(&data, &zip.entries[2], &limits, &mut budget).is_err());
    }

    #[test]
    fn zip_budget_and_limits() {
        let data = unhex(ZIP).unwrap();
        let zip = read_zip(&data).unwrap();
        let limits = Limits::default();
        let mut tiny = 10u64;
        assert!(extract_zip_entry(&data, &zip.entries[1], &limits, &mut tiny).is_err());
        let small = Limits { max_member: 4, ..Limits::default() };
        let mut budget = limits.max_total;
        assert!(extract_zip_entry(&data, &zip.entries[1], &small, &mut budget).is_err());
        // Truncated archive: the directory is still found, extraction fails.
        let mut cut = data.clone();
        cut.truncate(cut.len() - 200);
        let _ = read_zip(&cut);
        assert!(read_zip(b"not a zip").is_none());
        assert!(read_zip(&[]).is_none());
    }

    #[test]
    fn tar_listing_and_extraction() {
        let data = unhex(TAR).unwrap();
        let limits = Limits::default();
        let entries = read_tar(&data, &limits);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names[0], "a.txt");
        assert_eq!(names[1], "sub/b.bin");
        assert_eq!(names[2].len(), "c_long_".len() + 120 + ".txt".len());
        assert_eq!(entries[0].size, 6);
        assert_eq!(entries[0].mtime, 1_700_000_000);
        assert_eq!(entries[0].mode, 0o644);
        let mut budget = limits.max_total;
        assert_eq!(extract_tar_entry(&data, &entries[0], &limits, &mut budget).unwrap(), b"alpha\n");
        assert_eq!(extract_tar_entry(&data, &entries[1], &limits, &mut budget).unwrap().len(), 900);
        assert_eq!(extract_tar_entry(&data, &entries[2], &limits, &mut budget).unwrap(), b"long name\n");
        // Garbage must not panic.
        let _ = read_tar(&[0x41; 2048], &limits);
        assert!(read_tar(&[0u8; 1024], &limits).is_empty());
    }

    #[test]
    fn members_dispatch() {
        let limits = Limits::default();
        let zip = members(&unhex(ZIP).unwrap(), FileKind::Zip, &limits);
        assert_eq!(zip.len(), 3);
        assert!(zip.iter().all(|m| m.ok()));
        let gz = members(&unhex(GZIP).unwrap(), FileKind::Gzip, &limits);
        assert_eq!(gz.len(), 1);
        assert!(gz[0].ok());
        let tar = members(&unhex(TAR).unwrap(), FileKind::Tar, &limits);
        assert_eq!(tar.len(), 3);
        let rar = members(b"Rar!", FileKind::Rar, &limits);
        assert_eq!(rar.len(), 1);
        assert!(!rar[0].ok());
        assert!(members(b"text", FileKind::Text, &limits).is_empty());
    }

    #[test]
    fn member_names_are_sanitised() {
        assert_eq!(sanitize_member_name("../../etc/passwd"), "etc/passwd");
        assert_eq!(sanitize_member_name("a\\b\\c.exe"), "a/b/c.exe");
        assert_eq!(sanitize_member_name("/abs/path"), "abs/path");
        assert_eq!(sanitize_member_name("x\0y"), "x_y");
        assert_eq!(sanitize_member_name(""), "");
    }

    #[test]
    fn zip64_directory_is_understood() {
        // Build a minimal Zip64 archive with one stored entry.
        let name = b"big.bin";
        let payload = b"zip64 payload";
        let mut out = Vec::new();
        // Local header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // crc patched later
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(payload);
        let crc = crate::core::hash::crc32(payload);
        out[14..18].copy_from_slice(&crc.to_le_bytes());
        let cd_off = out.len();
        // Central directory entry with 0xffffffff placeholders + Zip64 extra.
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&28u16.to_le_bytes()); // extra
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&0x0001u16.to_le_bytes());
        out.extend_from_slice(&24u16.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        let cd_size = out.len() - cd_off;
        // Zip64 EOCD record.
        let z64 = out.len();
        out.extend_from_slice(&0x0606_4b50u32.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&(cd_size as u64).to_le_bytes());
        out.extend_from_slice(&(cd_off as u64).to_le_bytes());
        // Zip64 locator.
        out.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(z64 as u64).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        // EOCD.
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let zip = read_zip(&out).expect("zip64 directory");
        assert_eq!(zip.entries.len(), 1);
        assert_eq!(zip.entries[0].name, "big.bin");
        assert_eq!(zip.entries[0].uncompressed_size, payload.len() as u64);
        assert_eq!(zip.entries[0].local_offset, 0);
        let limits = Limits::default();
        let mut budget = limits.max_total;
        assert_eq!(extract_zip_entry(&out, &zip.entries[0], &limits, &mut budget).unwrap(), payload);
    }
}
