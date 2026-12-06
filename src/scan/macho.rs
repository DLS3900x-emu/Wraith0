//! Minimal Mach-O reader (thin and fat binaries, both byte orders).

use crate::core::entropy;
use crate::scan::models::{BinaryInfo, SectionInfo};

const LC_SEGMENT: u32 = 0x01;
const LC_SYMTAB: u32 = 0x02;
const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_SEGMENT_64: u32 = 0x19;
const LC_MAIN: u32 = 0x8000_0028;
const LC_UNIXTHREAD: u32 = 0x05;

fn r32(d: &[u8], o: usize, le: bool) -> u32 {
    let s = &d[o..o + 4];
    if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    }
}

fn r64(d: &[u8], o: usize, le: bool) -> u64 {
    let s = &d[o..o + 8];
    if le {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }
}

fn cstr(d: &[u8], o: usize) -> String {
    if o >= d.len() {
        return String::new();
    }
    let s = &d[o..];
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

pub fn cpu_name(cpu: u32) -> &'static str {
    match cpu {
        7 => "x86",
        0x0100_0007 => "x86-64",
        12 => "ARM",
        0x0100_000C => "ARM64",
        0x0100_0012 => "PowerPC",
        _ => "unknown",
    }
}

fn filetype_name(t: u32) -> &'static str {
    match t {
        1 => "object",
        2 => "executable",
        6 => "dynamic library",
        8 => "bundle",
        9 => "dynamic linker",
        10 => "dylib stub",
        11 => "dSYM",
        _ => "unknown",
    }
}

/// A parsed Mach-O image.
#[derive(Debug, Clone, Default)]
pub struct MachoFile {
    pub info: BinaryInfo,
    pub cpu: u32,
    pub filetype: u32,
    pub dylibs: Vec<String>,
    pub symbols: Vec<String>,
    pub exported: Vec<String>,
    pub architectures: usize,
}

impl MachoFile {
    pub fn imports_symbol(&self, name: &str) -> bool {
        // Mach-O symbols carry a leading underscore.
        let n = name.strip_prefix('_').unwrap_or(name);
        self.symbols
            .iter()
            .any(|s| s.strip_prefix('_').unwrap_or(s).eq_ignore_ascii_case(n))
    }
}

fn parse_slice(data: &[u8], out: &mut MachoFile) -> Option<()> {
    if data.len() < 32 {
        return None;
    }
    let magic_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let (is64, le) = match magic_le {
        0xFEED_FACE => (false, true),
        0xFEED_FACF => (true, true),
        0xCEFA_EDFE => (false, false),
        0xCFFA_EDFE => (true, false),
        _ => return None,
    };
    let cpu = r32(data, 4, le);
    let filetype = r32(data, 12, le);
    let ncmds = r32(data, 16, le).min(4096) as usize;
    let hdr = if is64 { 32 } else { 28 };
    out.cpu = cpu;
    out.filetype = filetype;
    out.info.arch = cpu_name(cpu).to_string();
    out.info.format = if is64 { "Mach-O 64".into() } else { "Mach-O 32".into() };
    out.info.subsystem = filetype_name(filetype).to_string();
    out.info.is_dll = filetype == 6 || filetype == 8;

    let mut off = hdr;
    for _ in 0..ncmds {
        if off + 8 > data.len() {
            break;
        }
        let cmd = r32(data, off, le);
        let cmdsize = r32(data, off + 4, le) as usize;
        if cmdsize < 8 || off + cmdsize > data.len() {
            break;
        }
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                let (segname_off, nsects_off, sect_off, sect_size) =
                    if is64 { (off + 8, off + 64, off + 72, 80) } else { (off + 8, off + 48, off + 56, 68) };
                let segname = cstr(data, segname_off);
                let nsects = r32(data, nsects_off, le).min(256) as usize;
                for i in 0..nsects {
                    let so = sect_off + i * sect_size;
                    if so + sect_size > data.len() {
                        break;
                    }
                    let name = cstr(data, so);
                    let (size, fileoff) = if is64 {
                        (r64(data, so + 40, le) as usize, r64(data, so + 48, le) as usize)
                    } else {
                        (r32(data, so + 32, le) as usize, r32(data, so + 36, le) as usize)
                    };
                    let end = fileoff.saturating_add(size).min(data.len());
                    let ent = if fileoff < end { entropy::shannon(&data[fileoff..end.min(fileoff + (1 << 20))]) } else { 0.0 };
                    out.info.sections.push(SectionInfo {
                        name: format!("{},{}", segname, name),
                        virtual_size: size as u64,
                        raw_size: size as u64,
                        entropy: ent,
                        flags: Vec::new(),
                    });
                }
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB => {
                if cmdsize > 24 {
                    let name = cstr(data, off + 24);
                    if !name.is_empty() {
                        out.dylibs.push(name);
                    }
                }
            }
            LC_SYMTAB => {
                let symoff = r32(data, off + 8, le) as usize;
                let nsyms = r32(data, off + 12, le).min(200_000) as usize;
                let stroff = r32(data, off + 16, le) as usize;
                let strsize = r32(data, off + 20, le) as usize;
                let strs = data.get(stroff..stroff.saturating_add(strsize)).unwrap_or(&[]);
                let entsize = if is64 { 16 } else { 12 };
                for i in 0..nsyms {
                    let o = symoff + i * entsize;
                    if o + entsize > data.len() {
                        break;
                    }
                    let strx = r32(data, o, le) as usize;
                    let ntype = data[o + 4];
                    let name = cstr(strs, strx);
                    if name.is_empty() {
                        continue;
                    }
                    let kind = ntype & 0x0e;
                    if kind == 0 {
                        out.symbols.push(name);
                    } else if kind == 0x0e {
                        out.exported.push(name);
                    }
                }
            }
            LC_MAIN => {
                out.info.entry_point = r64(data, off + 8, le);
            }
            LC_UNIXTHREAD => {}
            _ => {}
        }
        off += cmdsize;
    }
    Some(())
}

/// Parse a thin or fat Mach-O image.
pub fn parse(data: &[u8]) -> Option<MachoFile> {
    if data.len() < 8 {
        return None;
    }
    let mut out = MachoFile::default();
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if magic == 0xCAFE_BABE || magic == 0xBEBA_FECA {
        let n = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
        if n == 0 || n > 32 {
            return None;
        }
        let mut first = true;
        for i in 0..n {
            let o = 8 + i * 20;
            if o + 20 > data.len() {
                break;
            }
            let off = u32::from_be_bytes([data[o + 8], data[o + 9], data[o + 10], data[o + 11]]) as usize;
            let size = u32::from_be_bytes([data[o + 12], data[o + 13], data[o + 14], data[o + 15]]) as usize;
            let end = off.saturating_add(size).min(data.len());
            if off >= end {
                continue;
            }
            let mut part = MachoFile::default();
            if parse_slice(&data[off..end], &mut part).is_some() {
                out.symbols.extend(part.symbols);
                out.exported.extend(part.exported);
                out.dylibs.extend(part.dylibs);
                out.info.sections.extend(part.info.sections);
                if first {
                    out.cpu = part.cpu;
                    out.filetype = part.filetype;
                    out.info.arch = part.info.arch;
                    out.info.format = format!("Mach-O fat ({} arch)", n);
                    out.info.subsystem = part.info.subsystem;
                    out.info.is_dll = part.info.is_dll;
                    out.info.entry_point = part.info.entry_point;
                    first = false;
                }
            }
            out.architectures += 1;
        }
        if out.architectures == 0 {
            return None;
        }
    } else {
        parse_slice(data, &mut out)?;
        out.architectures = 1;
    }
    out.info.imports = out.symbols.clone();
    out.info.exports = out.exported.clone();
    out.info.libraries = out.dylibs.clone();
    out.info.entropy = entropy::shannon(&data[..data.len().min(1 << 20)]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_macho(imports: &[&str], exports: &[&str], dylibs: &[&str]) -> Vec<u8> {
        let mut strs = vec![0u8];
        let mut nlist = Vec::new();
        let add = |name: &str, defined: bool, strs: &mut Vec<u8>, nlist: &mut Vec<u8>| {
            let off = strs.len() as u32;
            strs.extend_from_slice(name.as_bytes());
            strs.push(0);
            nlist.extend_from_slice(&off.to_le_bytes());
            nlist.push(if defined { 0x0f } else { 0x01 });
            nlist.push(1);
            nlist.extend_from_slice(&0u16.to_le_bytes());
            nlist.extend_from_slice(&0u64.to_le_bytes());
        };
        for n in imports {
            add(n, false, &mut strs, &mut nlist);
        }
        for n in exports {
            add(n, true, &mut strs, &mut nlist);
        }
        let mut cmds = Vec::new();
        for d in dylibs {
            let mut c = Vec::new();
            let name_off = 24u32;
            c.extend_from_slice(&LC_LOAD_DYLIB.to_le_bytes());
            c.extend_from_slice(&(name_off + d.len() as u32 + 1 + 7).to_le_bytes());
            c.extend_from_slice(&(name_off + d.len() as u32 + 1 + 7).to_le_bytes());
            c.extend_from_slice(&2u32.to_le_bytes());
            c.extend_from_slice(&1u32.to_le_bytes());
            c.extend_from_slice(&name_off.to_le_bytes());
            c.extend_from_slice(d.as_bytes());
            c.push(0);
            while c.len() % 8 != 0 {
                c.push(0);
            }
            let len = c.len();
            c[4..8].copy_from_slice(&(len as u32).to_le_bytes());
            cmds.extend_from_slice(&c);
        }
        // One 64-bit segment with a single section so section parsing is exercised.
        let mut seg = Vec::new();
        seg.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        seg.resize(72 + 80, 0);
        seg[8..16].copy_from_slice(b"__TEXT\0\0");
        seg[64..68].copy_from_slice(&1u32.to_le_bytes()); // nsects
        seg[72..80].copy_from_slice(b"__text\0\0");
        seg[72 + 40..72 + 48].copy_from_slice(&0x10u64.to_le_bytes()); // size
        seg[72 + 48..72 + 56].copy_from_slice(&0x200u64.to_le_bytes()); // fileoff
        let seg_len = seg.len();
        seg[4..8].copy_from_slice(&(seg_len as u32).to_le_bytes());
        cmds.extend_from_slice(&seg);
        let symtab_off_placeholder = 0u32;
        let mut sym = Vec::new();
        sym.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        sym.extend_from_slice(&24u32.to_le_bytes());
        sym.extend_from_slice(&symtab_off_placeholder.to_le_bytes());
        sym.extend_from_slice(&((imports.len() + exports.len()) as u32).to_le_bytes());
        sym.extend_from_slice(&0u32.to_le_bytes()); // stroff
        sym.extend_from_slice(&(strs.len() as u32).to_le_bytes());
        cmds.extend_from_slice(&sym);
        let mut m = Vec::new();
        m.extend_from_slice(&0xFEED_FACFu32.to_le_bytes());
        m.extend_from_slice(&0x0100_0007u32.to_le_bytes());
        m.extend_from_slice(&3u32.to_le_bytes());
        m.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        m.extend_from_slice(&3u32.to_le_bytes()); // ncmds
        m.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&cmds);
        // Patch the symtab offsets now that the header size is known.
        let symcmd = m.len() - 24;
        let sym_off = m.len() as u32;
        m.extend_from_slice(&nlist);
        let str_off = m.len() as u32;
        m[symcmd + 8..symcmd + 12].copy_from_slice(&sym_off.to_le_bytes());
        m[symcmd + 16..symcmd + 20].copy_from_slice(&str_off.to_le_bytes());
        m.extend_from_slice(&strs);
        m.resize(m.len() + 0x200, 0);
        m
    }

    #[test]
    fn parses_thin_binary() {
        let data = build_macho(&["_socket", "_connect", "_fork"], &["_main"], &["/usr/lib/libSystem.B.dylib"]);
        let m = parse(&data).unwrap();
        assert_eq!(m.info.arch, "x86-64");
        assert_eq!(m.info.format, "Mach-O 64");
        assert_eq!(m.info.subsystem, "executable");
        assert!(m.imports_symbol("socket"));
        assert!(m.imports_symbol("_connect"));
        assert!(!m.imports_symbol("ptrace"));
        assert_eq!(m.exported, vec!["_main"]);
        assert_eq!(m.dylibs, vec!["/usr/lib/libSystem.B.dylib"]);
        assert!(m.info.sections.iter().any(|s| s.name == "__TEXT,__text"));
    }

    #[test]
    fn parses_fat_binary() {
        let thin = build_macho(&["_socket"], &["_main"], &["/usr/lib/libSystem.B.dylib"]);
        let mut fat = Vec::new();
        fat.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        fat.extend_from_slice(&1u32.to_be_bytes());
        fat.extend_from_slice(&0x0100_0007u32.to_be_bytes());
        fat.extend_from_slice(&3u32.to_be_bytes());
        fat.extend_from_slice(&28u32.to_be_bytes());
        fat.extend_from_slice(&(thin.len() as u32).to_be_bytes());
        fat.extend_from_slice(&12u32.to_be_bytes());
        fat.extend_from_slice(&thin);
        let m = parse(&fat).unwrap();
        assert_eq!(m.architectures, 1);
        assert!(m.info.format.starts_with("Mach-O fat"));
        assert!(m.imports_symbol("socket"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(b"").is_none());
        assert!(parse(&[0u8; 64]).is_none());
        let mut bad = vec![0u8; 64];
        bad[..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        bad[4..8].copy_from_slice(&0u32.to_be_bytes());
        assert!(parse(&bad).is_none());
        let mut trunc = build_macho(&["_socket"], &[], &[]);
        trunc.truncate(40);
        let _ = parse(&trunc);
    }
}
