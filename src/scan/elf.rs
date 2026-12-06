//! Minimal ELF reader (32/64-bit, both byte orders).
//!
//! Only what the heuristics need: dynamic symbols, needed libraries, the
//! interpreter and section names. Every read is bounds-checked.

use crate::core::entropy;
use crate::scan::models::{BinaryInfo, SectionInfo};

fn be16(d: &[u8], o: usize, le: bool) -> u16 {
    let s = &d[o..o + 2];
    if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    }
}

fn be32(d: &[u8], o: usize, le: bool) -> u32 {
    let s = &d[o..o + 4];
    if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    }
}

fn be64(d: &[u8], o: usize, le: bool) -> u64 {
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

pub fn machine_name(m: u16) -> &'static str {
    match m {
        0x02 => "SPARC",
        0x03 => "x86",
        0x08 => "MIPS",
        0x14 => "PowerPC",
        0x15 => "PowerPC64",
        0x16 => "s390",
        0x28 => "ARM",
        0x2A => "SuperH",
        0x32 => "IA-64",
        0x3E => "x86-64",
        0xB7 => "AArch64",
        0xF3 => "RISC-V",
        0x102 => "LoongArch",
        _ => "unknown",
    }
}

fn type_name(t: u16) -> &'static str {
    match t {
        1 => "relocatable",
        2 => "executable",
        3 => "shared object",
        4 => "core dump",
        _ => "unknown",
    }
}

/// A parsed ELF image.
#[derive(Debug, Clone, Default)]
pub struct ElfFile {
    pub info: BinaryInfo,
    pub class: u8,
    pub little_endian: bool,
    pub os_abi: u8,
    pub etype: u16,
    pub machine: u16,
    pub interpreter: Option<String>,
    pub needed: Vec<String>,
    pub soname: Option<String>,
    /// Undefined dynamic symbols (imports).
    pub symbols: Vec<String>,
    /// Defined dynamic symbols (exports).
    pub exported: Vec<String>,
    pub is_static: bool,
}

impl ElfFile {
    pub fn imports_symbol(&self, name: &str) -> bool {
        self.symbols.iter().any(|s| s.eq_ignore_ascii_case(name))
    }
    pub fn imports_at_least(&self, names: &[&str], n: usize) -> bool {
        names.iter().filter(|s| self.imports_symbol(s)).count() >= n
    }
}

struct Sh {
    name: usize,
    shtype: u32,
    offset: usize,
    size: usize,
    link: usize,
    entsize: usize,
}

pub fn parse(data: &[u8]) -> Option<ElfFile> {
    if data.len() < 0x40 || &data[..4] != b"\x7fELF" {
        return None;
    }
    let class = data[4];
    let le = data[5] == 1;
    if class != 1 && class != 2 {
        return None;
    }
    let is64 = class == 2;
    let os_abi = data[7];
    let etype = be16(data, 16, le);
    let machine = be16(data, 18, le);
    let entry = if is64 { be64(data, 24, le) } else { be32(data, 24, le) as u64 };
    let (shoff, shentsize, shnum, shstrndx) = if is64 {
        (be64(data, 0x28, le) as usize, be16(data, 0x3A, le) as usize, be16(data, 0x3C, le) as usize, be16(data, 0x3E, le) as usize)
    } else {
        (be32(data, 0x20, le) as usize, be16(data, 0x2E, le) as usize, be16(data, 0x30, le) as usize, be16(data, 0x32, le) as usize)
    };

    let mut sections = Vec::new();
    for i in 0..shnum.min(4096) {
        let o = shoff.checked_add(i * shentsize)?;
        if o + shentsize > data.len() || shentsize < (if is64 { 64 } else { 40 }) {
            break;
        }
        let (name, shtype, offset, size, link, entsize) = if is64 {
            (
                be32(data, o, le) as usize,
                be32(data, o + 4, le),
                be64(data, o + 24, le) as usize,
                be64(data, o + 32, le) as usize,
                be32(data, o + 40, le) as usize,
                be64(data, o + 56, le) as usize,
            )
        } else {
            (
                be32(data, o, le) as usize,
                be32(data, o + 4, le),
                be32(data, o + 16, le) as usize,
                be32(data, o + 20, le) as usize,
                be32(data, o + 24, le) as usize,
                be32(data, o + 36, le) as usize,
            )
        };
        sections.push(Sh { name, shtype, offset, size, link, entsize });
    }
    let shstr = sections.get(shstrndx).map(|s| (s.offset, s.size)).unwrap_or((0, 0));
    let shstrtab = data.get(shstr.0..shstr.0.saturating_add(shstr.1)).unwrap_or(&[]);
    let name_of = |s: &Sh| cstr(shstrtab, s.name);

    let mut elf = ElfFile {
        class,
        little_endian: le,
        os_abi,
        etype,
        machine,
        ..Default::default()
    };

    // Section names / entropy.
    let mut sinfo = Vec::new();
    for s in &sections {
        if s.shtype == 8 || s.size == 0 {
            continue; // SHT_NOBITS
        }
        let end = s.offset.saturating_add(s.size).min(data.len());
        let ent = if s.offset < end { entropy::shannon(&data[s.offset..end.min(s.offset + (1 << 20))]) } else { 0.0 };
        sinfo.push(SectionInfo {
            name: name_of(s),
            virtual_size: s.size as u64,
            raw_size: s.size as u64,
            entropy: ent,
            flags: Vec::new(),
        });
    }

    for i in 0..sections.len() {
        let s = &sections[i];
        match s.shtype {
            // SHT_DYNSYM
            11 => {
                let Some(strtab) = sections.get(s.link) else { continue };
                let strs = data.get(strtab.offset..strtab.offset.saturating_add(strtab.size)).unwrap_or(&[]);
                let ent = if s.entsize > 0 { s.entsize } else if is64 { 24 } else { 16 };
                let count = (s.size / ent).min(60_000);
                for k in 0..count {
                    let o = s.offset + k * ent;
                    if o + ent > data.len() {
                        break;
                    }
                    let (name_off, shndx) = if is64 {
                        (be32(data, o, le) as usize, be16(data, o + 6, le))
                    } else {
                        (be32(data, o, le) as usize, be16(data, o + 14, le))
                    };
                    let name = cstr(strs, name_off);
                    if name.is_empty() {
                        continue;
                    }
                    if shndx == 0 {
                        elf.symbols.push(name);
                    } else {
                        elf.exported.push(name);
                    }
                }
            }
            // SHT_DYNAMIC
            6 => {
                let Some(strtab) = sections.get(s.link) else { continue };
                let strs = data.get(strtab.offset..strtab.offset.saturating_add(strtab.size)).unwrap_or(&[]);
                let ent = if is64 { 16 } else { 8 };
                let count = (s.size / ent).min(4096);
                for k in 0..count {
                    let o = s.offset + k * ent;
                    if o + ent > data.len() {
                        break;
                    }
                    let (tag, val) = if is64 {
                        (be64(data, o, le) as i64, be64(data, o + 8, le) as usize)
                    } else {
                        (be32(data, o, le) as i32 as i64, be32(data, o + 4, le) as usize)
                    };
                    match tag {
                        0 => break,
                        1 => {
                            let n = cstr(strs, val);
                            if !n.is_empty() {
                                elf.needed.push(n);
                            }
                        }
                        14 => elf.soname = Some(cstr(strs, val)),
                        _ => {}
                    }
                }
            }
            // SHT_PROGBITS named .interp
            1 => {
                if name_of(s) == ".interp" {
                    let end = s.offset.saturating_add(s.size).min(data.len());
                    if s.offset < end {
                        elf.interpreter = Some(cstr(&data[s.offset..end], 0));
                    }
                }
            }
            _ => {}
        }
    }
    elf.is_static = elf.interpreter.is_none() && elf.needed.is_empty();

    let mut info = BinaryInfo {
        format: if is64 { "ELF64".into() } else { "ELF32".into() },
        arch: machine_name(machine).to_string(),
        subsystem: type_name(etype).to_string(),
        compile_time: 0,
        entry_point: entry,
        image_base: 0,
        is_dll: etype == 3,
        is_dotnet: false,
        ..Default::default()
    };
    info.sections = sinfo;
    info.imports = elf.symbols.iter().map(|s| s.clone()).collect();
    info.exports = elf.exported.clone();
    info.libraries = elf.needed.clone();
    info.entropy = entropy::shannon(&data[..data.len().min(1 << 20)]);
    if let Some(i) = &elf.interpreter {
        info.notes.push(format!("interpreter {}", i));
    }
    if let Some(s) = &elf.soname {
        info.notes.push(format!("soname {}", s));
    }
    if elf.is_static {
        info.notes.push("statically linked".into());
    }
    if elf.os_abi == 9 || elf.os_abi == 3 {
        info.notes.push("Linux ABI".into());
    }
    elf.info = info;
    Some(elf)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny 64-bit little-endian ELF with a dynamic symbol table.
    fn build_elf(imports: &[&str], exports: &[&str], needed: &[&str], with_interp: bool) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut dynstr = vec![0u8];
        let mut dynsym = Vec::new();
        let push_sym = |name: &str, shndx: u16, dynstr: &mut Vec<u8>, dynsym: &mut Vec<u8>| {
            let off = dynstr.len() as u32;
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
            dynsym.extend_from_slice(&off.to_le_bytes());
            dynsym.push(if shndx == 0 { 0x10 } else { 0x11 });
            dynsym.push(0);
            dynsym.extend_from_slice(&shndx.to_le_bytes());
            dynsym.extend_from_slice(&0u64.to_le_bytes());
            dynsym.extend_from_slice(&0u64.to_le_bytes());
        };
        for n in imports {
            push_sym(n, 0, &mut dynstr, &mut dynsym);
        }
        for n in exports {
            push_sym(n, 1, &mut dynstr, &mut dynsym);
        }
        // .dynamic
        let mut dynamic = Vec::new();
        for n in needed {
            let pos = dynstr.len();
            dynstr.extend_from_slice(n.as_bytes());
            dynstr.push(0);
            dynamic.extend_from_slice(&1i64.to_le_bytes());
            dynamic.extend_from_slice(&(pos as u64).to_le_bytes());
        }
        dynamic.extend_from_slice(&0i64.to_le_bytes());
        dynamic.extend_from_slice(&0u64.to_le_bytes());
        let interp = b"/lib64/ld-linux-x86-64.so.2\0".to_vec();

        // Layout: header | shstrtab | interp | dynsym | dynstr | dynamic | shdrs
        let mut out = vec![0u8; 64];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        out[7] = 9;
        out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        out[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        out[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        let shstrtab = b"\0.shstrtab\0.interp\0.dynsym\0.dynstr\0.dynamic\0";
        let mut off = 64usize;
        let mut sec_off = Vec::new();
        let mut blobs: Vec<&[u8]> = vec![shstrtab];
        if with_interp {
            blobs.push(&interp);
        }
        blobs.push(&dynsym);
        blobs.push(&dynstr);
        blobs.push(&dynamic);
        for b in &blobs {
            sec_off.push(off);
            out.extend_from_slice(b);
            while out.len() % 8 != 0 {
                out.push(0);
            }
            off = out.len();
        }
        let shoff = out.len();
        let nsec = 2 + blobs.len();
        let shdr = |out: &mut Vec<u8>, name: u32, ty: u32, o: usize, size: usize, link: u32, entsize: u64| {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&ty.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&(o as u64).to_le_bytes());
            out.extend_from_slice(&(size as u64).to_le_bytes());
            out.extend_from_slice(&link.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&8u64.to_le_bytes());
            out.extend_from_slice(&entsize.to_le_bytes());
        };
        shdr(&mut out, 0, 0, 0, 0, 0, 0);
        shdr(&mut out, 1, 3, sec_off[0], shstrtab.len(), 0, 0);
        let mut i = 0;
        if with_interp {
            shdr(&mut out, 11, 1, sec_off[i + 1], interp.len(), 0, 0);
            i += 1;
        }
        // Section indices: 0 null, 1 shstrtab, then the blobs in order.
        let dynsym_idx = (2 + i + 1) as u32;
        shdr(&mut out, 19, 11, sec_off[i + 1], dynsym.len(), dynsym_idx, 24);
        i += 1;
        shdr(&mut out, 27, 3, sec_off[i + 1], dynstr.len(), 0, 0);
        i += 1;
        shdr(&mut out, 35, 6, sec_off[i + 1], dynamic.len(), dynsym_idx, 16);
        out[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        out[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        out[0x3C..0x3E].copy_from_slice(&(nsec as u16).to_le_bytes());
        out[0x3E..0x40].copy_from_slice(&1u16.to_le_bytes());
        let _ = strtab.pop();
        out
    }

    #[test]
    fn parses_dynamic_symbols() {
        let data = build_elf(&["socket", "connect", "fork", "execve"], &["main"], &["libc.so.6", "libpthread.so.0"], true);
        let elf = parse(&data).unwrap();
        assert_eq!(elf.info.arch, "x86-64");
        assert_eq!(elf.info.format, "ELF64");
        assert_eq!(elf.info.subsystem, "executable");
        assert_eq!(elf.info.entry_point, 0x401000);
        assert!(elf.imports_symbol("SOCKET"));
        assert!(elf.imports_at_least(&["socket", "connect", "ptrace"], 2));
        assert!(!elf.imports_at_least(&["socket", "connect", "ptrace"], 3));
        assert_eq!(elf.exported, vec!["main"]);
        assert_eq!(elf.needed, vec!["libc.so.6", "libpthread.so.0"]);
        assert_eq!(elf.interpreter.as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
        assert!(!elf.is_static);
        assert_eq!(elf.info.libraries.len(), 2);
        assert!(elf.info.sections.iter().any(|s| s.name == ".dynsym"));
    }

    #[test]
    fn static_binary_has_no_interpreter() {
        let data = build_elf(&["_start"], &[], &[], false);
        let elf = parse(&data).unwrap();
        assert!(elf.is_static);
        assert!(elf.interpreter.is_none());
        assert!(elf.info.notes.iter().any(|n| n == "statically linked"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(b"").is_none());
        assert!(parse(b"\x7fELF").is_none());
        assert!(parse(&[0u8; 100]).is_none());
        let mut bad = vec![0u8; 0x40];
        bad[..4].copy_from_slice(b"\x7fELF");
        bad[4] = 7; // invalid class
        assert!(parse(&bad).is_none());
        // Truncated section table must not panic.
        let mut trunc = build_elf(&["a"], &[], &[], false);
        trunc.truncate(0x80);
        let _ = parse(&trunc);
    }

    #[test]
    fn machine_names() {
        assert_eq!(machine_name(0x3E), "x86-64");
        assert_eq!(machine_name(0xB7), "AArch64");
        assert_eq!(machine_name(0x3), "x86");
        assert_eq!(machine_name(1), "unknown");
    }
}
