//! Portable Executable parser.
//!
//! Everything is bounds-checked: the parser never panics on malformed input
//! and returns `None` when the file is not a PE image at all. The result is
//! consumed by the signature engine, the heuristics and the GUI.

use crate::core::entropy;
use crate::core::hash::{hex, md5};
use crate::core::strings;
use crate::scan::models::{BinaryInfo, SectionInfo, Trust};

// Section characteristics
pub const SCN_CNT_CODE: u32 = 0x0000_0020;
pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

// File characteristics
pub const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
pub const IMAGE_FILE_DLL: u16 = 0x2000;
pub const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;

// DLL characteristics
pub const DLL_HIGH_ENTROPY_VA: u16 = 0x0020;
pub const DLL_DYNAMIC_BASE: u16 = 0x0040;
pub const DLL_FORCE_INTEGRITY: u16 = 0x0080;
pub const DLL_NX_COMPAT: u16 = 0x0100;
pub const DLL_NO_SEH: u16 = 0x0400;
pub const DLL_GUARD_CF: u16 = 0x4000;

// COM image flags
pub const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;
pub const COMIMAGE_FLAGS_32BITREQUIRED: u32 = 0x0000_0002;
pub const COMIMAGE_FLAGS_STRONGNAMESIGNED: u32 = 0x0000_0008;
pub const COMIMAGE_FLAGS_NATIVE_ENTRYPOINT: u32 = 0x0000_0010;

#[inline]
pub fn u16le(d: &[u8], o: usize) -> Option<u16> {
    let s = d.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
pub fn u32le(d: &[u8], o: usize) -> Option<u32> {
    let s = d.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
pub fn u64le(d: &[u8], o: usize) -> Option<u64> {
    let s = d.get(o..o.checked_add(8)?)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Convert a relative virtual address to a file offset using a section table.
pub fn rva_to_offset_in(sections: &[PeSection], size_of_headers: u32, rva: u32) -> Option<usize> {
    if rva == 0 {
        return None;
    }
    for s in sections {
        if s.contains_rva(rva) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some(s.raw_offset as usize + delta as usize);
            }
            return None; // inside the virtual-only tail of the section
        }
    }
    if rva < size_of_headers {
        return Some(rva as usize);
    }
    None
}

/// NUL-terminated ASCII/UTF-8 string at `o`, at most `max` bytes long.
pub fn cstr(d: &[u8], o: usize, max: usize) -> Option<String> {
    let slice = d.get(o..)?;
    let end = slice.iter().take(max).position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

/// `count` UTF-16LE code units at `o`.
pub fn utf16le(d: &[u8], o: usize, count: usize) -> String {
    let mut units = Vec::with_capacity(count);
    for i in 0..count {
        if let Some(v) = u16le(d, o + i * 2) {
            units.push(v);
        }
    }
    String::from_utf16_lossy(&units)
}

pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x0166 => "MIPS R4000",
        0x01a2 => "Hitachi SH3",
        0x01c0 | 0x01c2 | 0x01c4 => "ARM",
        0x01f0 | 0x01f1 => "PowerPC",
        0x0200 => "IA-64",
        0x0266 | 0x0268 | 0x0284 | 0x0366 => "MIPS",
        0x5032 => "RISC-V 32",
        0x5064 => "RISC-V 64",
        0x8664 => "x86-64",
        0xaa64 => "ARM64",
        0x0184 => "Alpha",
        0x0288 => "SPARC",
        0x9009 => "M32R",
        _ => "unknown",
    }
}

pub fn subsystem_name(sub: u16) -> &'static str {
    match sub {
        0 => "unknown",
        1 => "native",
        2 => "Windows GUI",
        3 => "Windows console",
        5 => "OS/2 console",
        7 => "POSIX console",
        8 => "Native Win9x",
        9 => "Windows CE GUI",
        10 => "EFI application",
        11 => "EFI boot service driver",
        12 => "EFI runtime driver",
        13 => "EFI ROM image",
        14 => "Xbox",
        16 => "Windows boot application",
        _ => "other",
    }
}

pub fn resource_type_name(id: u16) -> &'static str {
    match id {
        1 => "CURSOR",
        2 => "BITMAP",
        3 => "ICON",
        4 => "MENU",
        5 => "DIALOG",
        6 => "STRING",
        7 => "FONTDIR",
        8 => "FONT",
        9 => "ACCELERATOR",
        10 => "RCDATA",
        11 => "MESSAGETABLE",
        12 => "GROUP_CURSOR",
        14 => "GROUP_ICON",
        16 => "VERSION",
        17 => "DLGINCLUDE",
        19 => "PLUGPLAY",
        20 => "VXD",
        21 => "ANIMATED_CURSOR",
        22 => "ANIMATED_ICON",
        23 => "HTML",
        24 => "MANIFEST",
        _ => "",
    }
}

/// One PE section.
#[derive(Debug, Clone, Default)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

impl PeSection {
    pub fn is_executable(&self) -> bool {
        self.characteristics & SCN_MEM_EXECUTE != 0
    }
    pub fn is_writable(&self) -> bool {
        self.characteristics & SCN_MEM_WRITE != 0
    }
    pub fn is_readable(&self) -> bool {
        self.characteristics & SCN_MEM_READ != 0
    }
    pub fn contains_rva(&self, rva: u32) -> bool {
        let span = self.virtual_size.max(self.raw_size).max(1);
        rva >= self.virtual_address && rva < self.virtual_address.saturating_add(span)
    }
    pub fn flags(&self) -> Vec<&'static str> {
        let mut f = Vec::new();
        if self.characteristics & SCN_CNT_CODE != 0 {
            f.push("code");
        }
        if self.characteristics & SCN_CNT_INITIALIZED_DATA != 0 {
            f.push("data");
        }
        if self.characteristics & SCN_CNT_UNINITIALIZED_DATA != 0 {
            f.push("bss");
        }
        if self.is_readable() {
            f.push("r");
        }
        if self.is_writable() {
            f.push("w");
        }
        if self.is_executable() {
            f.push("x");
        }
        f
    }
}

/// Imports of one DLL.
#[derive(Debug, Clone, Default)]
pub struct PeImport {
    pub dll: String,
    pub functions: Vec<String>,
}

/// One resource leaf.
#[derive(Debug, Clone, Default)]
pub struct PeResource {
    pub type_id: u16,
    pub type_name: String,
    pub name: String,
    pub language: u32,
    pub size: u32,
    pub data_rva: u32,
    /// Raw bytes for RCDATA, VERSION and MANIFEST resources.
    pub data: Option<Vec<u8>>,
}

/// A parsed PE image.
#[derive(Debug, Clone, Default)]
pub struct PeFile {
    pub info: BinaryInfo,
    pub machine: u16,
    pub is_pe32_plus: bool,
    pub timestamp: u32,
    pub characteristics: u16,
    pub dll_characteristics: u16,
    pub subsystem: u16,
    pub entry_point: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImport>,
    pub exports: Vec<String>,
    pub resources: Vec<PeResource>,
    pub has_tls: bool,
    pub tls_callbacks: usize,
    pub has_debug: bool,
    pub pdb_path: Option<String>,
    pub has_signature: bool,
    pub signature_size: u32,
    pub overlay_offset: u64,
    pub overlay_size: u64,
    pub has_clr: bool,
    pub clr_flags: u32,
    pub clr_entry_token: u32,
    pub clr_metadata_rva: u32,
    pub clr_metadata_size: u32,
    pub clr_resources_rva: u32,
    pub clr_resources_size: u32,
    pub clr_strong_name: bool,
    pub has_relocations: bool,
    pub delay_imports: Vec<String>,
    pub has_bound_imports: bool,
    pub rich_header: Option<String>,
    pub entry_section: Option<usize>,
    pub version_info: Vec<(String, String)>,
    pub manifest: Option<String>,
    pub import_count: usize,
    pub e_lfanew: usize,
    pub warnings: Vec<String>,
}

impl PeFile {
    /// Data directory `(rva, size)`.
    pub fn dir(&self, _data: &[u8], _index: usize) -> (u32, u32) {
        (0, 0)
    }

    /// Convert a relative virtual address to a file offset.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        rva_to_offset_in(&self.sections, self.size_of_headers, rva)
    }

    /// True when the image imports `func` from `dll` (case-insensitive).
    pub fn imports_func(&self, dll: &str, func: &str) -> bool {
        self.imports.iter().any(|i| {
            i.dll.eq_ignore_ascii_case(dll) && i.functions.iter().any(|f| f.eq_ignore_ascii_case(func))
        })
    }

    /// True when the image imports `func` from any DLL.
    pub fn imports_any(&self, func: &str) -> bool {
        self.imports.iter().any(|i| i.functions.iter().any(|f| f.eq_ignore_ascii_case(func)))
    }

    /// True when every function in `funcs` is imported (from any DLL).
    pub fn imports_all(&self, funcs: &[&str]) -> bool {
        funcs.iter().all(|f| self.imports_any(f))
    }

    /// True when at least `n` of `funcs` are imported.
    pub fn imports_at_least(&self, funcs: &[&str], n: usize) -> bool {
        funcs.iter().filter(|f| self.imports_any(f)).count() >= n
    }

    /// First import of `func`, formatted as `dll!func`.
    pub fn import_of(&self, func: &str) -> Option<String> {
        for i in &self.imports {
            if let Some(f) = i.functions.iter().find(|f| f.eq_ignore_ascii_case(func)) {
                return Some(format!("{}!{}", i.dll, f));
            }
        }
        None
    }

    pub fn is_dll(&self) -> bool {
        self.characteristics & IMAGE_FILE_DLL != 0
    }

    pub fn is_dotnet(&self) -> bool {
        self.has_clr
    }

    pub fn is_aslr(&self) -> bool {
        self.dll_characteristics & DLL_DYNAMIC_BASE != 0
    }

    pub fn is_nx(&self) -> bool {
        self.dll_characteristics & DLL_NX_COMPAT != 0
    }

    pub fn has_cfg(&self) -> bool {
        self.dll_characteristics & DLL_GUARD_CF != 0
    }

    pub fn has_seh(&self) -> bool {
        self.dll_characteristics & DLL_NO_SEH == 0
    }

    pub fn section_by_name(&self, name: &str) -> Option<&PeSection> {
        self.sections.iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    /// Resources of a given type id.
    pub fn resources_of_type(&self, type_id: u16) -> impl Iterator<Item = &PeResource> {
        self.resources.iter().filter(move |r| r.type_id == type_id)
    }
}

fn detect_packer(data: &[u8], sections: &[PeSection]) -> Option<String> {
    for s in sections {
        let n = s.name.to_ascii_lowercase();
        let p = match n.as_str() {
            "upx0" | "upx1" | "upx2" | ".upx" => "UPX",
            ".themida" | ".winlice" => "Themida/WinLicense",
            ".vmp0" | ".vmp1" | ".vmp2" => "VMProtect",
            ".aspack" | ".adata" => "ASPack",
            ".petite" => "Petite",
            ".mpress1" | ".mpress2" => "MPRESS",
            ".nsp0" | ".nsp1" | ".nsp2" => "NsPack",
            ".enigma1" | ".enigma2" => "Enigma",
            ".boom" => "The Boomerang",
            ".sforce3" => "StarForce",
            ".perplex" => "Perplex",
            ".taz" => "PESpin",
            ".yp" => "Y0da Protector",
            ".packed" | ".pack" => "generic packer",
            ".gentee" => "Gentee",
            ".neolit" => "NeoLite",
            ".svkp" => "SVKP",
            ".pklstb" => "PKLite",
            ".ccg" => "CCG",
            ".rmnet" => "RMNet",
            ".spack" => "Simple Pack",
            ".mackt" => "ImpRec",
            ".didata" => "DI Data",
            ".sdata" => "Stone",
            _ => continue,
        };
        return Some(p.to_string());
    }
    if strings::find_bytes(&data[..data.len().min(1 << 20)], b"UPX!").is_some() {
        return Some("UPX".into());
    }
    None
}

/// Extract `key = value` pairs from a `VS_VERSION_INFO` resource.
pub fn parse_version_info(data: &[u8]) -> Vec<(String, String)> {
    const KEYS: &[&str] = &[
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "InternalName",
        "LegalCopyright",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
    ];
    let mut out = Vec::new();
    for key in KEYS {
        let mut needle = Vec::with_capacity(key.len() * 2 + 2);
        for u in key.encode_utf16() {
            needle.extend_from_slice(&u.to_le_bytes());
        }
        needle.extend_from_slice(&[0, 0]);
        if let Some(pos) = strings::find_bytes(data, &needle) {
            // The value follows the key's NUL terminator after padding to a
            // 32-bit boundary.
            let mut v = pos + needle.len();
            v = (v + 3) & !3;
            let mut units = Vec::new();
            while v + 1 < data.len() {
                let u = u16::from_le_bytes([data[v], data[v + 1]]);
                if u == 0 {
                    break;
                }
                units.push(u);
                v += 2;
                if units.len() > 256 {
                    break;
                }
            }
            let value = String::from_utf16_lossy(&units);
            let value = value.trim().to_string();
            if !value.is_empty() {
                out.push((key.to_string(), value));
            }
        }
    }
    out
}

/// Parse the "Rich" header left by the Microsoft linker.
fn parse_rich_header(data: &[u8], e_lfanew: usize) -> Option<String> {
    let end = e_lfanew.min(data.len());
    if end < 0x40 {
        return None;
    }
    let region = &data[0x40..end];
    let rich = region.windows(4).rposition(|w| w == b"Rich")?;
    let key = u32le(region, rich + 4)?;
    let dans = key ^ 0x536e_6144; // "DanS"
    let dans_bytes = dans.to_le_bytes();
    let mut start = None;
    let mut i = rich;
    while i >= 4 {
        i -= 4;
        if region[i..i + 4] == dans_bytes {
            start = Some(i);
            break;
        }
    }
    let start = start?;
    let mut parts = Vec::new();
    let mut p = start + 16; // skip "DanS" and three padding dwords
    while p + 8 <= rich && parts.len() < 64 {
        let id = u32le(region, p)? ^ key;
        let count = u32le(region, p + 4)? ^ key;
        let product = (id >> 16) as u16;
        let build = (id & 0xffff) as u16;
        parts.push(format!("{}.{}:{}", product, build, count));
        p += 8;
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

struct Parsed {
    pe: PeFile,
    dirs: Vec<(u32, u32)>,
}

/// Parse a PE image.
pub fn parse(data: &[u8]) -> Option<PeFile> {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32le(data, 0x3c)? as usize;
    if e_lfanew.checked_add(24)? > data.len() || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    let machine = u16le(data, coff)?;
    let num_sections = u16le(data, coff + 2)? as usize;
    let timestamp = u32le(data, coff + 4)?;
    let size_opt = u16le(data, coff + 16)? as usize;
    let characteristics = u16le(data, coff + 18)?;
    let opt = coff + 20;
    let magic = u16le(data, opt)?;
    let is_plus = match magic {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };

    let mut pe = PeFile {
        machine,
        is_pe32_plus: is_plus,
        timestamp,
        characteristics,
        e_lfanew,
        ..Default::default()
    };

    pe.entry_point = u32le(data, opt + 16).unwrap_or(0);
    if is_plus {
        pe.image_base = u64le(data, opt + 24).unwrap_or(0);
    } else {
        pe.image_base = u32le(data, opt + 28).unwrap_or(0) as u64;
    }
    pe.section_alignment = u32le(data, opt + 32).unwrap_or(0x1000);
    pe.file_alignment = u32le(data, opt + 36).unwrap_or(0x200);
    pe.size_of_image = u32le(data, opt + 56).unwrap_or(0);
    pe.size_of_headers = u32le(data, opt + 60).unwrap_or(0);
    pe.checksum = u32le(data, opt + 64).unwrap_or(0);
    pe.subsystem = u16le(data, opt + 68).unwrap_or(0);
    pe.dll_characteristics = u16le(data, opt + 70).unwrap_or(0);

    let dd = opt + if is_plus { 112 } else { 96 };
    let num_dirs = u32le(data, dd - 4).unwrap_or(0).min(16) as usize;
    let mut dirs: Vec<(u32, u32)> = Vec::with_capacity(16);
    for i in 0..num_dirs {
        let rva = u32le(data, dd + i * 8).unwrap_or(0);
        let size = u32le(data, dd + i * 8 + 4).unwrap_or(0);
        dirs.push((rva, size));
    }
    while dirs.len() < 16 {
        dirs.push((0, 0));
    }

    // Section table.
    let sec_table = opt + size_opt;
    for i in 0..num_sections.min(96) {
        let o = sec_table + i * 40;
        if o + 40 > data.len() {
            pe.warnings.push("section table truncated".into());
            break;
        }
        let raw_name = &data[o..o + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        let virtual_size = u32le(data, o + 8).unwrap_or(0);
        let virtual_address = u32le(data, o + 12).unwrap_or(0);
        let raw_size = u32le(data, o + 16).unwrap_or(0);
        let raw_offset = u32le(data, o + 20).unwrap_or(0);
        let chars = u32le(data, o + 36).unwrap_or(0);
        let start = raw_offset as usize;
        let end = start.saturating_add(raw_size as usize).min(data.len());
        let ent = if start < end {
            let slice = &data[start..end];
            if slice.len() > 4 << 20 {
                entropy::shannon(&slice[..4 << 20])
            } else {
                entropy::shannon(slice)
            }
        } else {
            0.0
        };
        pe.sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            characteristics: chars,
            entropy: ent,
        });
    }

    let parsed = Parsed { pe, dirs };
    Some(finish(data, parsed))
}

fn finish(data: &[u8], parsed: Parsed) -> PeFile {
    let Parsed { mut pe, dirs } = parsed;
    let dir = |i: usize| dirs.get(i).copied().unwrap_or((0, 0));

    // ---- imports ----------------------------------------------------------
    let (imp_rva, _) = dir(1);
    if imp_rva != 0 {
        if let Some(base) = pe.rva_to_offset(imp_rva) {
            let mut total = 0usize;
            for i in 0..512 {
                let o = base + i * 20;
                if o + 20 > data.len() {
                    break;
                }
                let oft = u32le(data, o).unwrap_or(0);
                let name_rva = u32le(data, o + 12).unwrap_or(0);
                let first_thunk = u32le(data, o + 16).unwrap_or(0);
                if oft == 0 && name_rva == 0 && first_thunk == 0 {
                    break;
                }
                let Some(name_off) = pe.rva_to_offset(name_rva) else { continue };
                let dll = cstr(data, name_off, 128).unwrap_or_default();
                if dll.is_empty() {
                    continue;
                }
                let thunk_rva = if oft != 0 { oft } else { first_thunk };
                let Some(mut t) = pe.rva_to_offset(thunk_rva) else { continue };
                let step = if pe.is_pe32_plus { 8 } else { 4 };
                let high = if pe.is_pe32_plus { 1u64 << 63 } else { 1u64 << 31 };
                let mut funcs = Vec::new();
                for _ in 0..8192 {
                    let val = if pe.is_pe32_plus {
                        u64le(data, t)
                    } else {
                        u32le(data, t).map(|v| v as u64)
                    };
                    let Some(val) = val else { break };
                    if val == 0 {
                        break;
                    }
                    t += step;
                    if val & high != 0 {
                        funcs.push(format!("ord{}", val & 0xffff));
                        continue;
                    }
                    if let Some(hn) = pe.rva_to_offset(val as u32) {
                        if let Some(n) = cstr(data, hn + 2, 256) {
                            funcs.push(n);
                        }
                    }
                }
                total += funcs.len();
                pe.imports.push(PeImport { dll, functions: funcs });
                if total > 20_000 {
                    pe.warnings.push("import table truncated".into());
                    break;
                }
            }
            pe.import_count = total;
        }
    }

    // ---- exports ----------------------------------------------------------
    let (exp_rva, _) = dir(0);
    if exp_rva != 0 {
        if let Some(base) = pe.rva_to_offset(exp_rva) {
            let num_names = u32le(data, base + 24).unwrap_or(0).min(4096) as usize;
            let names_rva = u32le(data, base + 32).unwrap_or(0);
            if let Some(names_off) = pe.rva_to_offset(names_rva) {
                for i in 0..num_names {
                    let name_ptr = u32le(data, names_off + i * 4).unwrap_or(0);
                    if let Some(o) = pe.rva_to_offset(name_ptr) {
                        if let Some(n) = cstr(data, o, 256) {
                            pe.exports.push(n);
                        }
                    }
                }
            }
        }
    }

    // ---- resources --------------------------------------------------------
    let (res_rva, _) = dir(2);
    if res_rva != 0 {
        if let Some(base) = pe.rva_to_offset(res_rva) {
            let mut ctx = (0u16, String::new(), String::new(), 0u32);
            walk_resources(data, &pe.sections, pe.size_of_headers, base, base, 0, &mut ctx, &mut pe.resources);
        }
    }
    for r in &pe.resources {
        if r.type_id == 16 {
            if let Some(d) = &r.data {
                pe.version_info = parse_version_info(d);
            }
        } else if r.type_id == 24 {
            if let Some(d) = &r.data {
                pe.manifest = Some(String::from_utf8_lossy(d).into_owned());
            }
        }
    }

    // ---- debug ------------------------------------------------------------
    let (dbg_rva, dbg_size) = dir(6);
    if dbg_rva != 0 && dbg_size > 0 {
        pe.has_debug = true;
        if let Some(base) = pe.rva_to_offset(dbg_rva) {
            let count = (dbg_size / 28).min(32) as usize;
            for i in 0..count {
                let o = base + i * 28;
                let ty = u32le(data, o + 12).unwrap_or(0);
                let raw_ptr = u32le(data, o + 24).unwrap_or(0) as usize;
                if ty == 2 && raw_ptr + 24 < data.len() {
                    if &data[raw_ptr..raw_ptr + 4] == b"RSDS" {
                        if let Some(p) = cstr(data, raw_ptr + 24, 512) {
                            pe.pdb_path = Some(p);
                        }
                    } else if &data[raw_ptr..raw_ptr + 4] == b"NB10" {
                        if let Some(p) = cstr(data, raw_ptr + 16, 512) {
                            pe.pdb_path = Some(p);
                        }
                    }
                }
            }
        }
    }

    // ---- TLS --------------------------------------------------------------
    let (tls_rva, tls_size) = dir(9);
    if tls_rva != 0 && tls_size > 0 {
        pe.has_tls = true;
        if let Some(base) = pe.rva_to_offset(tls_rva) {
            let cb_va = if pe.is_pe32_plus { u64le(data, base + 24).unwrap_or(0) } else { u32le(data, base + 12).unwrap_or(0) as u64 };
            if cb_va > pe.image_base {
                let cb_rva = (cb_va - pe.image_base) as u32;
                if let Some(mut o) = pe.rva_to_offset(cb_rva) {
                    let step = if pe.is_pe32_plus { 8 } else { 4 };
                    for _ in 0..64 {
                        let v = if pe.is_pe32_plus { u64le(data, o) } else { u32le(data, o).map(|v| v as u64) };
                        match v {
                            Some(0) | None => break,
                            _ => {}
                        }
                        pe.tls_callbacks += 1;
                        o += step;
                    }
                }
            }
        }
    }

    // ---- authenticode -----------------------------------------------------
    let (sec_off, sec_size) = dir(4);
    if sec_off != 0 && sec_size > 8 {
        let o = sec_off as usize;
        if o + sec_size as usize <= data.len() {
            let cert_type = u16le(data, o + 6).unwrap_or(0);
            if cert_type == 2 {
                pe.has_signature = true;
                pe.signature_size = sec_size;
            }
        } else {
            pe.warnings.push("signature table outside file".into());
        }
    }

    // ---- relocations / bound / delay imports ------------------------------
    pe.has_relocations = dir(5).1 > 0;
    pe.has_bound_imports = dir(11).1 > 0;
    let (delay_rva, _) = dir(13);
    if delay_rva != 0 {
        if let Some(base) = pe.rva_to_offset(delay_rva) {
            for i in 0..64 {
                let o = base + i * 32;
                if o + 32 > data.len() {
                    break;
                }
                let attrs = u32le(data, o).unwrap_or(0);
                let name = u32le(data, o + 4).unwrap_or(0);
                if name == 0 {
                    break;
                }
                let rva = if attrs & 1 != 0 { name.wrapping_sub(pe.image_base as u32) } else { name };
                if let Some(no) = pe.rva_to_offset(rva) {
                    if let Some(n) = cstr(data, no, 128) {
                        pe.delay_imports.push(n);
                    }
                }
            }
        }
    }

    // ---- CLR --------------------------------------------------------------
    let (clr_rva, clr_size) = dir(14);
    if clr_rva != 0 && clr_size >= 72 {
        if let Some(base) = pe.rva_to_offset(clr_rva) {
            pe.has_clr = true;
            pe.clr_metadata_rva = u32le(data, base + 8).unwrap_or(0);
            pe.clr_metadata_size = u32le(data, base + 12).unwrap_or(0);
            pe.clr_flags = u32le(data, base + 16).unwrap_or(0);
            pe.clr_entry_token = u32le(data, base + 20).unwrap_or(0);
            pe.clr_resources_rva = u32le(data, base + 24).unwrap_or(0);
            pe.clr_resources_size = u32le(data, base + 28).unwrap_or(0);
            let sn_rva = u32le(data, base + 32).unwrap_or(0);
            let sn_size = u32le(data, base + 36).unwrap_or(0);
            pe.clr_strong_name = sn_size > 0 && sn_rva != 0;
        }
    }

    // ---- overlay ----------------------------------------------------------
    let mut end = pe.size_of_headers as u64;
    for s in &pe.sections {
        end = end.max(s.raw_offset as u64 + s.raw_size as u64);
    }
    if pe.has_signature {
        end = end.max(sec_off as u64 + sec_size as u64);
    }
    if end < data.len() as u64 {
        pe.overlay_offset = end;
        pe.overlay_size = data.len() as u64 - end;
    }

    pe.entry_section = pe.sections.iter().position(|s| s.contains_rva(pe.entry_point));
    pe.rich_header = parse_rich_header(data, pe.e_lfanew);

    // ---- summary ----------------------------------------------------------
    let mut info = BinaryInfo {
        format: if pe.is_pe32_plus { "PE32+".into() } else { "PE32".into() },
        arch: machine_name(pe.machine).to_string(),
        subsystem: subsystem_name(pe.subsystem).to_string(),
        compile_time: pe.timestamp as u64,
        entry_point: pe.entry_point as u64,
        image_base: pe.image_base,
        is_dll: pe.is_dll(),
        is_dotnet: pe.has_clr,
        trust: Trust::Unknown,
        imphash: compute_imphash(&pe.imports),
        sections: pe
            .sections
            .iter()
            .map(|s| SectionInfo {
                name: s.name.clone(),
                virtual_size: s.virtual_size as u64,
                raw_size: s.raw_size as u64,
                entropy: s.entropy,
                flags: s.flags(),
            })
            .collect(),
        imports: pe
            .imports
            .iter()
            .flat_map(|i| i.functions.iter().map(move |f| format!("{}!{}", i.dll, f)))
            .collect(),
        exports: pe.exports.clone(),
        libraries: pe.imports.iter().map(|i| i.dll.clone()).collect(),
        resources: pe
            .resources
            .iter()
            .map(|r| format!("{}/{} ({} bytes)", r.type_name, r.name, r.size))
            .collect(),
        notes: Vec::new(),
        overlay_size: pe.overlay_size,
        entropy: entropy::shannon(&data[..data.len().min(4 << 20)]),
        packed: detect_packer(data, &pe.sections),
    };
    if pe.is_aslr() {
        info.notes.push("ASLR".into());
    }
    if pe.is_nx() {
        info.notes.push("DEP".into());
    }
    if pe.has_cfg() {
        info.notes.push("CFG".into());
    }
    if pe.has_seh() {
        info.notes.push("SEH".into());
    }
    if pe.has_clr {
        info.notes.push(".NET CLR".into());
        if pe.clr_flags & COMIMAGE_FLAGS_ILONLY != 0 {
            info.notes.push("IL only".into());
        }
        if pe.clr_strong_name {
            info.notes.push("strong-named".into());
        }
    }
    if pe.has_signature {
        info.notes.push(format!("Authenticode ({} bytes)", pe.signature_size));
    } else {
        info.notes.push("unsigned".into());
    }
    if pe.tls_callbacks > 0 {
        info.notes.push(format!("{} TLS callback(s)", pe.tls_callbacks));
    }
    if pe.overlay_size > 0 {
        info.notes.push(format!("overlay {} bytes", pe.overlay_size));
    }
    if let Some(pdb) = &pe.pdb_path {
        info.notes.push(format!("PDB {}", pdb));
    }
    if pe.rich_header.is_some() {
        info.notes.push("Rich header".into());
    }
    for (k, v) in &pe.version_info {
        info.notes.push(format!("{}: {}", k, v));
    }
    if let Some(m) = &pe.manifest {
        if m.contains("requireAdministrator") {
            info.notes.push("manifest: requireAdministrator".into());
        }
    }
    if !pe.delay_imports.is_empty() {
        info.notes.push(format!("delay-loaded: {}", pe.delay_imports.join(", ")));
    }
    pe.info = info;
    pe
}

#[allow(clippy::too_many_arguments)]
fn walk_resources(
    data: &[u8],
    sections: &[PeSection],
    size_of_headers: u32,
    base: usize,
    dir_off: usize,
    depth: usize,
    ctx: &mut (u16, String, String, u32),
    out: &mut Vec<PeResource>,
) {
    if depth > 3 || out.len() >= 2048 || dir_off + 16 > data.len() {
        return;
    }
    let named = u16le(data, dir_off + 12).unwrap_or(0) as usize;
    let ids = u16le(data, dir_off + 14).unwrap_or(0) as usize;
    let count = (named + ids).min(4096);
    for i in 0..count {
        let e = dir_off + 16 + i * 8;
        let Some(name_or_id) = u32le(data, e) else { break };
        let Some(offset) = u32le(data, e + 4) else { break };
        let (id, name_str) = if name_or_id & 0x8000_0000 != 0 {
            let noff = base + (name_or_id & 0x7fff_ffff) as usize;
            let len = u16le(data, noff).unwrap_or(0) as usize;
            (0u16, utf16le(data, noff + 2, len.min(256)))
        } else {
            (name_or_id as u16, String::new())
        };
        let saved = ctx.clone();
        match depth {
            0 => {
                ctx.0 = id;
                ctx.1 = if name_str.is_empty() {
                    let n = resource_type_name(id);
                    if n.is_empty() {
                        format!("#{}", id)
                    } else {
                        n.to_string()
                    }
                } else {
                    name_str
                };
            }
            1 => ctx.2 = if name_str.is_empty() { format!("#{}", id) } else { name_str },
            _ => ctx.3 = id as u32,
        }
        if offset & 0x8000_0000 != 0 {
            let sub = base + (offset & 0x7fff_ffff) as usize;
            walk_resources(data, sections, size_of_headers, base, sub, depth + 1, ctx, out);
        } else {
            let de = base + offset as usize;
            let data_rva = u32le(data, de).unwrap_or(0);
            let size = u32le(data, de + 4).unwrap_or(0);
            let mut res = PeResource {
                type_id: ctx.0,
                type_name: ctx.1.clone(),
                name: ctx.2.clone(),
                language: ctx.3,
                size,
                data_rva,
                data: None,
            };
            if matches!(ctx.0, 10 | 16 | 24) && size > 0 && size <= 8 << 20 {
                if let Some(o) = rva_to_offset_in(sections, size_of_headers, data_rva) {
                    let end = o.saturating_add(size as usize).min(data.len());
                    if o < end {
                        res.data = Some(data[o..end].to_vec());
                    }
                }
            }
            out.push(res);
        }
        *ctx = saved;
    }
}

/// The `imphash` convention used by VirusTotal and PE tooling: an MD5 over
/// lower-cased `library.function` pairs in import-table order.
pub fn compute_imphash(imports: &[PeImport]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for imp in imports {
        let mut lib = imp.dll.to_ascii_lowercase();
        if let Some((stem, ext)) = lib.rsplit_once('.') {
            if matches!(ext, "ocx" | "sys" | "dll") {
                lib = stem.to_string();
            }
        }
        for f in &imp.functions {
            parts.push(format!("{}.{}", lib, f.to_ascii_lowercase()));
        }
    }
    if parts.is_empty() {
        return String::new();
    }
    hex(&md5(parts.join(",").as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selftest::PeBuilder;

    #[test]
    fn rejects_non_pe() {
        assert!(parse(b"not a pe file").is_none());
        assert!(parse(b"MZ").is_none());
        let mut fake = vec![0u8; 0x100];
        fake[0] = b'M';
        fake[1] = b'Z';
        fake[0x3c] = 0x80;
        assert!(parse(&fake).is_none()); // no PE signature
    }

    #[test]
    fn minimal_pe() {
        let data = PeBuilder::new().build();
        let pe = parse(&data).expect("valid PE");
        assert!(pe.is_pe32_plus);
        assert_eq!(pe.machine, 0x8664);
        assert_eq!(pe.info.arch, "x86-64");
        assert_eq!(pe.info.format, "PE32+");
        assert!(!pe.is_dll());
        assert!(pe.is_aslr());
        assert!(pe.is_nx());
        assert!(pe.has_relocations);
        assert!(!pe.has_clr);
        assert_eq!(pe.sections.len(), 2); // .text and .reloc
        assert_eq!(pe.sections[0].name, ".text");
        assert!(pe.sections[0].is_executable());
        assert_eq!(pe.entry_section, Some(0));
        assert!(!pe.has_signature);
        assert_eq!(pe.overlay_size, 0);
        assert!(pe.info.trust == Trust::Unknown);
    }

    #[test]
    fn imports_and_imphash() {
        let data = PeBuilder::new()
            .import("KERNEL32.dll", &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"])
            .import("USER32.dll", &["MessageBoxW", "ord42"])
            .build();
        let pe = parse(&data).unwrap();
        assert_eq!(pe.imports.len(), 2);
        assert_eq!(pe.import_count, 5);
        assert!(pe.imports_func("kernel32.dll", "virtualallocex"));
        assert!(pe.imports_any("MessageBoxW"));
        assert!(!pe.imports_any("DoesNotExist"));
        assert!(pe.imports_all(&["VirtualAllocEx", "CreateRemoteThread"]));
        assert!(pe.imports_at_least(&["VirtualAllocEx", "Nope", "Nope2"], 1));
        assert!(!pe.imports_at_least(&["Nope", "Nope2"], 1));
        assert_eq!(pe.import_of("MessageBoxW").as_deref(), Some("USER32.dll!MessageBoxW"));
        // Matches the reference algorithm (pefile): lower-cased, extension
        // stripped, ordinals as ord<N>, joined with commas.
        let expect = hex(&md5(
            b"kernel32.virtualallocex,kernel32.writeprocessmemory,kernel32.createremotethread,user32.messageboxw,user32.ord42",
        ));
        assert_eq!(pe.info.imphash, expect);
        assert_eq!(pe.info.libraries, vec!["KERNEL32.dll", "USER32.dll"]);
    }

    #[test]
    fn dll_and_timestamp() {
        let data = PeBuilder::new().timestamp(0x5F00_0000).dll(true).build();
        let pe = parse(&data).unwrap();
        assert!(pe.is_dll());
        assert_eq!(pe.timestamp, 0x5F00_0000);
        assert_eq!(pe.info.compile_time, 0x5F00_0000);
    }

    #[test]
    fn resources_and_version_info() {
        let mut version = Vec::new();
        for (k, v) in [("CompanyName", "Evil Corp"), ("OriginalFilename", "svchost.exe")] {
            for u in k.encode_utf16() {
                version.extend_from_slice(&u.to_le_bytes());
            }
            version.extend_from_slice(&[0, 0]);
            while version.len() % 4 != 0 {
                version.push(0);
            }
            for u in v.encode_utf16() {
                version.extend_from_slice(&u.to_le_bytes());
            }
            version.extend_from_slice(&[0, 0]);
            while version.len() % 4 != 0 {
                version.push(0);
            }
        }
        let data = PeBuilder::new()
            .resource(16, "VERSION_INFO", version)
            .resource(10, "SETTINGS", b"rcdata payload".to_vec())
            .resource(24, "MANIFEST", b"<requestedExecutionLevel level=\"requireAdministrator\"/>".to_vec())
            .build();
        let pe = parse(&data).unwrap();
        assert_eq!(pe.resources.len(), 3);
        let ver = pe.resources_of_type(16).next().unwrap();
        assert_eq!(ver.type_name, "VERSION");
        let vi = &pe.version_info;
        assert!(vi.iter().any(|(k, v)| k == "CompanyName" && v == "Evil Corp"));
        assert!(vi.iter().any(|(k, v)| k == "OriginalFilename" && v == "svchost.exe"));
        let rc = pe.resources_of_type(10).next().unwrap();
        assert_eq!(rc.name, "SETTINGS");
        assert_eq!(rc.data.as_deref(), Some(&b"rcdata payload"[..]));
        assert!(pe.manifest.as_deref().unwrap().contains("requireAdministrator"));
        assert!(pe.info.notes.iter().any(|n| n.contains("requireAdministrator")));
        assert!(pe.info.resources.iter().any(|r| r.starts_with("RCDATA/SETTINGS")));
    }

    #[test]
    fn rva_mapping_and_overlay() {
        let mut b = PeBuilder::new();
        b = b.section(".data", SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE, vec![0xAA; 0x400]);
        let mut data = b.build();
        data.extend_from_slice(b"OVERLAYDATA");
        let pe = parse(&data).unwrap();
        let text = pe.section_by_name(".text").unwrap().clone();
        assert_eq!(pe.rva_to_offset(text.virtual_address), Some(text.raw_offset as usize));
        assert!(pe.rva_to_offset(text.virtual_address + text.raw_size).is_none());
        assert_eq!(pe.rva_to_offset(0), None);
        assert_eq!(pe.overlay_size, 11);
        assert_eq!(&data[pe.overlay_offset as usize..], b"OVERLAYDATA");
    }

    #[test]
    fn signature_and_tls_and_pdb() {
        let data = PeBuilder::new()
            .signature(vec![0x30, 0x82, 0x01, 0x00])
            .tls_callbacks(2)
            .pdb("C:\\build\\AsyncRAT.pdb")
            .build();
        let pe = parse(&data).unwrap();
        assert!(pe.has_signature);
        assert!(pe.signature_size >= 12);
        assert_eq!(pe.tls_callbacks, 2);
        assert_eq!(pe.pdb_path.as_deref(), Some("C:\\build\\AsyncRAT.pdb"));
        assert!(pe.info.notes.iter().any(|n| n.contains("Authenticode")));
        assert!(pe.info.notes.iter().any(|n| n.contains("TLS callback")));
    }

    #[test]
    fn packer_detection() {
        let data = PeBuilder::new()
            .section("UPX0", SCN_MEM_EXECUTE | SCN_MEM_READ, vec![0u8; 0x200])
            .build();
        let pe = parse(&data).unwrap();
        assert_eq!(pe.info.packed.as_deref(), Some("UPX"));
    }

    #[test]
    fn section_entropy_and_flags() {
        let random: Vec<u8> = (0..0x800u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let data = PeBuilder::new()
            .section(".rnd", SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE, random)
            .build();
        let pe = parse(&data).unwrap();
        let s = pe.section_by_name(".rnd").unwrap();
        assert!(s.entropy > 7.0, "entropy {}", s.entropy);
        assert!(s.is_writable() && !s.is_executable());
        assert_eq!(s.flags(), vec!["data", "r", "w"]);
    }

    #[test]
    fn truncated_sections_do_not_panic() {
        let mut data = PeBuilder::new().section(".text", SCN_MEM_EXECUTE, vec![1; 0x200]).build();
        // Chop the file in the middle of the section table.
        data.truncate(0x100);
        let _ = parse(&data);
        // And chop it in the middle of the optional header.
        let mut data2 = PeBuilder::new().build();
        data2.truncate(0x90);
        assert!(parse(&data2).is_none());
    }

    #[test]
    fn version_info_parser_is_robust() {
        assert!(parse_version_info(b"").is_empty());
        assert!(parse_version_info(&[0xff; 64]).is_empty());
    }

    #[test]
    fn machine_and_subsystem_names() {
        assert_eq!(machine_name(0x14c), "x86");
        assert_eq!(machine_name(0xaa64), "ARM64");
        assert_eq!(machine_name(0x1234), "unknown");
        assert_eq!(subsystem_name(2), "Windows GUI");
        assert_eq!(subsystem_name(3), "Windows console");
    }
}
