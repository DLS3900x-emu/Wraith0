//! ECMA-335 (.NET) metadata reader.
//!
//! .NET is the language of choice for most modern commodity RATs (AsyncRAT,
//! Quasar, DCRat, Venom, XWorm …). Reading the metadata tables gives us type
//! and method names, the user-string heap and the manifest resources that
//! usually hold the encrypted configuration, without needing a CLR.

use crate::scan::pe::PeFile;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    U16,
    U32,
    Str,
    Guid,
    Blob,
    Tab(u8),
    /// Referenced tables and the number of tag bits.
    Coded(&'static [u8], u8),
}

const TYPE_DEF_OR_REF: &[u8] = &[0x02, 0x01, 0x1B];
const HAS_CONSTANT: &[u8] = &[0x04, 0x08, 0x17];
const HAS_CUSTOM_ATTRIBUTE: &[u8] = &[
    0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23,
    0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
];
const HAS_FIELD_MARSHAL: &[u8] = &[0x04, 0x08];
const HAS_DECL_SECURITY: &[u8] = &[0x02, 0x06, 0x20];
const MEMBER_REF_PARENT: &[u8] = &[0x02, 0x01, 0x1A, 0x06, 0x1B];
const HAS_SEMANTICS: &[u8] = &[0x14, 0x17];
const METHOD_DEF_OR_REF: &[u8] = &[0x06, 0x0A];
const MEMBER_FORWARDED: &[u8] = &[0x04, 0x06];
const IMPLEMENTATION: &[u8] = &[0x26, 0x23, 0x27];
const CUSTOM_ATTRIBUTE_TYPE: &[u8] = &[0x06, 0x0A];
const RESOLUTION_SCOPE: &[u8] = &[0x00, 0x1A, 0x23, 0x01];
const TYPE_OR_METHOD_DEF: &[u8] = &[0x02, 0x06];
const HAS_CUSTOM_DEBUG_INFO: &[u8] = &[
    0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23,
    0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B, 0x30, 0x32, 0x33, 0x34, 0x35, 0x36,
];

/// Row layout of every metadata table (ECMA-335 II.22).
const SCHEMA: [&[Col]; 64] = [
    /* 0x00 Module */ &[Col::U16, Col::Str, Col::Guid, Col::Guid, Col::Guid],
    /* 0x01 TypeRef */ &[Col::Coded(RESOLUTION_SCOPE, 2), Col::Str, Col::Str],
    /* 0x02 TypeDef */ &[Col::U32, Col::Str, Col::Str, Col::Coded(TYPE_DEF_OR_REF, 2), Col::Tab(0x04), Col::Tab(0x06)],
    /* 0x03 FieldPtr */ &[Col::Tab(0x04)],
    /* 0x04 Field */ &[Col::U16, Col::Str, Col::Blob],
    /* 0x05 MethodPtr */ &[Col::Tab(0x06)],
    /* 0x06 MethodDef */ &[Col::U32, Col::U16, Col::U16, Col::Str, Col::Blob, Col::Tab(0x08)],
    /* 0x07 ParamPtr */ &[Col::Tab(0x08)],
    /* 0x08 Param */ &[Col::U16, Col::U16, Col::Str],
    /* 0x09 InterfaceImpl */ &[Col::Tab(0x02), Col::Coded(TYPE_DEF_OR_REF, 2)],
    /* 0x0A MemberRef */ &[Col::Coded(MEMBER_REF_PARENT, 3), Col::Str, Col::Blob],
    /* 0x0B Constant */ &[Col::U16, Col::Coded(HAS_CONSTANT, 2), Col::Blob],
    /* 0x0C CustomAttribute */ &[Col::Coded(HAS_CUSTOM_ATTRIBUTE, 5), Col::Coded(CUSTOM_ATTRIBUTE_TYPE, 3), Col::Blob],
    /* 0x0D FieldMarshal */ &[Col::Coded(HAS_FIELD_MARSHAL, 1), Col::Blob],
    /* 0x0E DeclSecurity */ &[Col::U16, Col::Coded(HAS_DECL_SECURITY, 2), Col::Blob],
    /* 0x0F ClassLayout */ &[Col::U16, Col::U32, Col::Tab(0x02)],
    /* 0x10 FieldLayout */ &[Col::U32, Col::Tab(0x04)],
    /* 0x11 StandAloneSig */ &[Col::Blob],
    /* 0x12 EventMap */ &[Col::Tab(0x02), Col::Tab(0x14)],
    /* 0x13 EventPtr */ &[Col::Tab(0x14)],
    /* 0x14 Event */ &[Col::U16, Col::Str, Col::Coded(TYPE_DEF_OR_REF, 2)],
    /* 0x15 PropertyMap */ &[Col::Tab(0x02), Col::Tab(0x17)],
    /* 0x16 PropertyPtr */ &[Col::Tab(0x17)],
    /* 0x17 Property */ &[Col::U16, Col::Str, Col::Blob],
    /* 0x18 MethodSemantics */ &[Col::U16, Col::Tab(0x06), Col::Coded(HAS_SEMANTICS, 1)],
    /* 0x19 MethodImpl */ &[Col::Tab(0x02), Col::Coded(METHOD_DEF_OR_REF, 1), Col::Coded(METHOD_DEF_OR_REF, 1)],
    /* 0x1A ModuleRef */ &[Col::Str],
    /* 0x1B TypeSpec */ &[Col::Blob],
    /* 0x1C ImplMap */ &[Col::U16, Col::Coded(MEMBER_FORWARDED, 1), Col::Str, Col::Tab(0x1A)],
    /* 0x1D FieldRVA */ &[Col::U32, Col::Tab(0x04)],
    /* 0x1E EncLog */ &[Col::U32, Col::U32],
    /* 0x1F EncMap */ &[Col::U32],
    /* 0x20 Assembly */ &[Col::U32, Col::U16, Col::U16, Col::U16, Col::U16, Col::U32, Col::Blob, Col::Str, Col::Str],
    /* 0x21 AssemblyProcessor */ &[Col::U32],
    /* 0x22 AssemblyOS */ &[Col::U32, Col::U32, Col::U32],
    /* 0x23 AssemblyRef */
    &[Col::U16, Col::U16, Col::U16, Col::U16, Col::U32, Col::Blob, Col::Str, Col::Str, Col::Blob],
    /* 0x24 AssemblyRefProcessor */ &[Col::U32, Col::Tab(0x23)],
    /* 0x25 AssemblyRefOS */ &[Col::U32, Col::U32, Col::U32, Col::Tab(0x23)],
    /* 0x26 File */ &[Col::U32, Col::Str, Col::Blob],
    /* 0x27 ExportedType */ &[Col::U32, Col::U32, Col::Str, Col::Str, Col::Coded(IMPLEMENTATION, 2)],
    /* 0x28 ManifestResource */ &[Col::U32, Col::U32, Col::Str, Col::Coded(IMPLEMENTATION, 2)],
    /* 0x29 NestedClass */ &[Col::Tab(0x02), Col::Tab(0x02)],
    /* 0x2A GenericParam */ &[Col::U16, Col::U16, Col::Coded(TYPE_OR_METHOD_DEF, 1), Col::Str],
    /* 0x2B MethodSpec */ &[Col::Coded(METHOD_DEF_OR_REF, 1), Col::Blob],
    /* 0x2C GenericParamConstraint */ &[Col::Tab(0x2A), Col::Coded(TYPE_DEF_OR_REF, 2)],
    /* 0x2D */ &[],
    /* 0x2E */ &[],
    /* 0x2F */ &[],
    /* 0x30 Document */ &[Col::Blob, Col::Guid, Col::Blob, Col::Blob],
    /* 0x31 MethodDebugInformation */ &[Col::Tab(0x30), Col::Blob],
    /* 0x32 LocalScope */ &[Col::Tab(0x06), Col::Tab(0x35), Col::Tab(0x33), Col::U32],
    /* 0x33 LocalVariable */ &[Col::U16, Col::U16, Col::Str],
    /* 0x34 LocalConstant */ &[Col::Str, Col::Blob],
    /* 0x35 ImportScope */ &[Col::Tab(0x35), Col::Blob],
    /* 0x36 StateMachineMethod */ &[Col::Tab(0x06), Col::Tab(0x06)],
    /* 0x37 CustomDebugInformation */ &[Col::Coded(HAS_CUSTOM_DEBUG_INFO, 5), Col::Blob],
    /* 0x38 */ &[],
    /* 0x39 */ &[],
    /* 0x3A */ &[],
    /* 0x3B */ &[],
    /* 0x3C */ &[],
    /* 0x3D */ &[],
    /* 0x3E */ &[],
    /* 0x3F */ &[],
];

pub const T_MODULE: u8 = 0x00;
pub const T_TYPE_REF: u8 = 0x01;
pub const T_TYPE_DEF: u8 = 0x02;
pub const T_METHOD_DEF: u8 = 0x06;
pub const T_MEMBER_REF: u8 = 0x0A;
pub const T_ASSEMBLY: u8 = 0x20;
pub const T_ASSEMBLY_REF: u8 = 0x23;
pub const T_MANIFEST_RESOURCE: u8 = 0x28;

/// A parsed .NET assembly.
#[derive(Debug, Clone, Default)]
pub struct DotNetInfo {
    pub version: String,
    pub module_name: String,
    pub assembly_name: String,
    pub assembly_refs: Vec<String>,
    /// `Namespace.Type`
    pub type_refs: Vec<String>,
    pub type_defs: Vec<String>,
    pub methods: Vec<String>,
    pub member_refs: Vec<String>,
    pub user_strings: Vec<String>,
    /// `(name, offset, flags)`
    pub manifest_resources: Vec<(String, u32, u32)>,
    /// Raw contents of the `#Strings` heap.
    pub strings: Vec<String>,
    pub blobs: Vec<Vec<u8>>,
}

impl DotNetInfo {
    /// True when `name` appears among type references, type definitions,
    /// methods or member references (case-insensitive).
    pub fn mentions(&self, name: &str) -> bool {
        let hit = |full: &str| {
            full.eq_ignore_ascii_case(name)
                || (full.len() > name.len()
                    && full[full.len() - name.len() - 1..].starts_with('.')
                    && full[full.len() - name.len()..].eq_ignore_ascii_case(name))
        };
        self.type_refs.iter().any(|t| hit(t))
            || self.type_defs.iter().any(|t| hit(t))
            || self.methods.iter().any(|m| hit(m))
            || self.member_refs.iter().any(|m| hit(m))
    }

    /// True when any name contains `needle` (case-insensitive).
    pub fn mentions_contains(&self, needle: &str) -> bool {
        let n = needle.to_ascii_lowercase();
        self.type_refs.iter().any(|t| t.to_ascii_lowercase().contains(&n))
            || self.type_defs.iter().any(|t| t.to_ascii_lowercase().contains(&n))
            || self.methods.iter().any(|m| m.to_ascii_lowercase().contains(&n))
            || self.member_refs.iter().any(|m| m.to_ascii_lowercase().contains(&n))
    }

    /// Every identifier in one list, for bulk string matching.
    pub fn all_names(&self) -> Vec<&str> {
        let mut v: Vec<&str> = Vec::new();
        v.extend(self.type_refs.iter().map(|s| s.as_str()));
        v.extend(self.type_defs.iter().map(|s| s.as_str()));
        v.extend(self.methods.iter().map(|s| s.as_str()));
        v.extend(self.member_refs.iter().map(|s| s.as_str()));
        v
    }
}

fn read_compressed_len(data: &[u8], pos: &mut usize) -> Option<usize> {
    let b0 = *data.get(*pos)?;
    if b0 & 0x80 == 0 {
        *pos += 1;
        Some(b0 as usize)
    } else if b0 & 0xC0 == 0x80 {
        let b1 = *data.get(*pos + 1)?;
        *pos += 2;
        Some((((b0 & 0x3F) as usize) << 8) | b1 as usize)
    } else if b0 & 0xE0 == 0xC0 {
        let b1 = *data.get(*pos + 1)?;
        let b2 = *data.get(*pos + 2)?;
        let b3 = *data.get(*pos + 3)?;
        *pos += 4;
        Some((((b0 & 0x1F) as usize) << 24) | ((b1 as usize) << 16) | ((b2 as usize) << 8) | b3 as usize)
    } else {
        None
    }
}

fn cstr_at(heap: &[u8], idx: usize) -> String {
    if idx >= heap.len() {
        return String::new();
    }
    let s = &heap[idx..];
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

struct Tables<'a> {
    data: &'a [u8],
    pos: usize,
    rows: [u32; 64],
    str_wide: bool,
    guid_wide: bool,
    blob_wide: bool,
    row_size: [usize; 64],
    row_start: [usize; 64],
}

impl<'a> Tables<'a> {
    fn col_size(&self, c: Col) -> usize {
        match c {
            Col::U16 => 2,
            Col::U32 => 4,
            Col::Str => {
                if self.str_wide {
                    4
                } else {
                    2
                }
            }
            Col::Guid => {
                if self.guid_wide {
                    4
                } else {
                    2
                }
            }
            Col::Blob => {
                if self.blob_wide {
                    4
                } else {
                    2
                }
            }
            Col::Tab(t) => {
                if self.rows[t as usize] >= 0x1_0000 {
                    4
                } else {
                    2
                }
            }
            Col::Coded(tables, bits) => {
                let max = tables.iter().map(|&t| self.rows[t as usize]).max().unwrap_or(0);
                if (max as u64) < (1u64 << (16 - bits)) {
                    2
                } else {
                    4
                }
            }
        }
    }

    fn u16(&mut self) -> u32 {
        let v = self.data.get(self.pos..self.pos + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).unwrap_or(0);
        self.pos += 2;
        v as u32
    }
    fn u32(&mut self) -> u32 {
        let v = self
            .data
            .get(self.pos..self.pos + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            .unwrap_or(0);
        self.pos += 4;
        v as u32
    }
    fn index(&mut self, wide: bool) -> u32 {
        if wide {
            self.u32()
        } else {
            self.u16()
        }
    }

    /// Seek to row `row` (0-based) of `table`.
    fn seek(&mut self, table: u8, row: usize) -> bool {
        let t = table as usize;
        if row >= self.rows[t] as usize {
            return false;
        }
        self.pos = self.row_start[t] + row * self.row_size[t];
        true
    }

    /// Read the columns of the current row, returning `(tagged_value, ...)`.
    fn row(&mut self, table: u8) -> Vec<u32> {
        let cols = SCHEMA[table as usize];
        let mut out = Vec::with_capacity(cols.len());
        for &c in cols {
            let wide = self.col_size(c) == 4;
            let v = match c {
                Col::U16 => self.u16(),
                Col::U32 => self.u32(),
                Col::Str => self.index(self.str_wide),
                Col::Guid => self.index(self.guid_wide),
                Col::Blob => self.index(self.blob_wide),
                Col::Tab(_) => self.index(wide),
                Col::Coded(_, _) => self.index(wide),
            };
            out.push(v);
        }
        out
    }
}

/// Parse the metadata blob found in the CLR header.
pub fn parse(metadata: &[u8]) -> Option<DotNetInfo> {
    if metadata.len() < 20 || &metadata[..4] != b"BSJB" {
        return None;
    }
    let mut info = DotNetInfo::default();
    let ver_len = u32::from_le_bytes([metadata[12], metadata[13], metadata[14], metadata[15]]) as usize;
    if 16 + ver_len + 4 > metadata.len() {
        return None;
    }
    let ver = &metadata[16..16 + ver_len];
    info.version = String::from_utf8_lossy(ver).trim_end_matches('\0').to_string();
    let mut pos = 16 + ver_len;
    pos += 2; // flags
    let n_streams = u16::from_le_bytes([metadata[pos], metadata[pos + 1]]) as usize;
    pos += 2;

    let mut streams: Vec<(String, &[u8])> = Vec::new();
    for _ in 0..n_streams.min(32) {
        if pos + 8 > metadata.len() {
            break;
        }
        let off = u32::from_le_bytes([metadata[pos], metadata[pos + 1], metadata[pos + 2], metadata[pos + 3]]) as usize;
        let size = u32::from_le_bytes([metadata[pos + 4], metadata[pos + 5], metadata[pos + 6], metadata[pos + 7]]) as usize;
        pos += 8;
        let mut name = String::new();
        while pos < metadata.len() && metadata[pos] != 0 {
            name.push(metadata[pos] as char);
            pos += 1;
            if name.len() > 64 {
                return None;
            }
        }
        pos += 1;
        while pos % 4 != 0 {
            pos += 1;
        }
        if off > metadata.len() || off + size > metadata.len() {
            continue;
        }
        streams.push((name, &metadata[off..off + size]));
    }
    let find = |name: &str| streams.iter().find(|(n, _)| n == name).map(|(_, d)| *d);
    let strings_heap = find("#Strings").unwrap_or(&[]);
    let us_heap = find("#US").unwrap_or(&[]);
    let blob_heap = find("#Blob").unwrap_or(&[]);
    let tables_stream = find("#~").or_else(|| find("#-"))?;

    // #Strings
    for (i, part) in strings_heap.split(|&b| b == 0).enumerate() {
        if i == 0 || part.is_empty() {
            continue;
        }
        if info.strings.len() >= 40_000 {
            break;
        }
        info.strings.push(String::from_utf8_lossy(part).into_owned());
    }
    // #US
    let mut p = 1usize;
    while p < us_heap.len() && info.user_strings.len() < 20_000 {
        let Some(len) = read_compressed_len(us_heap, &mut p) else { break };
        if len == 0 || p + len > us_heap.len() {
            break;
        }
        let blob = &us_heap[p..p + len];
        p += len;
        // The blob is UTF-16LE with one trailing byte.
        let units: Vec<u16> = blob
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units);
        let s = s.trim_end_matches('\0').to_string();
        if !s.is_empty() {
            info.user_strings.push(s);
        }
    }
    // #Blob
    let mut p = 1usize;
    while p < blob_heap.len() && info.blobs.len() < 20_000 {
        let Some(len) = read_compressed_len(blob_heap, &mut p) else { break };
        if len == 0 || p + len > blob_heap.len() {
            break;
        }
        info.blobs.push(blob_heap[p..p + len].to_vec());
        p += len;
    }

    // Tables stream header.
    if tables_stream.len() < 24 {
        return None;
    }
    let heap_sizes = tables_stream[6];
    let valid = u64::from_le_bytes(tables_stream[8..16].try_into().ok()?);
    let mut t = Tables {
        data: tables_stream,
        pos: 24,
        rows: [0; 64],
        str_wide: heap_sizes & 1 != 0,
        guid_wide: heap_sizes & 2 != 0,
        blob_wide: heap_sizes & 4 != 0,
        row_size: [0; 64],
        row_start: [0; 64],
    };
    for i in 0..64 {
        if valid & (1u64 << i) != 0 {
            if t.pos + 4 > tables_stream.len() {
                return None;
            }
            t.rows[i] = u32::from_le_bytes([
                tables_stream[t.pos],
                tables_stream[t.pos + 1],
                tables_stream[t.pos + 2],
                tables_stream[t.pos + 3],
            ]);
            t.pos += 4;
        }
    }
    let mut data_start = t.pos;
    for i in 0..64 {
        if t.rows[i] == 0 {
            continue;
        }
        let cols = SCHEMA[i];
        if cols.is_empty() {
            return None; // unknown table: cannot know where the next one starts
        }
        let size: usize = cols.iter().map(|&c| t.col_size(c)).sum();
        t.row_size[i] = size;
        t.row_start[i] = data_start;
        data_start = data_start.saturating_add(size.saturating_mul(t.rows[i] as usize));
        if data_start > tables_stream.len() {
            return None;
        }
    }

    let s = |i: u32| cstr_at(strings_heap, i as usize);

    if t.rows[T_MODULE as usize] > 0 {
        t.seek(T_MODULE, 0);
        let r = t.row(T_MODULE);
        info.module_name = s(r[1]);
    }
    if t.rows[T_ASSEMBLY as usize] > 0 {
        t.seek(T_ASSEMBLY, 0);
        let r = t.row(T_ASSEMBLY);
        info.assembly_name = s(r[7]);
    }
    for i in 0..(t.rows[T_ASSEMBLY_REF as usize] as usize).min(4096) {
        t.seek(T_ASSEMBLY_REF, i);
        let r = t.row(T_ASSEMBLY_REF);
        let name = s(r[6]);
        if !name.is_empty() {
            info.assembly_refs.push(name);
        }
    }
    for i in 0..(t.rows[T_TYPE_REF as usize] as usize).min(20_000) {
        t.seek(T_TYPE_REF, i);
        let r = t.row(T_TYPE_REF);
        let name = s(r[1]);
        let ns = s(r[2]);
        let full = if ns.is_empty() { name } else { format!("{}.{}", ns, name) };
        if !full.is_empty() {
            info.type_refs.push(full);
        }
    }
    for i in 0..(t.rows[T_TYPE_DEF as usize] as usize).min(20_000) {
        t.seek(T_TYPE_DEF, i);
        let r = t.row(T_TYPE_DEF);
        let name = s(r[1]);
        let ns = s(r[2]);
        let full = if ns.is_empty() { name } else { format!("{}.{}", ns, name) };
        if !full.is_empty() {
            info.type_defs.push(full);
        }
    }
    for i in 0..(t.rows[T_METHOD_DEF as usize] as usize).min(40_000) {
        t.seek(T_METHOD_DEF, i);
        let r = t.row(T_METHOD_DEF);
        let name = s(r[3]);
        if !name.is_empty() {
            info.methods.push(name);
        }
    }
    for i in 0..(t.rows[T_MEMBER_REF as usize] as usize).min(40_000) {
        t.seek(T_MEMBER_REF, i);
        let r = t.row(T_MEMBER_REF);
        let name = s(r[1]);
        if !name.is_empty() {
            info.member_refs.push(name);
        }
    }
    for i in 0..(t.rows[T_MANIFEST_RESOURCE as usize] as usize).min(4096) {
        t.seek(T_MANIFEST_RESOURCE, i);
        let r = t.row(T_MANIFEST_RESOURCE);
        let name = s(r[2]);
        if !name.is_empty() {
            info.manifest_resources.push((name, r[0], r[1]));
        }
    }
    Some(info)
}

/// Extract the metadata blob of a managed image.
pub fn metadata_blob(pe: &PeFile, data: &[u8]) -> Option<Vec<u8>> {
    let off = pe.rva_to_offset(pe.clr_metadata_rva)?;
    let end = off.checked_add(pe.clr_metadata_size as usize)?;
    if end > data.len() {
        return None;
    }
    Some(data[off..end].to_vec())
}

/// Read the embedded managed resources of a .NET image.
///
/// Each entry of the `ManifestResource` table with a nil implementation points
/// into the resource blob referenced by the CLR header.
pub fn managed_resources(data: &[u8], pe: &PeFile, dn: &DotNetInfo) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    if pe.clr_resources_rva == 0 {
        return out;
    }
    let Some(base) = pe.rva_to_offset(pe.clr_resources_rva) else { return out };
    let end = base.saturating_add(pe.clr_resources_size as usize).min(data.len());
    for (name, offset, _flags) in &dn.manifest_resources {
        let Some(start) = base.checked_add(*offset as usize) else { continue };
        if start + 4 > end {
            continue;
        }
        let len = u32::from_le_bytes([data[start], data[start + 1], data[start + 2], data[start + 3]]) as usize;
        let s = start + 4;
        if len > 64 << 20 || s + len > end {
            continue;
        }
        out.push((name.clone(), data[s..s + len].to_vec()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selftest::{MetadataBuilder, PeBuilder};

    fn sample() -> DotNetInfo {
        let meta = MetadataBuilder {
            module_name: "AsyncClient.exe".into(),
            assembly_name: Some("AsyncClient".into()),
            assembly_refs: vec!["System".into(), "System.Windows.Forms".into()],
            type_refs: vec![
                ("System.Net.Sockets".into(), "Socket".into()),
                ("System.Security.Cryptography".into(), "Aes".into()),
            ],
            type_defs: vec![("AsyncClient".into(), "Program".into()), ("AsyncClient.Algorithm".into(), "Aes256".into())],
            methods: vec!["Main".into(), "Connect".into(), "HandlePacket".into()],
            member_refs: vec!["GetAsyncKeyState".into()],
            manifest_resources: vec![("Config.resources".into(), 0)],
            user_strings: vec!["AsyncMutex_1".into(), "hello \u{4e16}\u{754c}".into()],
            blob_items: vec![vec![1, 2, 3, 4], vec![0xAA; 300]],
        }
        .build();
        parse(&meta).expect("metadata parses")
    }

    #[test]
    fn reads_all_tables() {
        let dn = sample();
        assert_eq!(dn.version, "v4.0.30319");
        assert_eq!(dn.module_name, "AsyncClient.exe");
        assert_eq!(dn.assembly_name, "AsyncClient");
        assert_eq!(dn.assembly_refs, vec!["System", "System.Windows.Forms"]);
        assert_eq!(dn.type_refs, vec!["System.Net.Sockets.Socket", "System.Security.Cryptography.Aes"]);
        assert_eq!(dn.type_defs, vec!["AsyncClient.Program", "AsyncClient.Algorithm.Aes256"]);
        assert_eq!(dn.methods, vec!["Main", "Connect", "HandlePacket"]);
        assert_eq!(dn.member_refs, vec!["GetAsyncKeyState"]);
        assert_eq!(dn.manifest_resources.len(), 1);
        assert_eq!(dn.manifest_resources[0].0, "Config.resources");
        assert_eq!(dn.user_strings, vec!["AsyncMutex_1", "hello \u{4e16}\u{754c}"]);
        assert!(dn.strings.contains(&"HandlePacket".to_string()));
        assert!(dn.blobs.iter().any(|b| b.len() == 300));
    }

    #[test]
    fn lookups() {
        let dn = sample();
        assert!(dn.mentions("GetAsyncKeyState"));
        assert!(dn.mentions("socket"));
        assert!(!dn.mentions("Nope"));
        assert!(dn.mentions_contains("AsyncClient.Algorithm"));
        assert!(!dn.mentions_contains("AsyncClient.Nope"));
        assert!(dn.all_names().len() >= 8);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(b"").is_none());
        assert!(parse(b"BSJB").is_none());
        let mut bad = vec![0u8; 64];
        bad[..4].copy_from_slice(b"BSJB");
        bad[12] = 200; // absurd version length
        assert!(parse(&bad).is_none());
        // Valid header but no tables stream.
        let mut none = vec![0u8; 40];
        none[..4].copy_from_slice(b"BSJB");
        none[12] = 4;
        none[16..20].copy_from_slice(b"v4\0\0");
        none[20] = 0;
        none[21] = 0;
        none[22] = 0;
        none[23] = 0;
        assert!(parse(&none).is_none());
    }

    #[test]
    fn managed_resources_from_pe() {
        let res = vec![
            ("A.resources".to_string(), b"first".to_vec()),
            ("B.resources".to_string(), b"second!".to_vec()),
        ];
        let offsets = PeBuilder::managed_resource_offsets(&res);
        let meta = MetadataBuilder {
            manifest_resources: vec![("A.resources".into(), offsets[0]), ("B.resources".into(), offsets[1])],
            ..Default::default()
        }
        .build();
        let data = PeBuilder::new().clr(meta, 1, res).build();
        let pe = crate::scan::pe::parse(&data).unwrap();
        assert!(pe.has_clr);
        let dn = parse(&crate::selftest::clr_metadata(&pe, &data).unwrap()).unwrap();
        let got = managed_resources(&data, &pe, &dn);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "A.resources");
        assert_eq!(got[0].1, b"first");
        assert_eq!(got[1].0, "B.resources");
        assert_eq!(got[1].1, b"second!");
    }
}
