//! File type detection by magic bytes, extension and content.

use crate::core::fs::extension;
use crate::scan::models::FileKind;
use std::path::Path;

/// Script languages the engine understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    PowerShell,
    VbScript,
    JavaScript,
    Batch,
    Bash,
    Python,
    Perl,
    Php,
    Ruby,
    Hta,
    Url,
    Reg,
    Lua,
    Other,
}

impl Lang {
    pub fn as_str(self) -> &'static str {
        match self {
            Lang::PowerShell => "powershell",
            Lang::VbScript => "vbscript",
            Lang::JavaScript => "javascript",
            Lang::Batch => "batch",
            Lang::Bash => "shell",
            Lang::Python => "python",
            Lang::Perl => "perl",
            Lang::Php => "php",
            Lang::Ruby => "ruby",
            Lang::Hta => "hta",
            Lang::Url => "url",
            Lang::Reg => "reg",
            Lang::Lua => "lua",
            Lang::Other => "script",
        }
    }
}

/// Result of [`detect`].
#[derive(Debug, Clone)]
pub struct FileType {
    pub kind: FileKind,
    pub description: String,
    pub script: Option<Lang>,
    /// The file's extension contradicts its real content.
    pub extension_mismatch: bool,
}

/// Extensions that promise a document or media file.
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "bmp", "mp3",
    "mp4", "avi", "zip", "rar", "7z", "rtf", "csv", "html", "htm", "odt", "ods", "epub", "wav", "svg",
];

fn lang_for_extension(ext: &str) -> Option<Lang> {
    Some(match ext {
        "ps1" | "psm1" | "psd1" | "ps1xml" => Lang::PowerShell,
        "vbs" | "vbe" => Lang::VbScript,
        "js" | "jse" | "wsf" | "wsh" => Lang::JavaScript,
        "bat" | "cmd" => Lang::Batch,
        "sh" | "bash" | "zsh" | "ksh" | "csh" | "fish" => Lang::Bash,
        "py" | "pyw" | "py3" => Lang::Python,
        "pl" | "pm" => Lang::Perl,
        "php" | "phtml" | "php5" | "phar" => Lang::Php,
        "rb" => Lang::Ruby,
        "hta" => Lang::Hta,
        "url" => Lang::Url,
        "reg" => Lang::Reg,
        "lua" => Lang::Lua,
        _ => return None,
    })
}

fn starts(data: &[u8], magic: &[u8]) -> bool {
    data.len() >= magic.len() && &data[..magic.len()] == magic
}

fn lang_from_shebang(data: &[u8]) -> Option<Lang> {
    if !starts(data, b"#!") {
        return None;
    }
    let line_end = data.iter().position(|&b| b == b'\n').unwrap_or(data.len().min(200));
    let line = String::from_utf8_lossy(&data[..line_end]).to_ascii_lowercase();
    let mut tokens = line[2..].split_whitespace();
    // Skip the interpreter path, then any `env` wrapper and its options.
    let mut interp = tokens.next().unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
    if interp == "env" {
        interp = tokens.find(|t| !t.starts_with('-')).unwrap_or("").rsplit('/').next().unwrap_or("").to_string();
    }
    let interp = interp.as_str();
    Some(match interp {
        i if i.contains("powershell") || i.contains("pwsh") => Lang::PowerShell,
        i if i.contains("python") => Lang::Python,
        i if i.contains("perl") => Lang::Perl,
        i if i.contains("php") => Lang::Php,
        i if i.contains("ruby") => Lang::Ruby,
        i if i.contains("lua") => Lang::Lua,
        i if i.contains("node") || i.contains("deno") || i.contains("js") => Lang::JavaScript,
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "busybox" | "env" => Lang::Bash,
        _ => Lang::Other,
    })
}

fn lang_from_content(data: &[u8]) -> Option<Lang> {
    let head = &data[..data.len().min(8192)];
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    let trimmed = text.trim_start();
    if trimmed.starts_with("@echo off") || trimmed.starts_with("@set ") || trimmed.starts_with("rem ") {
        return Some(Lang::Batch);
    }
    if trimmed.starts_with("windows registry editor") {
        return Some(Lang::Reg);
    }
    if trimmed.starts_with("[internetShortcut]".to_ascii_lowercase().as_str()) {
        return Some(Lang::Url);
    }
    if trimmed.starts_with("<html") || trimmed.starts_with("<!doctype html") {
        if text.contains("mshta") || text.contains("activexobject") || text.contains("hta:application") {
            return Some(Lang::Hta);
        }
        if text.contains("<script") {
            return Some(Lang::JavaScript);
        }
        return None;
    }
    if text.contains("param(") || text.contains("invoke-expression") || text.contains("new-object") || text.starts_with("$") {
        return Some(Lang::PowerShell);
    }
    if text.contains("createobject(") || text.contains("wscript.") || text.contains("dim ") && text.contains("set ") {
        return Some(Lang::VbScript);
    }
    if text.contains("<?php") {
        return Some(Lang::Php);
    }
    if text.contains("import socket") || text.contains("def main") || text.contains("import os") {
        return Some(Lang::Python);
    }
    None
}

fn looks_like_text(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(64 * 1024)];
    if sample.is_empty() {
        return false;
    }
    if sample.contains(&0) {
        // Allow UTF-16 text.
        let mut even_zero = 0;
        let mut odd_zero = 0;
        for (i, &b) in sample.iter().enumerate() {
            if b == 0 {
                if i % 2 == 0 {
                    even_zero += 1;
                } else {
                    odd_zero += 1;
                }
            }
        }
        let n = sample.len() as f64;
        if (even_zero as f64) > 0.4 * n || (odd_zero as f64) > 0.4 * n {
            return crate::core::entropy::printable_ratio(sample) > 0.45;
        }
        return false;
    }
    crate::core::entropy::printable_ratio(sample) > 0.95
}

fn zip_subtype(data: &[u8]) -> (FileKind, &'static str) {
    let head = &data[..data.len().min(256 * 1024)];
    if crate::core::strings::find_bytes(head, b"AndroidManifest.xml").is_some()
        || crate::core::strings::find_bytes(head, b"classes.dex").is_some()
    {
        return (FileKind::Apk, "Android APK (ZIP)");
    }
    if crate::core::strings::find_bytes(head, b"META-INF/MANIFEST.MF").is_some() {
        return (FileKind::Jar, "Java archive (ZIP)");
    }
    if crate::core::strings::find_bytes(head, b"[Content_Types].xml").is_some() {
        return (FileKind::OfficeOpenXml, "Office Open XML document (ZIP)");
    }
    (FileKind::Zip, "ZIP archive")
}

/// Detect the type of a file from its first bytes and its name.
pub fn detect(data: &[u8], path: &Path) -> FileType {
    let ext = extension(path);
    let mut ft = FileType {
        kind: FileKind::Unknown,
        description: String::new(),
        script: None,
        extension_mismatch: false,
    };
    if data.is_empty() {
        ft.kind = FileKind::Empty;
        ft.description = "empty file".into();
        return ft;
    }

    // --- executable formats ------------------------------------------------
    if starts(data, b"MZ") {
        ft.kind = FileKind::Pe;
        ft.description = "Windows PE executable".into();
        ft.extension_mismatch = DOCUMENT_EXTENSIONS.contains(&ext.as_str());
        return ft;
    }
    if starts(data, b"\x7fELF") {
        ft.kind = FileKind::Elf;
        ft.description = "ELF executable".into();
        return ft;
    }
    if data.len() >= 4 {
        let m = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let is_macho = matches!(m, 0xFEED_FACE | 0xFEED_FACF) || matches!(le, 0xFEED_FACE | 0xFEED_FACF);
        let is_fat = m == 0xCAFE_BABE || m == 0xBEBA_FECA;
        if is_macho || (is_fat && u32::from_be_bytes([data[4], data[5], data[6], data[7]]) <= 20) {
            ft.kind = FileKind::MachO;
            ft.description = "Mach-O executable".into();
            return ft;
        }
    }

    // --- archives and documents -------------------------------------------
    if starts(data, b"PK\x03\x04") || starts(data, b"PK\x05\x06") {
        let (kind, desc) = zip_subtype(data);
        ft.kind = kind;
        ft.description = desc.into();
        return ft;
    }
    if starts(data, b"Rar!\x1a\x07") {
        ft.kind = FileKind::Rar;
        ft.description = "RAR archive".into();
        return ft;
    }
    if starts(data, b"7z\xBC\xAF\x27\x1C") {
        ft.kind = FileKind::SevenZ;
        ft.description = "7-Zip archive".into();
        return ft;
    }
    if starts(data, b"\x1f\x8b") {
        ft.kind = FileKind::Gzip;
        ft.description = "gzip compressed data".into();
        return ft;
    }
    if starts(data, b"BZh") {
        ft.kind = FileKind::Bzip2;
        ft.description = "bzip2 compressed data".into();
        return ft;
    }
    if starts(data, b"\xfd7zXZ\x00") {
        ft.kind = FileKind::Xz;
        ft.description = "xz compressed data".into();
        return ft;
    }
    if data.len() > 262 && &data[257..262] == b"ustar" {
        ft.kind = FileKind::Tar;
        ft.description = "tar archive".into();
        return ft;
    }
    if starts(data, b"%PDF-") {
        ft.kind = FileKind::Pdf;
        ft.description = "PDF document".into();
        return ft;
    }
    if starts(data, b"{\\rtf") {
        ft.kind = FileKind::Rtf;
        ft.description = "RTF document".into();
        return ft;
    }
    if starts(data, &[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        ft.kind = FileKind::Lnk;
        ft.description = "Windows shortcut (LNK)".into();
        return ft;
    }
    if starts(data, &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        ft.kind = FileKind::Ole;
        ft.description = "OLE compound document".into();
        return ft;
    }
    if starts(data, b"MSCF") {
        ft.kind = FileKind::Cab;
        ft.description = "Windows cabinet".into();
        return ft;
    }
    if data.len() > 0x8006 && &data[0x8001..0x8006] == b"CD001" {
        ft.kind = FileKind::Iso;
        ft.description = "ISO 9660 disc image".into();
        return ft;
    }
    if starts(data, b"\x89PNG") || starts(data, b"\xff\xd8\xff") || starts(data, b"GIF8") || starts(data, b"BM") {
        ft.kind = FileKind::Image;
        ft.description = "image".into();
        return ft;
    }

    // --- scripts and text ---------------------------------------------------
    let by_ext = lang_for_extension(&ext);
    let text = looks_like_text(data);
    if let Some(lang) = by_ext {
        ft.kind = FileKind::Script;
        ft.script = Some(lang);
        ft.description = format!("{} script", lang.as_str());
        return ft;
    }
    if let Some(lang) = lang_from_shebang(data) {
        ft.kind = FileKind::Script;
        ft.script = Some(lang);
        ft.description = format!("{} script", lang.as_str());
        return ft;
    }
    if text {
        if let Some(lang) = lang_from_content(data) {
            ft.kind = FileKind::Script;
            ft.script = Some(lang);
            ft.description = format!("{} script", lang.as_str());
            return ft;
        }
        ft.kind = FileKind::Text;
        ft.description = "text".into();
        return ft;
    }

    ft.kind = FileKind::Data;
    ft.description = "binary data".into();
    ft
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn d(data: &[u8], name: &str) -> FileType {
        detect(data, &PathBuf::from(name))
    }

    #[test]
    fn executables() {
        assert_eq!(d(b"MZ\x90\x00", "a.exe").kind, FileKind::Pe);
        assert_eq!(d(b"\x7fELF\x02\x01", "a").kind, FileKind::Elf);
        assert_eq!(d(&[0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0], "a").kind, FileKind::MachO);
        assert_eq!(d(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2], "a").kind, FileKind::MachO);
        // A Java class file shares the fat magic but has a large "count".
        assert_ne!(d(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 55], "a.class").kind, FileKind::MachO);
    }

    #[test]
    fn archives_and_documents() {
        assert_eq!(d(b"PK\x03\x04rest", "a.zip").kind, FileKind::Zip);
        let jar = b"PK\x03\x04xxMETA-INF/MANIFEST.MFyy";
        assert_eq!(d(jar, "a.jar").kind, FileKind::Jar);
        let apk = b"PK\x03\x04xxAndroidManifest.xmlyy";
        assert_eq!(d(apk, "a.apk").kind, FileKind::Apk);
        let docx = b"PK\x03\x04[Content_Types].xml";
        assert_eq!(d(docx, "a.docx").kind, FileKind::OfficeOpenXml);
        assert_eq!(d(b"Rar!\x1a\x07\x00", "a.rar").kind, FileKind::Rar);
        assert_eq!(d(b"7z\xBC\xAF\x27\x1C", "a.7z").kind, FileKind::SevenZ);
        assert_eq!(d(b"\x1f\x8b\x08", "a.gz").kind, FileKind::Gzip);
        assert_eq!(d(b"BZh91AY&SY", "a.bz2").kind, FileKind::Bzip2);
        assert_eq!(d(b"\xfd7zXZ\x00", "a.xz").kind, FileKind::Xz);
        assert_eq!(d(b"%PDF-1.7", "a.pdf").kind, FileKind::Pdf);
        assert_eq!(d(b"{\\rtf1", "a.rtf").kind, FileKind::Rtf);
        assert_eq!(d(&[0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0], "a.lnk").kind, FileKind::Lnk);
        assert_eq!(d(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], "a.doc").kind, FileKind::Ole);
        assert_eq!(d(b"MSCF\0\0", "a.cab").kind, FileKind::Cab);
        assert_eq!(d(b"\x89PNG\r\n", "a.png").kind, FileKind::Image);
    }

    #[test]
    fn tar_needs_ustar() {
        let mut data = vec![0u8; 600];
        data[257..262].copy_from_slice(b"ustar");
        assert_eq!(d(&data, "a.tar").kind, FileKind::Tar);
        assert_ne!(d(&vec![0u8; 600], "a.tar").kind, FileKind::Tar);
    }

    #[test]
    fn scripts() {
        assert_eq!(d(b"Write-Host hi", "a.ps1").script, Some(Lang::PowerShell));
        assert_eq!(d(b"WScript.Echo", "a.vbs").script, Some(Lang::VbScript));
        assert_eq!(d(b"var x=1", "a.js").script, Some(Lang::JavaScript));
        assert_eq!(d(b"@echo off", "a.bat").script, Some(Lang::Batch));
        assert_eq!(d(b"#!/bin/bash\necho", "run").script, Some(Lang::Bash));
        assert_eq!(d(b"#!/usr/bin/env python3\nimport os", "run").script, Some(Lang::Python));
        assert_eq!(d(b"#!/usr/bin/perl\n", "run").script, Some(Lang::Perl));
        assert_eq!(d(b"<?php echo 1;", "x").script, Some(Lang::Php));
        assert_eq!(d(b"@echo off\r\ndir", "noext").script, Some(Lang::Batch));
        assert_eq!(d(b"Windows Registry Editor Version 5.00", "x.reg").script, Some(Lang::Reg));
        assert_eq!(d(b"hello world\nthis is text", "a.txt").kind, FileKind::Text);
    }

    #[test]
    fn utf16_text_is_text() {
        let mut data = Vec::new();
        for b in b"hello world" {
            data.push(*b);
            data.push(0);
        }
        assert_eq!(d(&data, "a.dat").kind, FileKind::Text);
    }

    #[test]
    fn mismatch_and_fallbacks() {
        assert!(d(b"MZ\x90\x00", "invoice.pdf").extension_mismatch);
        assert!(!d(b"MZ\x90\x00", "a.exe").extension_mismatch);
        assert!(!d(b"MZ\x90\x00", "a").extension_mismatch);
        assert_eq!(d(b"", "a").kind, FileKind::Empty);
        assert_eq!(d(&[0u8, 1, 2, 3, 4, 5], "a.bin").kind, FileKind::Data);
    }
}
