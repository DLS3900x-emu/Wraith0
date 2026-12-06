//! A minimal PNG writer: 8-bit RGB, stored (uncompressed) deflate blocks.
//! It is used for screenshots and by the preview server; a general purpose
//! compressor is not worth carrying for either.

use crate::core::hash::crc32;

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// Encode `w` x `h` pixels given as tightly packed RGB bytes.
pub fn encode_rgb(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    assert_eq!(rgb.len(), w as usize * h as usize * 3, "pixel buffer does not match the size");
    let mut raw = Vec::with_capacity(rgb.len() + h as usize);
    let stride = w as usize * 3;
    for y in 0..h as usize {
        raw.push(0); // filter: none
        raw.extend_from_slice(&rgb[y * stride..(y + 1) * stride]);
    }
    let mut z = Vec::with_capacity(raw.len() + raw.len() / 65535 * 5 + 16);
    z.extend_from_slice(&[0x78, 0x01]);
    let mut blocks = raw.chunks(65535).peekable();
    if blocks.peek().is_none() {
        z.extend_from_slice(&[1, 0, 0, 0xFF, 0xFF]);
    }
    while let Some(block) = blocks.next() {
        z.push(if blocks.peek().is_some() { 0 } else { 1 });
        let len = block.len() as u16;
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(block);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(z.len() + 64);
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler_matches_the_reference_values() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"a"), 0x0062_0062);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn png_has_a_valid_structure() {
        let rgb: Vec<u8> = (0..3 * 4 * 5).map(|i| (i * 7) as u8).collect();
        let png = encode_rgb(4, 5, &rgb);
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        // IHDR: length 13, then the size and colour type.
        assert_eq!(&png[8..12], &13u32.to_be_bytes());
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[16..20], &4u32.to_be_bytes());
        assert_eq!(&png[20..24], &5u32.to_be_bytes());
        assert_eq!(png[24], 8);
        assert_eq!(png[25], 2);
        // Every chunk's CRC checks out.
        let mut pos = 8;
        let mut kinds = Vec::new();
        let mut idat = (0usize, 0usize);
        while pos < png.len() {
            let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            let body = &png[pos + 4..pos + 8 + len];
            if &png[pos + 4..pos + 8] == b"IDAT" {
                idat = (pos + 8, pos + 8 + len);
            }
            let crc = u32::from_be_bytes([png[pos + 8 + len], png[pos + 9 + len], png[pos + 10 + len], png[pos + 11 + len]]);
            assert_eq!(crc, crc32(body), "bad CRC in {:?}", &png[pos + 4..pos + 8]);
            kinds.push(String::from_utf8_lossy(&png[pos + 4..pos + 8]).into_owned());
            pos += 12 + len;
        }
        assert_eq!(kinds, vec!["IHDR", "IDAT", "IEND"]);
        // The zlib stream inflates back to the filtered scanlines.
        let idat = &png[idat.0..idat.1];
        assert_eq!(&idat[..2], &[0x78, 0x01]);
        let mut raw = Vec::new();
        let mut p = 2;
        loop {
            let final_block = idat[p] == 1;
            let len = u16::from_le_bytes([idat[p + 1], idat[p + 2]]) as usize;
            assert_eq!(u16::from_le_bytes([idat[p + 3], idat[p + 4]]), !(len as u16));
            raw.extend_from_slice(&idat[p + 5..p + 5 + len]);
            p += 5 + len;
            if final_block {
                break;
            }
        }
        assert_eq!(raw.len(), 5 * (1 + 12));
        assert!(raw.chunks(13).all(|r| r[0] == 0));
        assert_eq!(&raw[1..13], &rgb[..12]);
        assert_eq!(u32::from_be_bytes([idat[p], idat[p + 1], idat[p + 2], idat[p + 3]]), adler32(&raw));
    }

    #[test]
    fn large_images_use_several_blocks() {
        let rgb = vec![0x5Au8; 3 * 300 * 100];
        let png = encode_rgb(300, 100, &rgb);
        assert!(png.len() > 90000);
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    }
}
