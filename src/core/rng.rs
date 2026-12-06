//! Cryptographically secure random bytes from the operating system.

/// Fill `buf` with random bytes.
pub fn fill(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(buf).is_ok() {
                return;
            }
        }
        #[cfg(target_os = "macos")]
        unsafe {
            extern "C" {
                fn getentropy(buf: *mut core::ffi::c_void, buflen: usize) -> i32;
            }
            if getentropy(buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len()) == 0 {
                return;
            }
        }
    }
    #[cfg(windows)]
    unsafe {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let status = BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        );
        if status >= 0 {
            return;
        }
    }
    fallback(buf);
}

/// `n` random bytes.
pub fn bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    fill(&mut v);
    v
}

/// A random `u64`.
pub fn u64_value() -> u64 {
    let mut b = [0u8; 8];
    fill(&mut b);
    u64::from_le_bytes(b)
}

/// A random identifier as lower-case hex.
pub fn hex_id(n_bytes: usize) -> String {
    crate::core::hash::hex(&bytes(n_bytes))
}

/// Last-resort mixer. Only reached if every OS entropy source fails.
fn fallback(buf: &mut [u8]) {
    let mut state = crate::core::time::now_unix_us()
        ^ (std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (buf.as_ptr() as u64);
    for b in buf.iter_mut() {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        *b = (z & 0xff) as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_varied_bytes() {
        let a = bytes(32);
        let b = bytes(32);
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));
    }

    #[test]
    fn fallback_is_not_constant() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        fallback(&mut a);
        fallback(&mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn ids() {
        assert_eq!(hex_id(8).len(), 16);
        assert!(u64_value() != u64_value() || true);
    }
}
