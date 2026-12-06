//! The encrypted container used by the quarantine vault.
//!
//! Layout of a sealed object:
//!
//! ```text
//! magic "WQ01" | salt (16) | iv (16) | ciphertext (n * 16) | tag (32)
//! ```
//!
//! * The AES-256 key and the HMAC-SHA256 key are derived from the vault's
//!   master secret and the per-object salt, so every object has its own keys.
//! * The tag covers `salt | iv | ciphertext` (encrypt-then-MAC), which makes
//!   tampering detectable before any decryption happens.
//! * The plaintext is padded with PKCS#7.

use crate::core::crypto;
use crate::core::rng;

pub const MAGIC: &[u8; 4] = b"WQ01";
const SALT_LEN: usize = 16;
const IV_LEN: usize = 16;
const TAG_LEN: usize = 32;

/// A sealed object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub salt: [u8; SALT_LEN],
    pub iv: [u8; IV_LEN],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG_LEN],
}

/// Derive the per-object encryption and authentication keys.
fn derive(master: &[u8], salt: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut enc_input = salt.to_vec();
    enc_input.extend_from_slice(b"wraith-quarantine-enc");
    let mut mac_input = salt.to_vec();
    mac_input.extend_from_slice(b"wraith-quarantine-mac");
    (crypto::hmac_sha256(master, &enc_input).to_vec(), crypto::hmac_sha256(master, &mac_input).to_vec())
}

fn tag_of(mac_key: &[u8], salt: &[u8], iv: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
    let mut buf = Vec::with_capacity(salt.len() + iv.len() + ciphertext.len());
    buf.extend_from_slice(salt);
    buf.extend_from_slice(iv);
    buf.extend_from_slice(ciphertext);
    crypto::hmac_sha256(mac_key, &buf)
}

impl Sealed {
    /// Encrypt `plaintext` under `master`.
    pub fn seal(master: &[u8], plaintext: &[u8]) -> Result<Sealed, String> {
        let mut salt = [0u8; SALT_LEN];
        let mut iv = [0u8; IV_LEN];
        rng::fill(&mut salt);
        rng::fill(&mut iv);
        Self::seal_with(master, plaintext, salt, iv)
    }

    /// Deterministic variant used by the tests.
    pub fn seal_with(master: &[u8], plaintext: &[u8], salt: [u8; SALT_LEN], iv: [u8; IV_LEN]) -> Result<Sealed, String> {
        if master.is_empty() {
            return Err("empty master secret".into());
        }
        let (enc_key, mac_key) = derive(master, &salt);
        let padded = crypto::pkcs7_pad(plaintext);
        let ciphertext = crypto::aes_cbc_encrypt(&enc_key, &iv, &padded).ok_or("AES encryption failed")?;
        let tag = tag_of(&mac_key, &salt, &iv, &ciphertext);
        Ok(Sealed { salt, iv, ciphertext, tag })
    }

    /// Verify and decrypt.
    pub fn open(&self, master: &[u8]) -> Result<Vec<u8>, String> {
        if master.is_empty() {
            return Err("empty master secret".into());
        }
        let (enc_key, mac_key) = derive(master, &self.salt);
        let expect = tag_of(&mac_key, &self.salt, &self.iv, &self.ciphertext);
        if !crypto::ct_eq(&expect, &self.tag) {
            return Err("authentication tag mismatch (object was modified)".into());
        }
        let plain = crypto::aes_cbc_decrypt(&enc_key, &self.iv, &self.ciphertext).ok_or("AES decryption failed")?;
        let unpadded = crypto::pkcs7_unpad(&plain).ok_or("invalid padding")?;
        Ok(unpadded.to_vec())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + SALT_LEN + IV_LEN + self.ciphertext.len() + TAG_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.iv);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Sealed, String> {
        let min = 4 + SALT_LEN + IV_LEN + TAG_LEN;
        if bytes.len() < min {
            return Err("object is truncated".into());
        }
        if &bytes[..4] != MAGIC {
            return Err("not a Wraith quarantine object".into());
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[4..4 + SALT_LEN]);
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(&bytes[4 + SALT_LEN..4 + SALT_LEN + IV_LEN]);
        let ct_end = bytes.len() - TAG_LEN;
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&bytes[ct_end..]);
        let ciphertext = bytes[4 + SALT_LEN + IV_LEN..ct_end].to_vec();
        if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
            return Err("ciphertext length is not a multiple of the block size".into());
        }
        Ok(Sealed { salt, iv, ciphertext, tag })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_round_trip() {
        let master = b"0123456789abcdef0123456789abcdef";
        for len in [0usize, 1, 15, 16, 17, 4096] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            let sealed = Sealed::seal(master, &plain).unwrap();
            assert_eq!(sealed.ciphertext.len() % 16, 0);
            assert_eq!(sealed.open(master).unwrap(), plain);
            let bytes = sealed.encode();
            assert_eq!(Sealed::decode(&bytes).unwrap(), sealed);
        }
    }

    #[test]
    fn wrong_key_and_tampering_are_detected() {
        let master = b"master-secret";
        let sealed = Sealed::seal(master, b"top secret payload").unwrap();
        assert!(sealed.open(b"another-secret").is_err());
        assert!(Sealed::seal(b"", b"x").is_err());
        assert!(sealed.open(b"").is_err());

        let mut bad = sealed.clone();
        bad.ciphertext[0] ^= 1;
        assert!(bad.open(master).unwrap_err().contains("tag"));

        let mut bad = sealed.clone();
        bad.tag[31] ^= 0x80;
        assert!(bad.open(master).is_err());

        let mut bad = sealed.clone();
        bad.iv[3] ^= 0x10;
        assert!(bad.open(master).is_err());

        let mut bytes = sealed.encode();
        let n = bytes.len();
        bytes[n - 1] ^= 1;
        assert!(Sealed::decode(&bytes).unwrap().open(master).is_err());
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(Sealed::decode(b"WQ01").is_err());
        assert!(Sealed::decode(b"XXXX00000000000000000000000000000000000000000000000000000000000000000000").is_err());
        let mut bytes = Sealed::seal(b"k", b"data").unwrap().encode();
        bytes.truncate(bytes.len() - 3);
        assert!(Sealed::decode(&bytes).is_err());
        // A ciphertext that is not a whole number of blocks.
        let mut sealed = Sealed::seal(b"k", b"data").unwrap();
        sealed.ciphertext.push(0);
        assert!(Sealed::decode(&sealed.encode()).is_err());
    }

    #[test]
    fn every_object_gets_its_own_keys() {
        let master = b"m";
        let a = Sealed::seal(master, b"same").unwrap();
        let b = Sealed::seal(master, b"same").unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.iv, b.iv);
        assert_ne!(a.ciphertext, b.ciphertext);
    }
}
