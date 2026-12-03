//! Keyed per-datagram UDP obfuscator (ChaCha20 XOR stream mask).
//!
//! Transforms structured UDP headers and handshakes (such as Hub v2 `L2H2`,
//! `ServerGate`, or Quinn QUIC v1 Initials) into statistically uniform random
//! bytes with only 8 bytes of wire overhead (`salt[8] || masked_payload`).
//!
//! # Security boundary
//! This layer provides **wire obfuscation only** — it does not authenticate,
//! verify integrity, or check replay. Inner Noise AEAD, `ServerGate` HMAC, or
//! QUIC TLS 1.3 remains the sole source of authenticity, confidentiality, and
//! replay resistance.

use crate::{Error, MAX_PACKET_BYTES};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use ring::hkdf;
use zeroize::Zeroizing;

/// Per-datagram random salt length in bytes (`wire_len = OBFS_SALT_BYTES + plaintext.len()`).
pub const OBFS_SALT_BYTES: usize = 8;

const HKDF_SALT: &[u8] = b"l2tunnel/udp-obfs/v1/salt\0";
const HKDF_INFO: &[u8] = b"l2tunnel/udp-obfs/v1/chacha20-key-iv\0";
const DERIVED_LEN: usize = 36; // 32-byte ChaCha20 key + 4-byte fixed IV prefix

struct DerivedKeyLen;
impl hkdf::KeyType for DerivedKeyLen {
    fn len(&self) -> usize {
        DERIVED_LEN
    }
}

/// Keyed, stateless, allocation-free UDP datagram obfuscator.
#[derive(Clone)]
pub struct UdpObfs {
    key: Zeroizing<[u8; 32]>,
    iv_prefix: [u8; 4],
}

impl std::fmt::Debug for UdpObfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpObfs").finish_non_exhaustive()
    }
}

impl UdpObfs {
    /// Derive a domain-separated ChaCha20 obfuscation key from an explicit 32-byte PSK.
    ///
    /// Rejects all-zero PSKs to prevent accidental unkeyed configurations.
    pub fn new(psk: &[u8; 32]) -> Result<Self, Error> {
        if *psk == [0u8; 32] {
            return Err(Error::InvalidLimits);
        }
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT);
        let prk = salt.extract(psk);
        let okm = prk
            .expand(&[HKDF_INFO], DerivedKeyLen)
            .map_err(|_| Error::Crypto)?;
        let mut derived = Zeroizing::new([0u8; DERIVED_LEN]);
        okm.fill(&mut derived[..]).map_err(|_| Error::Crypto)?;
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&derived[..32]);
        let mut iv_prefix = [0u8; 4];
        iv_prefix.copy_from_slice(&derived[32..36]);
        Ok(Self { key, iv_prefix })
    }

    /// Derive an obfuscation key from a 64-char ASCII hex PSK string.
    pub fn from_hex(hex: &str) -> Result<Self, Error> {
        let trimmed = hex.trim();
        let bytes = trimmed.as_bytes();
        if bytes.len() != 64 {
            return Err(Error::Malformed);
        }
        let mut psk = Zeroizing::new([0u8; 32]);
        for (dst, pair) in psk.iter_mut().zip(bytes.chunks_exact(2)) {
            let hi = hex_nibble(pair[0])?;
            let lo = hex_nibble(pair[1])?;
            *dst = (hi << 4) | lo;
        }
        Self::new(&psk)
    }

    /// Exact wire byte length for a nonempty `plaintext_len` payload.
    pub fn wire_len(plaintext_len: usize) -> Result<usize, Error> {
        if plaintext_len == 0 {
            return Err(Error::Malformed);
        }
        let total = plaintext_len
            .checked_add(OBFS_SALT_BYTES)
            .ok_or(Error::TooLarge)?;
        if total > MAX_PACKET_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(total)
    }

    /// Mask `plaintext` into `out` using a fresh caller-supplied 8-byte `salt`.
    ///
    /// Writes `salt || (plaintext ^ ChaCha20(key, iv_prefix || salt))` and returns total bytes.
    pub fn seal(
        &self,
        salt: [u8; OBFS_SALT_BYTES],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let total = Self::wire_len(plaintext.len())?;
        if out.len() < total {
            return Err(Error::OutputTooSmall);
        }
        out[..OBFS_SALT_BYTES].copy_from_slice(&salt);
        out[OBFS_SALT_BYTES..total].copy_from_slice(plaintext);
        self.apply_stream(salt, &mut out[OBFS_SALT_BYTES..total])?;
        Ok(total)
    }

    /// Mask `plaintext` into a newly allocated `Vec<u8>`.
    pub fn seal_vec(
        &self,
        salt: [u8; OBFS_SALT_BYTES],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let total = Self::wire_len(plaintext.len())?;
        let mut out = vec![0u8; total];
        let _ = self.seal(salt, plaintext, &mut out)?;
        Ok(out)
    }

    /// Unmask `datagram` (`salt[8] || ciphertext`) into `out`, returning plaintext byte count.
    pub fn open(&self, datagram: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if datagram.len() <= OBFS_SALT_BYTES || datagram.len() > MAX_PACKET_BYTES {
            return Err(Error::Malformed);
        }
        let plain_len = datagram.len() - OBFS_SALT_BYTES;
        if out.len() < plain_len {
            return Err(Error::OutputTooSmall);
        }
        let mut salt = [0u8; OBFS_SALT_BYTES];
        salt.copy_from_slice(&datagram[..OBFS_SALT_BYTES]);
        out[..plain_len].copy_from_slice(&datagram[OBFS_SALT_BYTES..]);
        self.apply_stream(salt, &mut out[..plain_len])?;
        Ok(plain_len)
    }

    /// Unmask `datagram` in place, returning the unmasked plaintext tail slice (`&mut datagram[8..]`).
    pub fn open_in_place<'a>(&self, datagram: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        if datagram.len() <= OBFS_SALT_BYTES || datagram.len() > MAX_PACKET_BYTES {
            return Err(Error::Malformed);
        }
        let mut salt = [0u8; OBFS_SALT_BYTES];
        salt.copy_from_slice(&datagram[..OBFS_SALT_BYTES]);
        let body = &mut datagram[OBFS_SALT_BYTES..];
        self.apply_stream(salt, body)?;
        Ok(body)
    }

    fn apply_stream(&self, salt: [u8; OBFS_SALT_BYTES], body: &mut [u8]) -> Result<(), Error> {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.iv_prefix);
        nonce[4..12].copy_from_slice(&salt);
        let mut cipher = chacha20::ChaCha20::new_from_slices(&self.key[..], &nonce)
            .map_err(|_| Error::Crypto)?;
        cipher.try_apply_keystream(body).map_err(|_| Error::Crypto)
    }
}

fn hex_nibble(byte: u8) -> Result<u8, Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_unique_salts_and_error_bounds() -> Result<(), Error> {
        assert_eq!(UdpObfs::new(&[0u8; 32]).err(), Some(Error::InvalidLimits));
        let obfs = UdpObfs::new(&[0x5a; 32])?;
        let plain = b"L2H2\x01structured-header-and-payload";

        let mut wire_a = [0u8; 128];
        let len_a = obfs.seal([1, 2, 3, 4, 5, 6, 7, 8], plain, &mut wire_a)?;
        assert_eq!(len_a, OBFS_SALT_BYTES + plain.len());
        // No cleartext L2H2 magic survives on wire.
        assert!(!wire_a[..len_a].windows(4).any(|w| w == b"L2H2"));

        let mut wire_b = [0u8; 128];
        let len_b = obfs.seal([9, 8, 7, 6, 5, 4, 3, 2], plain, &mut wire_b)?;
        assert_eq!(len_a, len_b);
        assert_ne!(
            &wire_a[OBFS_SALT_BYTES..len_a],
            &wire_b[OBFS_SALT_BYTES..len_b]
        );

        let mut out = [0u8; 128];
        let got = obfs.open(&wire_a[..len_a], &mut out)?;
        assert_eq!(&out[..got], plain);

        let mut copy = wire_b[..len_b].to_vec();
        let in_place = obfs.open_in_place(&mut copy)?;
        assert_eq!(in_place, plain);

        // Wrong key decodes to unrelated bytes (inner AEAD/HMAC rejects silently).
        let wrong = UdpObfs::new(&[0xa5; 32])?;
        let mut wrong_out = [0u8; 128];
        let wn = wrong.open(&wire_a[..len_a], &mut wrong_out)?;
        assert_ne!(&wrong_out[..wn], plain);

        // Bounds checks.
        assert_eq!(obfs.seal([1; 8], &[], &mut wire_a), Err(Error::Malformed));
        assert_eq!(
            obfs.seal([1; 8], plain, &mut wire_a[..10]),
            Err(Error::OutputTooSmall)
        );
        assert_eq!(
            obfs.open(&wire_a[..OBFS_SALT_BYTES], &mut out),
            Err(Error::Malformed)
        );
        assert_eq!(
            obfs.open(&wire_a[..len_a], &mut out[..4]),
            Err(Error::OutputTooSmall)
        );
        Ok(())
    }

    #[test]
    fn obfs_output_popcount_is_near_uniform_random() -> Result<(), Error> {
        let obfs = UdpObfs::new(&[0x3c; 32])?;
        let zeros = vec![0u8; 1200];
        let mut wire = vec![0u8; 1200 + OBFS_SALT_BYTES];
        let n = obfs.seal(
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            &zeros,
            &mut wire,
        )?;
        let ones: u32 = wire[OBFS_SALT_BYTES..n]
            .iter()
            .map(|b| b.count_ones())
            .sum();
        let avg_bits = f64::from(ones) / 1200.0;
        assert!((3.5..=4.5).contains(&avg_bits), "avg_bits={avg_bits}");
        Ok(())
    }
}
