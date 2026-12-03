//! Full-packet obfuscated UDP (`udp-obfs`) framing for Hub v2.
//!
//! Every datagram on the wire is sealed with [`l2tunnel_security::udp_obfs::UdpObfs`]
//! (`salt[8] || ChaCha20(key, nonce)(inner)`), producing uniform-entropy packets with
//! zero cleartext magic, version, or connection-ID bytes. Handshake flights append a
//! random `0..=64`-byte tail pad inside the encrypted envelope to break fixed-length
//! handshake signatures.

use l2tunnel_security::udp_obfs::{OBFS_SALT_BYTES, UdpObfs};
use ring::rand::{SecureRandom, SystemRandom};
use std::io;

/// Inner envelope discriminator for obfuscated Hub v2 handshake flights.
pub const OBFS_KIND_HANDSHAKE: u8 = 0x00;
/// Inner envelope discriminator for obfuscated Hub v2 established data packets.
pub const OBFS_KIND_DATA: u8 = 0x01;
/// Maximum random tail padding bytes appended inside encrypted handshake envelopes.
pub const OBFS_MAX_HANDSHAKE_PAD: usize = 64;
/// Inner header bytes for an established data packet (`kind[1] || cid[8]`).
pub const OBFS_DATA_HEADER_BYTES: usize = 9;

/// Decoded inner frame after removing [`UdpObfs`] outer masking.
pub enum OpenedObfsPacket<'a> {
    /// Handshake payload (with random tail padding stripped).
    Handshake(&'a [u8]),
    /// Established data packet routed by 64-bit `cid`.
    Data {
        /// Server-assigned session CID.
        cid: u64,
        /// Inner protected Noise/Compact payload.
        protected: &'a [u8],
    },
}

/// Seal a handshake flight inside `[0x00, pad_len, body.., random_pad[pad_len]]`
/// and mask the entire datagram with `obfs`.
pub fn seal_obfs_handshake(obfs: &UdpObfs, body: &[u8]) -> io::Result<Vec<u8>> {
    let mut pad_byte = [0u8; 1];
    let rng = SystemRandom::new();
    rng.fill(&mut pad_byte)
        .map_err(|_| io::Error::other("system randomness unavailable"))?;
    let pad_len = usize::from(pad_byte[0]) % (OBFS_MAX_HANDSHAKE_PAD + 1);
    let mut inner = Vec::with_capacity(2 + body.len() + pad_len);
    inner.push(OBFS_KIND_HANDSHAKE);
    let pad_u8 = u8::try_from(pad_len).map_err(|_| io::Error::other("pad length overflow"))?;
    inner.push(pad_u8);
    inner.extend_from_slice(body);
    if pad_len > 0 {
        let start = inner.len();
        inner.resize(start + pad_len, 0);
        rng.fill(&mut inner[start..])
            .map_err(|_| io::Error::other("system randomness unavailable"))?;
    }
    let mut salt = [0u8; OBFS_SALT_BYTES];
    rng.fill(&mut salt)
        .map_err(|_| io::Error::other("system randomness unavailable"))?;
    obfs.seal_vec(salt, &inner)
        .map_err(|e| io::Error::other(format!("udp-obfs seal handshake: {e}")))
}

/// Seal an established data payload inside `[0x01, cid_be[8], protected..]` and
/// mask the entire datagram with `obfs` into `wire_out` without per-packet allocation.
pub fn seal_obfs_data(
    obfs: &UdpObfs,
    cid: u64,
    protected: &[u8],
    inner_scratch: &mut Vec<u8>,
    wire_out: &mut Vec<u8>,
) -> io::Result<usize> {
    let inner_len = OBFS_DATA_HEADER_BYTES
        .checked_add(protected.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "udp-obfs data overflow"))?;
    inner_scratch.clear();
    if inner_scratch.capacity() < inner_len {
        inner_scratch.reserve(inner_len - inner_scratch.len());
    }
    inner_scratch.push(OBFS_KIND_DATA);
    inner_scratch.extend_from_slice(&cid.to_be_bytes());
    inner_scratch.extend_from_slice(protected);

    let wire_len = OBFS_SALT_BYTES
        .checked_add(inner_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "udp-obfs wire overflow"))?;
    if wire_out.len() < wire_len {
        wire_out.resize(wire_len, 0);
    }
    let mut salt = [0u8; OBFS_SALT_BYTES];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| io::Error::other("system randomness unavailable"))?;
    obfs.seal(salt, inner_scratch, &mut wire_out[..wire_len])
        .map_err(|e| io::Error::other(format!("udp-obfs seal data: {e}")))
}

/// Remove outer [`UdpObfs`] masking into `plain_buf` and parse the inner envelope.
///
/// Returns `None` on any malformed, truncated, or unauthentic-looking datagram so the
/// caller silently drops active probes with zero wire response.
pub fn open_obfs_packet<'a>(
    obfs: &UdpObfs,
    wire: &[u8],
    plain_buf: &'a mut Vec<u8>,
) -> Option<OpenedObfsPacket<'a>> {
    let plain_len = wire.len().checked_sub(OBFS_SALT_BYTES)?;
    if plain_len < 2 {
        return None;
    }
    if plain_buf.len() < plain_len {
        plain_buf.resize(plain_len, 0);
    }
    let n = obfs.open(wire, &mut plain_buf[..plain_len]).ok()?;
    let inner = &plain_buf[..n];
    match *inner.first()? {
        OBFS_KIND_HANDSHAKE => {
            let pad_len = usize::from(*inner.get(1)?);
            if pad_len > OBFS_MAX_HANDSHAKE_PAD {
                return None;
            }
            let body_end = inner.len().checked_sub(pad_len)?;
            if body_end < 2 {
                return None;
            }
            Some(OpenedObfsPacket::Handshake(&inner[2..body_end]))
        }
        OBFS_KIND_DATA => {
            if inner.len() <= OBFS_DATA_HEADER_BYTES {
                return None;
            }
            let cid = u64::from_be_bytes([
                inner[1], inner[2], inner[3], inner[4], inner[5], inner[6], inner[7], inner[8],
            ]);
            Some(OpenedObfsPacket::Data {
                cid,
                protected: &inner[OBFS_DATA_HEADER_BYTES..],
            })
        }
        _ => None,
    }
}
