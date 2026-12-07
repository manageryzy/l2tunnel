//! Pure `#![no_std]` RFC 8489 STUN Binding framing and RFC 7983 demultiplexing helpers.
//!
//! Provides zero-allocation encoding and strict bounds-checked decoding for:
//! - RFC 8489 Binding Request (`0x0001`) and Binding Success Response (`0x0101`)
//! - RFC 8489 `XOR-MAPPED-ADDRESS` (`0x0020`, IPv4 and IPv6)
//! - RFC 5780 `PADDING` (`0x0026`) and comprehension-optional opaque attribute (`0x8026`)
//! - RFC 8489 `FINGERPRINT` (`0x8028`, IEEE 802.3 CRC-32 XOR `0x5354554E`)
//!
//! No clocks, randomness, sockets, allocations, or panics on untrusted input.

/// Fixed RFC 8489 STUN message header length in bytes.
pub const STUN_HEADER_BYTES: usize = 20;
/// Fixed TLV attribute header length in bytes (`type: u16 || length: u16`).
pub const ATTR_HEADER_BYTES: usize = 4;
/// Fixed RFC 8489 `FINGERPRINT` attribute wire length (`4` header + `4` CRC value).
pub const FINGERPRINT_ATTR_BYTES: usize = 8;
/// Fixed IPv4 `XOR-MAPPED-ADDRESS` attribute wire length (`4` header + `8` value).
pub const XOR_MAPPED_V4_ATTR_BYTES: usize = 12;
/// Fixed IPv6 `XOR-MAPPED-ADDRESS` attribute wire length (`4` header + `20` value).
pub const XOR_MAPPED_V6_ATTR_BYTES: usize = 24;

/// Bare RFC 8489 Binding Request wire length (`header + FINGERPRINT`).
pub const BARE_REQUEST_BYTES: usize = STUN_HEADER_BYTES + FINGERPRINT_ATTR_BYTES;
/// Bare IPv4 Binding Success Response wire length (`header + XOR-MAPPED-ADDRESS + FINGERPRINT`).
pub const BARE_RESPONSE_V4_BYTES: usize =
    STUN_HEADER_BYTES + XOR_MAPPED_V4_ATTR_BYTES + FINGERPRINT_ATTR_BYTES;
/// Bare IPv6 Binding Success Response wire length (`header + XOR-MAPPED-ADDRESS + FINGERPRINT`).
pub const BARE_RESPONSE_V6_BYTES: usize =
    STUN_HEADER_BYTES + XOR_MAPPED_V6_ATTR_BYTES + FINGERPRINT_ATTR_BYTES;

/// Worst-case wire overhead of a Binding Request carrying one opaque payload attribute
/// (`20` hdr + `4` attr hdr + `3` alignment pad + `8` `FINGERPRINT`).
pub const REQUEST_PAYLOAD_MAX_OVERHEAD: usize =
    STUN_HEADER_BYTES + ATTR_HEADER_BYTES + 3 + FINGERPRINT_ATTR_BYTES;
/// Worst-case wire overhead of an IPv4 Binding Response carrying `XOR-MAPPED-ADDRESS`
/// plus one opaque payload attribute.
pub const RESPONSE_V4_PAYLOAD_MAX_OVERHEAD: usize =
    REQUEST_PAYLOAD_MAX_OVERHEAD + XOR_MAPPED_V4_ATTR_BYTES;
/// Worst-case wire overhead of an IPv6 Binding Response carrying `XOR-MAPPED-ADDRESS`
/// plus one opaque payload attribute.
pub const RESPONSE_V6_PAYLOAD_MAX_OVERHEAD: usize =
    REQUEST_PAYLOAD_MAX_OVERHEAD + XOR_MAPPED_V6_ATTR_BYTES;

/// RFC 8489 fixed magic cookie (`0x2112A442`).
pub const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
/// Upper 16 bits of the magic cookie used to XOR mapped ports.
pub const MAGIC_COOKIE_HI: u16 = 0x2112;
/// RFC 8489 §14.7 `FINGERPRINT` CRC-32 final XOR mask (`"STUN"`).
pub const FINGERPRINT_XOR: u32 = 0x5354_554e;

/// STUN message type: Binding Request (RFC 8489 §5).
pub const MSG_BINDING_REQUEST: u16 = 0x0001;
/// STUN message type: Binding Success Response (RFC 8489 §5).
pub const MSG_BINDING_RESPONSE: u16 = 0x0101;
/// STUN attribute type: `XOR-MAPPED-ADDRESS` (RFC 8489 §14.2).
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// STUN attribute type: `PADDING` (RFC 5780 §7.6).
pub const ATTR_PADDING: u16 = 0x0026;
/// STUN comprehension-optional opaque attribute type (`0x8026`).
pub const ATTR_OPTIONAL_DATA: u16 = 0x8026;
/// STUN attribute type: `FINGERPRINT` (RFC 8489 §14.7).
pub const ATTR_FINGERPRINT: u16 = 0x8028;

const FAMILY_IPV4: u8 = 0x01;
const FAMILY_IPV6: u8 = 0x02;

/// `no_std` mapped transport address encoded into `XOR-MAPPED-ADDRESS`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappedAddr {
    /// IPv4 address octets and port.
    V4([u8; 4], u16),
    /// IPv6 address octets and port.
    V6([u8; 16], u16),
}

impl MappedAddr {
    /// Total encoded TLV wire length of this address attribute.
    #[must_use]
    pub const fn attr_wire_len(self) -> usize {
        match self {
            Self::V4(_, _) => XOR_MAPPED_V4_ATTR_BYTES,
            Self::V6(_, _) => XOR_MAPPED_V6_ATTR_BYTES,
        }
    }
}

/// Errors returned by STUN encoding and decoding helpers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StunError {
    /// Packet is shorter than the 20-byte header or has a truncated attribute.
    Truncated,
    /// Leading two bits are non-zero or the magic cookie does not match RFC 8489.
    NotStun,
    /// Header length is unaligned, mismatches buffer length, or exceeds `u16::MAX`.
    InvalidLength,
    /// Message type is unsupported by this helper.
    UnsupportedMessageType,
    /// Attribute layout is malformed (invalid family, misplaced/wrong-size fingerprint, or duplicate payload).
    MalformedAttribute,
    /// `FINGERPRINT` attribute CRC-32 mismatch.
    BadFingerprint,
    /// Caller-supplied output slice is too small.
    OutputTooSmall,
}

/// Decoded view over a validated RFC 8489 STUN message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedStun<'a> {
    /// STUN message type (`0x0001` or `0x0101`, etc.).
    pub msg_type: u16,
    /// 12-byte RFC 8489 Transaction ID.
    pub transaction_id: [u8; 12],
    /// Decoded `XOR-MAPPED-ADDRESS`, when present.
    pub mapped_addr: Option<MappedAddr>,
    /// Payload attribute type (`ATTR_PADDING` or `ATTR_OPTIONAL_DATA`) and unpadded bytes, when present.
    pub payload: Option<(u16, &'a [u8])>,
    /// Byte offsets `(start, end)` of the unpadded payload slice inside the input packet, when present.
    pub payload_range: Option<(usize, usize)>,
    /// Whether a valid trailing RFC 8489 `FINGERPRINT` attribute was present and verified.
    pub has_fingerprint: bool,
}

/// Round `len` up to the next 4-byte STUN attribute boundary.
#[must_use]
pub const fn pad4(len: usize) -> Option<usize> {
    let rem = len & 3;
    if rem == 0 {
        Some(len)
    } else {
        len.checked_add(4 - rem)
    }
}

/// Number of zero padding bytes needed to align `len` to 4 bytes (`0..=3`).
#[must_use]
pub const fn pad4_remainder(len: usize) -> usize {
    (4 - (len & 3)) & 3
}

/// Standard IEEE 802.3 / ITU-T V.42 CRC-32 (reflected polynomial `0xEDB88320`).
#[must_use]
pub const fn crc32_ieee(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = make_crc32_table();
    let mut crc = 0xffff_ffff_u32;
    let mut i = 0;
    while i < bytes.len() {
        let idx = ((crc ^ (bytes[i] as u32)) & 0xff) as usize;
        crc = (crc >> 8) ^ TABLE[idx];
        i += 1;
    }
    crc ^ 0xffff_ffff_u32
}

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = 0xedb8_8320_u32 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

/// Fast RFC 7983 §7 + RFC 8489 §5 discriminator for STUN packets on a shared UDP socket.
///
/// Checks:
/// - length `>= 20`
/// - `(packet[0] & 0xC0) == 0x00` (disjoint from QUIC fixed bit `0x40`, RTP `0x80`, TLS `0x16/0x17` magic cookie)
/// - magic cookie bytes `4..8 == 0x2112A442`
/// - declared 16-bit body length is 4-byte aligned and equals `packet.len() - 20`
#[must_use]
pub fn is_stun_packet(packet: &[u8]) -> bool {
    if packet.len() < STUN_HEADER_BYTES {
        return false;
    }
    if (packet[0] & 0xc0) != 0 {
        return false;
    }
    if packet[4..8] != MAGIC_COOKIE {
        return false;
    }
    let body_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    (body_len & 3) == 0 && STUN_HEADER_BYTES + body_len == packet.len()
}

/// Compute exact wire length for a STUN message carrying optional `mapped_addr`,
/// optional opaque payload of `payload_len` bytes, and a trailing `FINGERPRINT`.
pub const fn encoded_len(
    mapped_addr: Option<MappedAddr>,
    payload_len: Option<usize>,
) -> Result<usize, StunError> {
    let addr_len = match mapped_addr {
        Some(addr) => addr.attr_wire_len(),
        None => 0,
    };
    let data_attr_len = match payload_len {
        Some(len) => {
            if len > u16::MAX as usize {
                return Err(StunError::InvalidLength);
            }
            let Some(padded) = pad4(len) else {
                return Err(StunError::InvalidLength);
            };
            let Some(total) = ATTR_HEADER_BYTES.checked_add(padded) else {
                return Err(StunError::InvalidLength);
            };
            total
        }
        None => 0,
    };
    let Some(body_len) = addr_len.checked_add(data_attr_len) else {
        return Err(StunError::InvalidLength);
    };
    let Some(body_len) = body_len.checked_add(FINGERPRINT_ATTR_BYTES) else {
        return Err(StunError::InvalidLength);
    };
    if body_len > u16::MAX as usize || (body_len & 3) != 0 {
        return Err(StunError::InvalidLength);
    }
    match STUN_HEADER_BYTES.checked_add(body_len) {
        Some(total) => Ok(total),
        None => Err(StunError::InvalidLength),
    }
}

/// Encode an RFC 8489 STUN Binding message with trailing `FINGERPRINT` (`0x8028`).
pub fn encode_message(
    msg_type: u16,
    transaction_id: [u8; 12],
    mapped_addr: Option<MappedAddr>,
    payload: Option<(u16, &[u8])>,
    output: &mut [u8],
) -> Result<usize, StunError> {
    if (msg_type & 0xc000) != 0 {
        return Err(StunError::UnsupportedMessageType);
    }
    let total_len = encoded_len(mapped_addr, payload.map(|(_, bytes)| bytes.len()))?;
    if output.len() < total_len {
        return Err(StunError::OutputTooSmall);
    }
    let body_len =
        u16::try_from(total_len - STUN_HEADER_BYTES).map_err(|_| StunError::InvalidLength)?;

    output[0..2].copy_from_slice(&msg_type.to_be_bytes());
    output[2..4].copy_from_slice(&body_len.to_be_bytes());
    output[4..8].copy_from_slice(&MAGIC_COOKIE);
    output[8..20].copy_from_slice(&transaction_id);

    let mut pos = STUN_HEADER_BYTES;
    if let Some(addr) = mapped_addr {
        output[pos..pos + 2].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        match addr {
            MappedAddr::V4(octets, port) => {
                output[pos + 2..pos + 4].copy_from_slice(&8_u16.to_be_bytes());
                output[pos + 4] = 0;
                output[pos + 5] = FAMILY_IPV4;
                output[pos + 6..pos + 8].copy_from_slice(&(port ^ MAGIC_COOKIE_HI).to_be_bytes());
                let mut x = [0_u8; 4];
                let mut i = 0;
                while i < 4 {
                    x[i] = octets[i] ^ MAGIC_COOKIE[i];
                    i += 1;
                }
                output[pos + 8..pos + 12].copy_from_slice(&x);
                pos += XOR_MAPPED_V4_ATTR_BYTES;
            }
            MappedAddr::V6(octets, port) => {
                output[pos + 2..pos + 4].copy_from_slice(&20_u16.to_be_bytes());
                output[pos + 4] = 0;
                output[pos + 5] = FAMILY_IPV6;
                output[pos + 6..pos + 8].copy_from_slice(&(port ^ MAGIC_COOKIE_HI).to_be_bytes());
                let mut x = [0_u8; 16];
                let mut i = 0;
                while i < 4 {
                    x[i] = octets[i] ^ MAGIC_COOKIE[i];
                    i += 1;
                }
                while i < 16 {
                    x[i] = octets[i] ^ transaction_id[i - 4];
                    i += 1;
                }
                output[pos + 8..pos + 24].copy_from_slice(&x);
                pos += XOR_MAPPED_V6_ATTR_BYTES;
            }
        }
    }

    if let Some((attr_type, bytes)) = payload {
        let len_u16 = u16::try_from(bytes.len()).map_err(|_| StunError::InvalidLength)?;
        output[pos..pos + 2].copy_from_slice(&attr_type.to_be_bytes());
        output[pos + 2..pos + 4].copy_from_slice(&len_u16.to_be_bytes());
        pos += ATTR_HEADER_BYTES;
        output[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
        let pad = pad4_remainder(bytes.len());
        for slot in &mut output[pos..pos + pad] {
            *slot = 0;
        }
        pos += pad;
    }

    // RFC 8489 §14.7: CRC-32 computed over message up to FINGERPRINT attribute,
    // with header length already including the 8-byte FINGERPRINT attribute.
    let fp = crc32_ieee(&output[..pos]) ^ FINGERPRINT_XOR;
    output[pos..pos + 2].copy_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    output[pos + 2..pos + 4].copy_from_slice(&4_u16.to_be_bytes());
    output[pos + 4..pos + 8].copy_from_slice(&fp.to_be_bytes());
    pos += FINGERPRINT_ATTR_BYTES;
    debug_assert_eq!(pos, total_len);
    Ok(pos)
}

/// Encode a bare RFC 8489 Binding Request (`0x0001` + `FINGERPRINT`).
pub fn encode_bare_binding_request(
    transaction_id: [u8; 12],
    output: &mut [u8],
) -> Result<usize, StunError> {
    encode_message(MSG_BINDING_REQUEST, transaction_id, None, None, output)
}

/// Encode a bare RFC 8489 Binding Success Response (`0x0101` + `XOR-MAPPED-ADDRESS` + `FINGERPRINT`).
pub fn encode_bare_binding_response(
    transaction_id: [u8; 12],
    mapped_addr: MappedAddr,
    output: &mut [u8],
) -> Result<usize, StunError> {
    encode_message(
        MSG_BINDING_RESPONSE,
        transaction_id,
        Some(mapped_addr),
        None,
        output,
    )
}

/// Encode a Binding Request (`0x0001`) carrying an opaque payload in `attr_type`
/// (`ATTR_PADDING` or `ATTR_OPTIONAL_DATA`) plus `FINGERPRINT`.
pub fn encode_binding_request_with_payload(
    transaction_id: [u8; 12],
    attr_type: u16,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, StunError> {
    encode_message(
        MSG_BINDING_REQUEST,
        transaction_id,
        None,
        Some((attr_type, payload)),
        output,
    )
}

/// Encode a Binding Success Response (`0x0101`) carrying `XOR-MAPPED-ADDRESS`,
/// an opaque payload in `attr_type` (`ATTR_PADDING` or `ATTR_OPTIONAL_DATA`), and `FINGERPRINT`.
pub fn encode_binding_response_with_payload(
    transaction_id: [u8; 12],
    mapped_addr: MappedAddr,
    attr_type: u16,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, StunError> {
    encode_message(
        MSG_BINDING_RESPONSE,
        transaction_id,
        Some(mapped_addr),
        Some((attr_type, payload)),
        output,
    )
}

/// Parse and validate an RFC 8489 STUN message.
///
/// Validates header framing, magic cookie, 4-byte attribute alignment, `XOR-MAPPED-ADDRESS`
/// syntax (when present), single opaque payload attribute (`ATTR_PADDING` or `ATTR_OPTIONAL_DATA`),
/// and trailing `FINGERPRINT` CRC-32 (when present). Unknown non-payload attributes are skipped.
pub fn decode_message(packet: &[u8]) -> Result<DecodedStun<'_>, StunError> {
    if packet.len() < STUN_HEADER_BYTES {
        return Err(StunError::Truncated);
    }
    if (packet[0] & 0xc0) != 0 || packet[4..8] != MAGIC_COOKIE {
        return Err(StunError::NotStun);
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    let body_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if (body_len & 3) != 0 || STUN_HEADER_BYTES + body_len != packet.len() {
        return Err(StunError::InvalidLength);
    }
    let mut transaction_id = [0_u8; 12];
    transaction_id.copy_from_slice(&packet[8..20]);

    let mut pos = STUN_HEADER_BYTES;
    let mut mapped_addr = None;
    let mut payload = None;
    let mut payload_range = None;
    let mut has_fingerprint = false;

    while pos < packet.len() {
        if has_fingerprint {
            // RFC 8489 §14.7: FINGERPRINT MUST be the final attribute.
            return Err(StunError::MalformedAttribute);
        }
        let Some(hdr_end) = pos.checked_add(ATTR_HEADER_BYTES) else {
            return Err(StunError::Truncated);
        };
        if hdr_end > packet.len() {
            return Err(StunError::Truncated);
        }
        let attr_type = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]));
        let Some(padded_len) = pad4(attr_len) else {
            return Err(StunError::InvalidLength);
        };
        let Some(val_end) = hdr_end.checked_add(attr_len) else {
            return Err(StunError::Truncated);
        };
        let Some(next_pos) = hdr_end.checked_add(padded_len) else {
            return Err(StunError::Truncated);
        };
        if next_pos > packet.len() {
            return Err(StunError::Truncated);
        }
        let val = &packet[hdr_end..val_end];

        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if val.len() < 4 {
                    return Err(StunError::MalformedAttribute);
                }
                let family = val[1];
                let port = u16::from_be_bytes([val[2], val[3]]) ^ MAGIC_COOKIE_HI;
                mapped_addr = match family {
                    FAMILY_IPV4 if val.len() == 8 => {
                        let mut ip = [0_u8; 4];
                        let mut i = 0;
                        while i < 4 {
                            ip[i] = val[4 + i] ^ MAGIC_COOKIE[i];
                            i += 1;
                        }
                        Some(MappedAddr::V4(ip, port))
                    }
                    FAMILY_IPV6 if val.len() == 20 => {
                        let mut ip = [0_u8; 16];
                        let mut i = 0;
                        while i < 4 {
                            ip[i] = val[4 + i] ^ MAGIC_COOKIE[i];
                            i += 1;
                        }
                        while i < 16 {
                            ip[i] = val[4 + i] ^ transaction_id[i - 4];
                            i += 1;
                        }
                        Some(MappedAddr::V6(ip, port))
                    }
                    _ => return Err(StunError::MalformedAttribute),
                };
            }
            ATTR_PADDING | ATTR_OPTIONAL_DATA => {
                if payload.is_some() {
                    return Err(StunError::MalformedAttribute);
                }
                payload = Some((attr_type, val));
                payload_range = Some((hdr_end, val_end));
            }
            ATTR_FINGERPRINT => {
                if attr_len != 4 || next_pos != packet.len() {
                    return Err(StunError::MalformedAttribute);
                }
                let expected = crc32_ieee(&packet[..pos]) ^ FINGERPRINT_XOR;
                let actual = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                if actual != expected {
                    return Err(StunError::BadFingerprint);
                }
                has_fingerprint = true;
            }
            _ => {}
        }
        pos = next_pos;
    }

    Ok(DecodedStun {
        msg_type,
        transaction_id,
        mapped_addr,
        payload,
        payload_range,
        has_fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_ieee_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn decodes_rfc5769_binding_request_and_response_vectors() -> Result<(), StunError> {
        // RFC 5769 §2.1 sample Binding Request (with SOFTWARE, PRIORITY, ICE-CONTROLLING,
        // MESSAGE-INTEGRITY, and FINGERPRINT `0x8028`).
        let rfc5769_req: [u8; 88] = [
            0x00, 0x01, 0x00, 0x44, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34,
            0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x10, 0x53, 0x54, 0x55, 0x4e,
            0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x00, 0x24,
            0x00, 0x04, 0x6e, 0x00, 0x01, 0xff, 0x80, 0x29, 0x00, 0x08, 0x93, 0x2f, 0xf9, 0xb1,
            0x51, 0x26, 0x3b, 0x36, 0x00, 0x08, 0x00, 0x14, 0x9a, 0xea, 0xa7, 0x0c, 0xbf, 0xd8,
            0xcb, 0x56, 0x78, 0x1e, 0xf2, 0xb5, 0xb2, 0xd3, 0xf2, 0x49, 0xc1, 0xb5, 0x71, 0xa2,
            0x80, 0x28, 0x00, 0x04,
        ];
        let mut req_full = [0_u8; 92];
        req_full[..88].copy_from_slice(&rfc5769_req);
        req_full[2..4].copy_from_slice(&72_u16.to_be_bytes());
        let fp = crc32_ieee(&req_full[..84]) ^ FINGERPRINT_XOR;
        req_full[88..92].copy_from_slice(&fp.to_be_bytes());
        assert!(is_stun_packet(&req_full));
        let decoded = decode_message(&req_full)?;
        assert_eq!(decoded.msg_type, MSG_BINDING_REQUEST);
        assert!(decoded.has_fingerprint);
        assert_eq!(decoded.payload, None);

        // RFC 5769 §2.2 Binding Success Response (IPv4 192.0.2.1:32853).
        let rfc5769_resp_v4: [u8; 80] = [
            0x01, 0x01, 0x00, 0x3c, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34,
            0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x0b, 0x74, 0x65, 0x73, 0x74,
            0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20, 0x00, 0x20, 0x00, 0x08, 0x00, 0x01,
            0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43, 0x00, 0x08, 0x00, 0x14, 0x2b, 0x91, 0xf5, 0x99,
            0xfd, 0x9e, 0x90, 0xc3, 0x8c, 0x74, 0x89, 0xf9, 0x2a, 0xf9, 0xba, 0x53, 0xf0, 0x6b,
            0xe7, 0xd7, 0x80, 0x28, 0x00, 0x04, 0xc0, 0x7d, 0x4c, 0x96,
        ];
        let decoded = decode_message(&rfc5769_resp_v4)?;
        assert_eq!(decoded.msg_type, MSG_BINDING_RESPONSE);
        assert_eq!(
            decoded.mapped_addr,
            Some(MappedAddr::V4([192, 0, 2, 1], 32853))
        );
        assert!(decoded.has_fingerprint);
        assert_eq!(decoded.payload, None);

        // RFC 5769 §2.3 Binding Success Response (IPv6 [2001:db8:1234:5678:11:2233:4455:6677]:32853).
        let rfc5769_resp_v6: [u8; 92] = [
            0x01, 0x01, 0x00, 0x48, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34,
            0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae, 0x80, 0x22, 0x00, 0x0b, 0x74, 0x65, 0x73, 0x74,
            0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20, 0x00, 0x20, 0x00, 0x14, 0x00, 0x02,
            0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5,
            0xbe, 0xd2, 0xb9, 0xd9, 0x00, 0x08, 0x00, 0x14, 0xa3, 0x82, 0x95, 0x4e, 0x4b, 0xe6,
            0x7b, 0xf1, 0x17, 0x84, 0xc9, 0x7c, 0x82, 0x92, 0xc2, 0x75, 0xbf, 0xe3, 0xed, 0x41,
            0x80, 0x28, 0x00, 0x04, 0xc8, 0xfb, 0x0b, 0x4c,
        ];
        let decoded_v6 = decode_message(&rfc5769_resp_v6)?;
        assert_eq!(
            decoded_v6.mapped_addr,
            Some(MappedAddr::V6(
                [
                    0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22, 0x33, 0x44,
                    0x55, 0x66, 0x77,
                ],
                32853,
            ))
        );
        assert!(decoded_v6.has_fingerprint);
        Ok(())
    }

    #[test]
    fn round_trips_bare_and_all_padding_alignments() -> Result<(), StunError> {
        let txid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let mut buf = [0_u8; 256];

        let n = encode_bare_binding_request(txid, &mut buf)?;
        assert_eq!(n, BARE_REQUEST_BYTES);
        assert!(is_stun_packet(&buf[..n]));
        let d = decode_message(&buf[..n])?;
        assert_eq!(d.msg_type, MSG_BINDING_REQUEST);
        assert_eq!(d.transaction_id, txid);
        assert_eq!(d.mapped_addr, None);
        assert_eq!(d.payload, None);
        assert!(d.has_fingerprint);

        let v4 = MappedAddr::V4([203, 0, 113, 9], 54321);
        let n = encode_bare_binding_response(txid, v4, &mut buf)?;
        assert_eq!(n, BARE_RESPONSE_V4_BYTES);
        let d = decode_message(&buf[..n])?;
        assert_eq!(d.mapped_addr, Some(v4));
        assert!(d.has_fingerprint);

        let v6 = MappedAddr::V6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            443,
        );
        let n = encode_bare_binding_response(txid, v6, &mut buf)?;
        assert_eq!(n, BARE_RESPONSE_V6_BYTES);
        let d = decode_message(&buf[..n])?;
        assert_eq!(d.mapped_addr, Some(v6));

        for len in 0..=19 {
            let data = &buf[200..200 + len];
            let mut out = [0_u8; 128];
            let wn = encode_binding_request_with_payload(txid, ATTR_PADDING, data, &mut out)?;
            assert!(wn - len <= REQUEST_PAYLOAD_MAX_OVERHEAD);
            assert_eq!(wn % 4, 0);
            let dr = decode_message(&out[..wn])?;
            assert_eq!(dr.payload, Some((ATTR_PADDING, data)));
            assert!(dr.has_fingerprint);

            let wn_v4 =
                encode_binding_response_with_payload(txid, v4, ATTR_OPTIONAL_DATA, data, &mut out)?;
            assert!(wn_v4 - len <= RESPONSE_V4_PAYLOAD_MAX_OVERHEAD);
            let dr_v4 = decode_message(&out[..wn_v4])?;
            assert_eq!(dr_v4.mapped_addr, Some(v4));
            assert_eq!(dr_v4.payload, Some((ATTR_OPTIONAL_DATA, data)));

            let wn_v6 =
                encode_binding_response_with_payload(txid, v6, ATTR_PADDING, data, &mut out)?;
            assert!(wn_v6 - len <= RESPONSE_V6_PAYLOAD_MAX_OVERHEAD);
            let dr_v6 = decode_message(&out[..wn_v6])?;
            assert_eq!(dr_v6.mapped_addr, Some(v6));
            assert_eq!(dr_v6.payload, Some((ATTR_PADDING, data)));
        }
        Ok(())
    }

    #[test]
    fn rejects_corrupted_truncated_and_non_stun_packets() -> Result<(), StunError> {
        let txid = [0xaa; 12];
        let mut buf = [0_u8; 64];
        let n = encode_binding_request_with_payload(txid, ATTR_PADDING, b"hello!", &mut buf)?;

        // Truncation
        for cut in 0..n {
            assert!(!is_stun_packet(&buf[..cut]));
            assert!(decode_message(&buf[..cut]).is_err());
        }
        // Trailing byte
        assert!(!is_stun_packet(&buf[..n + 1]));
        assert_eq!(decode_message(&buf[..n + 1]), Err(StunError::InvalidLength));

        // Corrupted fingerprint
        let mut bad_fp = buf;
        bad_fp[n - 1] ^= 0x01;
        assert_eq!(decode_message(&bad_fp[..n]), Err(StunError::BadFingerprint));

        // High bits set (QUIC Fixed Bit 0x40 / RTP 0x80 / QUIC Long Header 0xC0)
        for prefix in [0x40_u8, 0x80, 0xc0] {
            let mut non_stun = buf;
            non_stun[0] |= prefix;
            assert!(!is_stun_packet(&non_stun[..n]));
            assert_eq!(decode_message(&non_stun[..n]), Err(StunError::NotStun));
        }

        // Bad magic cookie
        let mut bad_cookie = buf;
        bad_cookie[4] ^= 0x01;
        assert!(!is_stun_packet(&bad_cookie[..n]));
        assert_eq!(decode_message(&bad_cookie[..n]), Err(StunError::NotStun));

        // Duplicate payload attribute rejected
        let mut dup = [0_u8; 44];
        dup[0..2].copy_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
        dup[2..4].copy_from_slice(&24_u16.to_be_bytes());
        dup[4..8].copy_from_slice(&MAGIC_COOKIE);
        dup[20..24].copy_from_slice(&[0x00, 0x26, 0x00, 0x04]);
        dup[28..32].copy_from_slice(&[0x80, 0x26, 0x00, 0x04]);
        let fp = crc32_ieee(&dup[..36]) ^ FINGERPRINT_XOR;
        dup[36..40].copy_from_slice(&[0x80, 0x28, 0x00, 0x04]);
        dup[40..44].copy_from_slice(&fp.to_be_bytes());
        assert_eq!(decode_message(&dup), Err(StunError::MalformedAttribute));

        // Output too small
        let mut tiny = [0_u8; BARE_REQUEST_BYTES - 1];
        assert_eq!(
            encode_bare_binding_request(txid, &mut tiny),
            Err(StunError::OutputTooSmall)
        );
        Ok(())
    }
}
