//! OpenVPN-like UDP outer wire framing (`P_CONTROL_HARD_RESET_CLIENT_V2`,
//! `P_CONTROL_HARD_RESET_SERVER_V2`, `P_CONTROL_V1`, and `P_DATA_V2` with 24-bit
//! `peer_id` O(1) demux) for multi-client Hub v2 sessions.
//!
//! Coexists seamlessly on the single shared Hub UDP socket alongside `quic-like`,
//! `media-like`, and `tls-like` because its leading opcode bytes (`0x38`, `0x40`,
//! `0x20`, `0x48`) never overlap with QUIC (`0xc3`/`0x43`), TLS (`0x16`/`0x17`),
//! or RTP media (`0x80..=0xbf`).

use std::io;

/// OpenVPN `P_CONTROL_V1` (opcode 4, key_id 0).
pub const OVPN_OP_CONTROL: u8 = 4 << 3; // 0x20
/// OpenVPN `P_CONTROL_HARD_RESET_CLIENT_V2` (opcode 7, key_id 0).
pub const OVPN_OP_HARD_RESET_CLIENT_V2: u8 = 7 << 3; // 0x38
/// OpenVPN `P_CONTROL_HARD_RESET_SERVER_V2` (opcode 8, key_id 0).
pub const OVPN_OP_HARD_RESET_SERVER_V2: u8 = 8 << 3; // 0x40
/// OpenVPN `P_DATA_V2` (opcode 9, key_id 0): `0x48 || peer_id[3] || payload`.
pub const OVPN_OP_DATA_V2: u8 = 9 << 3; // 0x48

/// Peeked classification of an incoming OpenVPN-like Hub UDP datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeekedOpenVpn<'a> {
    /// Handshake control packet (`HardResetClientV2`, `HardResetServerV2`, or `Control`).
    Handshake {
        /// Outer opcode byte.
        opcode: u8,
        /// Sender 8-byte OpenVPN session ID.
        sender_sid: [u8; 8],
        /// Inner Hub handshake payload bytes (`L2H2 || kind || ...`).
        body: &'a [u8],
    },
    /// Established `P_DATA_V2` packet with 24-bit peer demux ID.
    Data {
        /// Server-assigned 24-bit nonzero peer ID (`1..=0x00FF_FFFF`).
        peer_id24: u32,
        /// Protected inner payload bytes.
        protected: &'a [u8],
    },
}

/// Derive a deterministic nonzero 24-bit OpenVPN `P_DATA_V2` peer ID from a session SSRC.
pub const fn ovpn_peer_id24(ssrc: u32) -> u32 {
    let masked = ssrc & 0x00FF_FFFF;
    if masked == 0 { 1 } else { masked }
}

/// Inspect a UDP datagram and decode its OpenVPN-like outer framing if it matches.
pub fn peek_openvpn_udp(datagram: &[u8]) -> Option<PeekedOpenVpn<'_>> {
    let &first = datagram.first()?;
    let opcode = first & 0xf8;
    match opcode {
        OVPN_OP_DATA_V2 => {
            if datagram.len() < 5 {
                return None;
            }
            let peer_id24 = (u32::from(datagram[1]) << 16)
                | (u32::from(datagram[2]) << 8)
                | u32::from(datagram[3]);
            if peer_id24 == 0 {
                return None;
            }
            Some(PeekedOpenVpn::Data {
                peer_id24,
                protected: &datagram[4..],
            })
        }
        OVPN_OP_HARD_RESET_CLIENT_V2 | OVPN_OP_HARD_RESET_SERVER_V2 | OVPN_OP_CONTROL => {
            // Layout: opcode(1) | sender_sid(8) | ack_count(1) | acks(4*ack_count)
            //         | [remote_sid(8) if ack_count > 0] | packet_id(4) | body(..)
            if datagram.len() < 14 {
                return None;
            }
            let mut sender_sid = [0u8; 8];
            sender_sid.copy_from_slice(&datagram[1..9]);
            let ack_count = usize::from(datagram[9]);
            if ack_count > 4 {
                return None;
            }
            let mut pos = 10 + ack_count * 4;
            if ack_count > 0 {
                pos += 8; // remote_session_id
            }
            pos += 4; // control packet_id
            if pos >= datagram.len() {
                return None;
            }
            Some(PeekedOpenVpn::Handshake {
                opcode,
                sender_sid,
                body: &datagram[pos..],
            })
        }
        _ => None,
    }
}

/// Encode an OpenVPN-like handshake control datagram carrying `body`.
pub fn encode_openvpn_handshake(
    opcode: u8,
    sender_sid: [u8; 8],
    ack_remote: Option<([u8; 8], u32)>,
    packet_id: u32,
    body: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<usize> {
    out.clear();
    out.push(opcode & 0xf8);
    out.extend_from_slice(&sender_sid);
    if let Some((remote_sid, ack_id)) = ack_remote {
        out.push(1);
        out.extend_from_slice(&ack_id.to_be_bytes());
        out.extend_from_slice(&remote_sid);
    } else {
        out.push(0);
    }
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out.len())
}

/// Encode an established OpenVPN `P_DATA_V2` datagram (`0x48 || peer_id24[3] || protected`).
pub fn encode_openvpn_data_v2(
    peer_id24: u32,
    protected: &[u8],
    out: &mut [u8],
) -> io::Result<usize> {
    let total = 4usize
        .checked_add(protected.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ovpn data overflow"))?;
    if out.len() < total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ovpn output buffer too small",
        ));
    }
    let pid = if (peer_id24 & 0x00FF_FFFF) == 0 {
        1
    } else {
        peer_id24 & 0x00FF_FFFF
    };
    out[0] = OVPN_OP_DATA_V2;
    out[1] = ((pid >> 16) & 0xff) as u8;
    out[2] = ((pid >> 8) & 0xff) as u8;
    out[3] = (pid & 0xff) as u8;
    out[4..total].copy_from_slice(protected);
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openvpn_wire_handshake_and_data_v2_round_trip() -> io::Result<()> {
        let mut wire = Vec::new();
        let csid = [1, 2, 3, 4, 5, 6, 7, 8];
        let ssid = [9, 8, 7, 6, 5, 4, 3, 2];
        encode_openvpn_handshake(
            OVPN_OP_HARD_RESET_CLIENT_V2,
            csid,
            None,
            0,
            b"L2H2m1",
            &mut wire,
        )?;
        assert_eq!(
            peek_openvpn_udp(&wire),
            Some(PeekedOpenVpn::Handshake {
                opcode: OVPN_OP_HARD_RESET_CLIENT_V2,
                sender_sid: csid,
                body: b"L2H2m1",
            })
        );

        encode_openvpn_handshake(
            OVPN_OP_HARD_RESET_SERVER_V2,
            ssid,
            Some((csid, 0)),
            0,
            b"L2H2m2",
            &mut wire,
        )?;
        assert_eq!(
            peek_openvpn_udp(&wire),
            Some(PeekedOpenVpn::Handshake {
                opcode: OVPN_OP_HARD_RESET_SERVER_V2,
                sender_sid: ssid,
                body: b"L2H2m2",
            })
        );

        let mut buf = [0u8; 64];
        let pid = ovpn_peer_id24(0x1234_5678);
        let n = encode_openvpn_data_v2(pid, b"sealed-body", &mut buf)?;
        assert_eq!(
            peek_openvpn_udp(&buf[..n]),
            Some(PeekedOpenVpn::Data {
                peer_id24: 0x0034_5678,
                protected: b"sealed-body",
            })
        );
        Ok(())
    }
}
