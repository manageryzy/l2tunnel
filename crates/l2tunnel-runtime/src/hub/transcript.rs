//! Transcript inputs and legacy protection shared by the Hub client and server.

use super::*;

pub(super) fn config(
    profile: NoiseProfile,
    session: SessionId,
    carrier: ActiveCarrier,
    deadline: Time,
) -> HubConfig {
    // These are deployed transcript inputs. QUIC and HTTPS share the 0x88
    // tag even though they have different policies and legacy protection.
    let tag = match carrier {
        ActiveCarrier::QuicLike => Appearance::QuicLike as u8,
        ActiveCarrier::MediaLike => Appearance::MediaLike as u8,
        ActiveCarrier::TlsLike => Appearance::TlsLike as u8,
        ActiveCarrier::StunLike => Appearance::StunLike as u8,
        ActiveCarrier::OpenVpnLike => 0x55,
        ActiveCarrier::UdpObfs => 0x66,
        ActiveCarrier::TcpTls => 0x77,
        ActiveCarrier::Quic | ActiveCarrier::HttpsH2 => 0x88,
        ActiveCarrier::RawPacket => 0x99,
    };
    HubConfig {
        profile,
        binding: HubBinding {
            session,
            configuration: [0x42; 32],
            carrier: [tag; 32],
            outer: [0x24; 32],
        },
        deadline,
    }
}

pub(super) fn protection(
    carrier: ActiveCarrier,
    negotiated: Option<HubNegotiatedProfile>,
) -> HubProtectionSuite {
    match negotiated {
        Some(profile) => profile.protection,
        None if carrier == ActiveCarrier::HttpsH2 => HubProtectionSuite::OuterTransportOnly,
        None => HubProtectionSuite::ChaCha20Poly1305,
    }
}

pub(super) fn datagram(session: SessionId, tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(21 + payload.len());
    body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    body.push(tag);
    body.extend_from_slice(&session.0);
    body.extend_from_slice(payload);
    body
}
