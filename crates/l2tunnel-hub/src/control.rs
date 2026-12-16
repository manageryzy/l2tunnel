//! Hub in-band control wire format. Authentication, session state and MUX
//! admission belong to the caller. Decoding alone grants no authority.

use crate::{HubCompression, HubDataPlaneMode, HubError, HubMuxMapping};

mod metrics;
mod paired;
pub use metrics::HubPeerMetrics;
pub use paired::{PairChange, PairFrame, PairPhase};

/// Authenticated in-band Hub control message (`HubControlMsg`).
pub const TAG_CONTROL: u8 = 0x06;
const HUB_CTRL_MAGIC: [u8; 2] = [0x4c, 0x48]; // "LH"

// Test id, kind, sequence, value and payload length.
const TEST_BODY_HEADER: usize = 4 + 1 + 8 + 8 + 2;
const TEST_FRAME_HEADER: usize = 1 + HUB_CTRL_MAGIC.len() + 1 + TEST_BODY_HEADER;
const MAX_TEST_PAYLOAD: usize = 1200;

/// Authenticated in-band Hub control messages multiplexed alongside tunnel data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HubControlMsg {
    /// Paired transaction on a negotiated, authenticated directional lane.
    Paired(PairFrame),
    /// Keepalive & RTT measurement probe.
    KeepalivePing {
        /// Monotonic probe sequence.
        seq: u64,
        /// Sender local clock in microseconds.
        tx_micros: u64,
    },
    /// Keepalive & RTT reply echoing the sender's timestamp.
    KeepalivePong {
        /// Echoed probe sequence.
        seq: u64,
        /// Echoed sender timestamp.
        echo_tx_micros: u64,
    },
    /// `L2CR`-style session receiver credit & drain-rate advisory.
    CreditUpdate {
        /// Available receiver window in bytes.
        window_bytes: u32,
        /// Observed receiver drain rate in bits/s.
        drain_bps: u64,
    },
    /// Authenticated live tuning request (FEC, compression, MTU, rate budget).
    LiveTuneRequest {
        /// Request identifier.
        req_id: u32,
        /// Desired FEC numerator (`0..=fec_den`).
        fec_num: u16,
        /// Desired FEC denominator (`1..=256`).
        fec_den: u16,
        /// Desired compression policy.
        compression: HubCompression,
        /// Desired inner device MTU (`576..=9000`).
        device_mtu: u16,
        /// Desired outer path MTU (`576..=9000`).
        path_mtu: u16,
        /// Desired wire rate budget in bits/s (`0` = uncapped).
        rate_budget_bps: u64,
    },
    /// Peer acknowledgement of a live tuning update with effective applied values.
    LiveTuneAck {
        /// Request identifier.
        req_id: u32,
        /// Whether the update was accepted.
        accepted: bool,
        /// Effective FEC numerator.
        fec_num: u16,
        /// Effective FEC denominator.
        fec_den: u16,
        /// Effective compression policy.
        compression: HubCompression,
        /// Effective inner device MTU.
        device_mtu: u16,
        /// Effective outer path MTU.
        path_mtu: u16,
        /// Effective wire rate budget in bits/s.
        rate_budget_bps: u64,
    },
    /// Request remote peer CSR metrics snapshot (`MetersV1`).
    MetersRequest {
        /// Request identifier.
        req_id: u32,
    },
    /// Remote peer CSR metrics response (v1 or v2).
    MetersResponse {
        /// Request identifier.
        req_id: u32,
        /// Remote peer snapshot.
        metrics: HubPeerMetrics,
    },
    /// Request live UDP cover appearance switch (`0=quic-like, 1=media-like, 2=tls-like`).
    CoverSwitchRequest {
        /// Request identifier.
        req_id: u32,
        /// Requested cover tag.
        appearance: u8,
    },
    /// Acknowledgement of live UDP cover switch.
    CoverSwitchAck {
        /// Request identifier.
        req_id: u32,
        /// Whether accepted.
        accepted: bool,
        /// Effective cover tag.
        appearance: u8,
    },
    /// In-band tunnel ping / speed test frame (`TunnelTestV1` without touching TUN/TAP).
    TunnelTest {
        /// Test identifier.
        test_id: u32,
        /// Sub-kind: `1=ping_req, 2=ping_rsp, 3=upload_chunk, 4=download_req, 5=download_chunk, 6=summary`.
        kind: u8,
        /// Sequence number.
        seq: u64,
        /// Sender timestamp in microseconds (or byte count in `summary`).
        value: u64,
        /// Optional payload bytes (bounded to <= 1200 B).
        payload: Vec<u8>,
    },
    /// Authenticated PREPARE for a live cataloged record-profile / logical-MUX transition.
    RecordSwitchPrepare {
        /// Request identifier.
        req_id: u32,
        /// Target monotonic record epoch (`current_epoch + 1`).
        next_epoch: u32,
        /// Target record-family engine mode.
        mode: HubDataPlaneMode,
        /// Target client->hub logical MUX channel count (`1..=16`).
        tx_mux_channels: u8,
        /// Target hub->client logical MUX channel count (`1..=16`).
        rx_mux_channels: u8,
        /// Target logical MUX flow-to-channel mapping policy.
        mux_mapping: HubMuxMapping,
        /// Target FEC numerator.
        fec_num: u16,
        /// Target FEC denominator.
        fec_den: u16,
        /// Target inner compression mode.
        compression: HubCompression,
        /// Exact SHA-256 configuration digest binding the transition.
        config_digest: [u8; 32],
    },
    /// Responder READY / refusal reply for a staged record-profile transition.
    RecordSwitchReady {
        /// Request identifier.
        req_id: u32,
        /// Staged target epoch.
        next_epoch: u32,
        /// Whether the target profile was validated and staged.
        accepted: bool,
        /// Matching configuration digest.
        config_digest: [u8; 32],
    },
    /// Initiator COMMIT after drain barrier; activates `next_epoch`.
    RecordSwitchCommit {
        /// Request identifier.
        req_id: u32,
        /// Target epoch being activated.
        next_epoch: u32,
        /// Matching configuration digest.
        config_digest: [u8; 32],
    },
    /// Responder COMMIT acknowledgement confirming `next_epoch` is live.
    RecordSwitchCommitAck {
        /// Request identifier.
        req_id: u32,
        /// Activated epoch.
        next_epoch: u32,
        /// Whether commit succeeded.
        applied: bool,
        /// Matching configuration digest.
        config_digest: [u8; 32],
    },
    /// Authenticated independent send/receive wire rate-budget update request.
    RateBudgetRequest {
        /// Request identifier.
        req_id: u32,
        /// Requester (client) outbound send wire budget in bits/s (`0` = uncapped).
        send_rate_bps: u64,
        /// Peer (server) outbound send / requester download wire budget in bits/s (`0` = uncapped).
        receive_rate_bps: u64,
    },
    /// Peer acknowledgement of an independent send/receive rate-budget update.
    RateBudgetAck {
        /// Request identifier.
        req_id: u32,
        /// Whether accepted.
        accepted: bool,
        /// Effective requester (client) outbound send wire budget in bits/s.
        effective_send_rate_bps: u64,
        /// Effective peer (server) outbound send / requester download wire budget in bits/s.
        effective_receive_rate_bps: u64,
    },
}

impl HubControlMsg {
    /// Maximum test payload fitting a tagged frame, including the wire limit.
    pub const fn test_payload_limit(max_datagram_payload: usize) -> usize {
        let space = max_datagram_payload.saturating_sub(TEST_FRAME_HEADER);
        if space < MAX_TEST_PAYLOAD {
            space
        } else {
            MAX_TEST_PAYLOAD
        }
    }

    /// Encode a tagged frame before protection. Oversized test payloads
    /// are rejected before allocation. No message is silently shortened.
    pub fn encode_frame(&self, max_datagram_payload: usize) -> Result<Vec<u8>, HubError> {
        if let Self::TunnelTest { payload, .. } = self
            && (max_datagram_payload < TEST_FRAME_HEADER
                || payload.len() > Self::test_payload_limit(max_datagram_payload))
        {
            return Err(HubError::Capacity);
        }
        let frame = self.encode_inner(true);
        if frame.len() > max_datagram_payload {
            return Err(HubError::Capacity);
        }
        Ok(frame)
    }

    /// Encode the untagged message. This compatibility method retains the
    /// original 1,200-byte test payload cap. Use [`Self::encode_frame`] to
    /// enforce the negotiated datagram limit without truncation.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_inner(false)
    }

    fn encode_inner(&self, tagged: bool) -> Vec<u8> {
        let body_capacity = match self {
            Self::TunnelTest { payload, .. } => {
                TEST_BODY_HEADER + payload.len().min(MAX_TEST_PAYLOAD)
            }
            Self::MetersResponse { .. } => 4 + metrics::METRICS_V2_BYTES,
            Self::Paired(_) => 59,
            _ => 49,
        };
        let mut out =
            Vec::with_capacity(usize::from(tagged) + HUB_CTRL_MAGIC.len() + 1 + body_capacity);
        if tagged {
            out.push(TAG_CONTROL);
        }
        out.extend_from_slice(&HUB_CTRL_MAGIC);
        match self {
            Self::KeepalivePing { seq, tx_micros } => {
                out.push(1);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&tx_micros.to_be_bytes());
            }
            Self::KeepalivePong {
                seq,
                echo_tx_micros,
            } => {
                out.push(2);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&echo_tx_micros.to_be_bytes());
            }
            Self::CreditUpdate {
                window_bytes,
                drain_bps,
            } => {
                out.push(3);
                out.extend_from_slice(&window_bytes.to_be_bytes());
                out.extend_from_slice(&drain_bps.to_be_bytes());
            }
            Self::LiveTuneRequest {
                req_id,
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
            } => {
                out.push(4);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&fec_num.to_be_bytes());
                out.extend_from_slice(&fec_den.to_be_bytes());
                out.push(*compression as u8);
                out.extend_from_slice(&device_mtu.to_be_bytes());
                out.extend_from_slice(&path_mtu.to_be_bytes());
                out.extend_from_slice(&rate_budget_bps.to_be_bytes());
            }
            Self::LiveTuneAck {
                req_id,
                accepted,
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
            } => {
                out.push(5);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.push(u8::from(*accepted));
                out.extend_from_slice(&fec_num.to_be_bytes());
                out.extend_from_slice(&fec_den.to_be_bytes());
                out.push(*compression as u8);
                out.extend_from_slice(&device_mtu.to_be_bytes());
                out.extend_from_slice(&path_mtu.to_be_bytes());
                out.extend_from_slice(&rate_budget_bps.to_be_bytes());
            }
            Self::MetersRequest { req_id } => {
                out.push(6);
                out.extend_from_slice(&req_id.to_be_bytes());
            }
            Self::MetersResponse { req_id, metrics } => {
                out.push(7);
                out.extend_from_slice(&req_id.to_be_bytes());
                metrics.append_v2(&mut out);
            }
            Self::CoverSwitchRequest { req_id, appearance } => {
                out.push(8);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.push(*appearance);
            }
            Self::CoverSwitchAck {
                req_id,
                accepted,
                appearance,
            } => {
                out.push(9);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.push(u8::from(*accepted));
                out.push(*appearance);
            }
            Self::TunnelTest {
                test_id,
                kind,
                seq,
                value,
                payload,
            } => {
                out.push(10);
                out.extend_from_slice(&test_id.to_be_bytes());
                out.push(*kind);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&value.to_be_bytes());
                let capped = payload.len().min(MAX_TEST_PAYLOAD);
                out.extend_from_slice(&(capped as u16).to_be_bytes());
                out.extend_from_slice(&payload[..capped]);
            }
            Self::RecordSwitchPrepare {
                req_id,
                next_epoch,
                mode,
                tx_mux_channels,
                rx_mux_channels,
                mux_mapping,
                fec_num,
                fec_den,
                compression,
                config_digest,
            } => {
                out.push(11);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&next_epoch.to_be_bytes());
                out.push(*mode as u8);
                out.push(*tx_mux_channels);
                out.push(*rx_mux_channels);
                out.push(*mux_mapping as u8);
                out.extend_from_slice(&fec_num.to_be_bytes());
                out.extend_from_slice(&fec_den.to_be_bytes());
                out.push(*compression as u8);
                out.extend_from_slice(config_digest);
            }
            Self::RecordSwitchReady {
                req_id,
                next_epoch,
                accepted,
                config_digest,
            } => {
                out.push(12);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&next_epoch.to_be_bytes());
                out.push(u8::from(*accepted));
                out.extend_from_slice(config_digest);
            }
            Self::RecordSwitchCommit {
                req_id,
                next_epoch,
                config_digest,
            } => {
                out.push(13);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&next_epoch.to_be_bytes());
                out.extend_from_slice(config_digest);
            }
            Self::RecordSwitchCommitAck {
                req_id,
                next_epoch,
                applied,
                config_digest,
            } => {
                out.push(14);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&next_epoch.to_be_bytes());
                out.push(u8::from(*applied));
                out.extend_from_slice(config_digest);
            }
            Self::Paired(frame) => {
                out.push(17);
                frame.encode(&mut out);
            }
            Self::RateBudgetRequest {
                req_id,
                send_rate_bps,
                receive_rate_bps,
            } => {
                out.push(15);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.extend_from_slice(&send_rate_bps.to_be_bytes());
                out.extend_from_slice(&receive_rate_bps.to_be_bytes());
            }
            Self::RateBudgetAck {
                req_id,
                accepted,
                effective_send_rate_bps,
                effective_receive_rate_bps,
            } => {
                out.push(16);
                out.extend_from_slice(&req_id.to_be_bytes());
                out.push(u8::from(*accepted));
                out.extend_from_slice(&effective_send_rate_bps.to_be_bytes());
                out.extend_from_slice(&effective_receive_rate_bps.to_be_bytes());
            }
        }
        out
    }

    /// Decode an untagged message, rejecting malformed and trailing bytes.
    pub fn decode(input: &[u8]) -> Option<Self> {
        if input.len() < 3 || input[0..2] != HUB_CTRL_MAGIC {
            return None;
        }
        let body = &input[3..];
        match input[2] {
            1 if body.len() == 16 => Some(Self::KeepalivePing {
                seq: u64::from_be_bytes(body[0..8].try_into().ok()?),
                tx_micros: u64::from_be_bytes(body[8..16].try_into().ok()?),
            }),
            2 if body.len() == 16 => Some(Self::KeepalivePong {
                seq: u64::from_be_bytes(body[0..8].try_into().ok()?),
                echo_tx_micros: u64::from_be_bytes(body[8..16].try_into().ok()?),
            }),
            3 if body.len() == 12 => Some(Self::CreditUpdate {
                window_bytes: u32::from_be_bytes(body[0..4].try_into().ok()?),
                drain_bps: u64::from_be_bytes(body[4..12].try_into().ok()?),
            }),
            4 if body.len() == 21 => Some(Self::LiveTuneRequest {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                fec_num: u16::from_be_bytes(body[4..6].try_into().ok()?),
                fec_den: u16::from_be_bytes(body[6..8].try_into().ok()?),
                compression: HubCompression::from_wire(body[8]).ok()?,
                device_mtu: u16::from_be_bytes(body[9..11].try_into().ok()?),
                path_mtu: u16::from_be_bytes(body[11..13].try_into().ok()?),
                rate_budget_bps: u64::from_be_bytes(body[13..21].try_into().ok()?),
            }),
            5 if body.len() == 22 && body[4] <= 1 => Some(Self::LiveTuneAck {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                accepted: body[4] == 1,
                fec_num: u16::from_be_bytes(body[5..7].try_into().ok()?),
                fec_den: u16::from_be_bytes(body[7..9].try_into().ok()?),
                compression: HubCompression::from_wire(body[9]).ok()?,
                device_mtu: u16::from_be_bytes(body[10..12].try_into().ok()?),
                path_mtu: u16::from_be_bytes(body[12..14].try_into().ok()?),
                rate_budget_bps: u64::from_be_bytes(body[14..22].try_into().ok()?),
            }),
            6 if body.len() == 4 => Some(Self::MetersRequest {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
            }),
            7 if body.len() >= 4 => Some(Self::MetersResponse {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                metrics: HubPeerMetrics::decode(&body[4..])?,
            }),
            8 if body.len() == 5 => Some(Self::CoverSwitchRequest {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                appearance: body[4],
            }),
            9 if body.len() == 6 && body[4] <= 1 => Some(Self::CoverSwitchAck {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                accepted: body[4] == 1,
                appearance: body[5],
            }),
            10 if body.len() >= TEST_BODY_HEADER => {
                let test_id = u32::from_be_bytes(body[0..4].try_into().ok()?);
                let kind = body[4];
                let seq = u64::from_be_bytes(body[5..13].try_into().ok()?);
                let value = u64::from_be_bytes(body[13..21].try_into().ok()?);
                let plen = usize::from(u16::from_be_bytes(body[21..23].try_into().ok()?));
                if plen > MAX_TEST_PAYLOAD || body.len() != TEST_BODY_HEADER + plen {
                    return None;
                }
                Some(Self::TunnelTest {
                    test_id,
                    kind,
                    seq,
                    value,
                    payload: body[TEST_BODY_HEADER..].to_vec(),
                })
            }
            11 if body.len() == 49 => Some(Self::RecordSwitchPrepare {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                next_epoch: u32::from_be_bytes(body[4..8].try_into().ok()?),
                mode: HubDataPlaneMode::from_wire(body[8]).ok()?,
                tx_mux_channels: body[9],
                rx_mux_channels: body[10],
                mux_mapping: HubMuxMapping::from_wire(body[11]).ok()?,
                fec_num: u16::from_be_bytes(body[12..14].try_into().ok()?),
                fec_den: u16::from_be_bytes(body[14..16].try_into().ok()?),
                compression: HubCompression::from_wire(body[16]).ok()?,
                config_digest: body[17..49].try_into().ok()?,
            }),
            12 if body.len() == 41 && body[8] <= 1 => Some(Self::RecordSwitchReady {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                next_epoch: u32::from_be_bytes(body[4..8].try_into().ok()?),
                accepted: body[8] == 1,
                config_digest: body[9..41].try_into().ok()?,
            }),
            13 if body.len() == 40 => Some(Self::RecordSwitchCommit {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                next_epoch: u32::from_be_bytes(body[4..8].try_into().ok()?),
                config_digest: body[8..40].try_into().ok()?,
            }),
            14 if body.len() == 41 && body[8] <= 1 => Some(Self::RecordSwitchCommitAck {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                next_epoch: u32::from_be_bytes(body[4..8].try_into().ok()?),
                applied: body[8] == 1,
                config_digest: body[9..41].try_into().ok()?,
            }),
            17 => PairFrame::decode(body).map(Self::Paired),
            15 if body.len() == 20 => Some(Self::RateBudgetRequest {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                send_rate_bps: u64::from_be_bytes(body[4..12].try_into().ok()?),
                receive_rate_bps: u64::from_be_bytes(body[12..20].try_into().ok()?),
            }),
            16 if body.len() == 21 && body[4] <= 1 => Some(Self::RateBudgetAck {
                req_id: u32::from_be_bytes(body[0..4].try_into().ok()?),
                accepted: body[4] == 1,
                effective_send_rate_bps: u64::from_be_bytes(body[5..13].try_into().ok()?),
                effective_receive_rate_bps: u64::from_be_bytes(body[13..21].try_into().ok()?),
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
