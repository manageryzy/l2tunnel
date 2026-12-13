//! Fixed-length Hub meter payloads. Version 2 extends the version 1 prefix.

/// Per-peer runtime counters & CSR telemetry exposed locally and over `MetersRequest`/`Response`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HubPeerMetrics {
    /// Inner packets enqueued for transmission.
    pub tx_packets: u64,
    /// Inner payload bytes enqueued for transmission.
    pub tx_bytes: u64,
    /// Inner packets delivered to fabric/device.
    pub rx_packets: u64,
    /// Inner payload bytes delivered to fabric/device.
    pub rx_bytes: u64,
    /// Wire datagrams/frames transmitted.
    pub wire_tx_packets: u64,
    /// Wire bytes transmitted.
    pub wire_tx_bytes: u64,
    /// Wire datagrams/frames received.
    pub wire_rx_packets: u64,
    /// Wire bytes received.
    pub wire_rx_bytes: u64,
    /// Outbound packets dropped (queue full or oversize).
    pub tx_drops: u64,
    /// Inbound drops include decode errors, reassembly timeouts and port pressure.
    pub rx_drops: u64,
    /// Latest smoothed round-trip time in microseconds (0 before first sample).
    pub rtt_micros: u64,
    /// Swift original source symbols emitted.
    pub swift_sources: u64,
    /// Swift SIMD GF(2^8) repair symbols emitted.
    pub swift_repairs: u64,
    /// Swift explicit ARQ retransmissions emitted.
    pub swift_retransmits: u64,
    /// Swift missing sources recovered via FEC repairs.
    pub swift_recovered: u64,
    /// Swift duplicate symbols observed.
    pub swift_duplicates: u64,
    /// Current effective FEC numerator.
    pub fec_numerator: u16,
    /// Current effective FEC denominator.
    pub fec_denominator: u16,
    /// Current effective inner device MTU.
    pub device_mtu: u16,
    /// Current effective outer path MTU.
    pub path_mtu: u16,
    /// Current effective wire send rate budget in bits/s (`0` = uncapped).
    pub rate_budget_bps: u64,
    /// Current effective peer-send / local-receive wire rate budget in bits/s (`0` = uncapped).
    pub receive_rate_budget_bps: u64,
    /// Active client->hub logical MUX channel count (`1..=16`, distinct from outer connections).
    pub tx_mux_channels: u8,
    /// Active hub->client logical MUX channel count (`1..=16`, distinct from outer connections).
    pub rx_mux_channels: u8,
    /// Current authenticated record-profile epoch (starts at `1`, increments on live switches).
    pub record_epoch: u32,
    /// Total inner packets admitted through the logical multi-channel MUX scheduler.
    pub mux_admitted_packets: u64,
}

const METRICS_V1_BYTES: usize = 17 * 8 + 8;
pub(super) const METRICS_V2_BYTES: usize = METRICS_V1_BYTES + 22;

impl HubPeerMetrics {
    /// Encode into the compact 144-byte legacy v1 format (for peers without v2 capability bits).
    pub fn encode_legacy(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(METRICS_V1_BYTES);
        self.append_legacy(&mut out);
        out
    }

    fn append_legacy(&self, out: &mut Vec<u8>) {
        for v in [
            self.tx_packets,
            self.tx_bytes,
            self.rx_packets,
            self.rx_bytes,
            self.wire_tx_packets,
            self.wire_tx_bytes,
            self.wire_rx_packets,
            self.wire_rx_bytes,
            self.tx_drops,
            self.rx_drops,
            self.rtt_micros,
            self.swift_sources,
            self.swift_repairs,
            self.swift_retransmits,
            self.swift_recovered,
            self.swift_duplicates,
            self.rate_budget_bps,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&self.fec_numerator.to_be_bytes());
        out.extend_from_slice(&self.fec_denominator.to_be_bytes());
        out.extend_from_slice(&self.device_mtu.to_be_bytes());
        out.extend_from_slice(&self.path_mtu.to_be_bytes());
    }

    /// Encode into the extended 166-byte v2 big-endian payload for in-band `MetersResponse`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(METRICS_V2_BYTES);
        self.append_v2(&mut out);
        out
    }

    pub(super) fn append_v2(&self, out: &mut Vec<u8>) {
        self.append_legacy(out);
        out.extend_from_slice(&self.receive_rate_budget_bps.to_be_bytes());
        out.extend_from_slice(&self.mux_admitted_packets.to_be_bytes());
        out.extend_from_slice(&self.record_epoch.to_be_bytes());
        out.push(self.tx_mux_channels);
        out.push(self.rx_mux_channels);
    }

    /// Decode either a 144-byte v1 or 166-byte v2 `HubPeerMetrics` payload.
    pub fn decode(input: &[u8]) -> Option<Self> {
        if input.len() != METRICS_V1_BYTES && input.len() != METRICS_V2_BYTES {
            return None;
        }
        let u64_at = |off: usize| -> u64 {
            u64::from_be_bytes([
                input[off],
                input[off + 1],
                input[off + 2],
                input[off + 3],
                input[off + 4],
                input[off + 5],
                input[off + 6],
                input[off + 7],
            ])
        };
        let tail = 17 * 8;
        let rate_budget_bps = u64_at(16 * 8);
        let (receive_rate_budget_bps, mux_admitted_packets, record_epoch, tx_mux, rx_mux) =
            if input.len() == METRICS_V2_BYTES {
                let v2 = METRICS_V1_BYTES;
                (
                    u64_at(v2),
                    u64_at(v2 + 8),
                    u32::from_be_bytes([
                        input[v2 + 16],
                        input[v2 + 17],
                        input[v2 + 18],
                        input[v2 + 19],
                    ]),
                    input[v2 + 20].max(1),
                    input[v2 + 21].max(1),
                )
            } else {
                (rate_budget_bps, 0, 1, 1, 1)
            };
        Some(Self {
            tx_packets: u64_at(0),
            tx_bytes: u64_at(8),
            rx_packets: u64_at(2 * 8),
            rx_bytes: u64_at(3 * 8),
            wire_tx_packets: u64_at(4 * 8),
            wire_tx_bytes: u64_at(5 * 8),
            wire_rx_packets: u64_at(6 * 8),
            wire_rx_bytes: u64_at(7 * 8),
            tx_drops: u64_at(8 * 8),
            rx_drops: u64_at(9 * 8),
            rtt_micros: u64_at(10 * 8),
            swift_sources: u64_at(11 * 8),
            swift_repairs: u64_at(12 * 8),
            swift_retransmits: u64_at(13 * 8),
            swift_recovered: u64_at(14 * 8),
            swift_duplicates: u64_at(15 * 8),
            rate_budget_bps,
            fec_numerator: u16::from_be_bytes([input[tail], input[tail + 1]]),
            fec_denominator: u16::from_be_bytes([input[tail + 2], input[tail + 3]]),
            device_mtu: u16::from_be_bytes([input[tail + 4], input[tail + 5]]),
            path_mtu: u16::from_be_bytes([input[tail + 6], input[tail + 7]]),
            receive_rate_budget_bps,
            tx_mux_channels: tx_mux,
            rx_mux_channels: rx_mux,
            record_epoch,
            mux_admitted_packets,
        })
    }
}
