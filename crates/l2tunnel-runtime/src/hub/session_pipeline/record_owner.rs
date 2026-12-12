//! One negotiated Hub record endpoint per lane and epoch. The selected
//! constructor binds the wire grammar before the first admission.

use super::*;

pub(super) struct HubRecordOwner(Box<AlignedEndpoint>);

impl HubRecordOwner {
    pub(super) fn new(
        mode: HubDataPlaneMode,
        layer: PacketLayer,
        prof: &HubNegotiatedProfile,
        epoch: u32,
        is_client: bool,
    ) -> io::Result<Option<Self>> {
        let (send, receive, role) = if is_client {
            (
                prof.tx_mux_channels,
                prof.rx_mux_channels,
                EndpointRole::Initiator,
            )
        } else {
            (
                prof.rx_mux_channels,
                prof.tx_mux_channels,
                EndpointRole::Responder,
            )
        };
        let context = RecoveryContext {
            session: 0x4c32_5448,
            epoch: u64::from(epoch),
            role,
        };
        let endpoint = match mode {
            HubDataPlaneMode::Aligned => AlignedEndpoint::new_duplex(
                build_aligned_config(layer, prof, send, false)?,
                build_aligned_config(layer, prof, receive, false)?,
                context,
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("hub aligned endpoint: {e}"),
                )
            })?,
            HubDataPlaneMode::Packed => aligned_packed::Endpoint::new_duplex(
                build_packed_config(layer, prof, send)?,
                build_packed_config(layer, prof, receive)?,
                context,
            )
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("hub packed endpoint: {e}"),
                )
            })?
            .into_endpoint(),
            HubDataPlaneMode::Direct | HubDataPlaneMode::SwiftArq | HubDataPlaneMode::SwiftFec => {
                return Ok(None);
            }
        };
        Ok(Some(Self(Box::new(endpoint))))
    }

    pub(super) fn drained(&self) -> bool {
        self.0.drained()
    }

    pub(super) fn max_packet_bytes(&self) -> usize {
        self.0.max_packet_bytes()
    }

    pub(super) fn enqueue(
        &mut self,
        channel: u8,
        frame: &[u8],
        now: Duration,
    ) -> Result<(), l2tunnel_aligned::Error> {
        let channel = AlignedChannelId(channel);
        self.0.enqueue_admitted(channel, frame, now)
    }

    pub(super) const fn failure(&self) -> Option<l2tunnel_aligned::Error> {
        self.0.failure()
    }

    pub(super) fn tick(&mut self, now: Duration) -> Result<(), l2tunnel_aligned::Error> {
        self.0.tick(now)
    }

    pub(super) fn poll_feedback(
        &mut self,
        now: Duration,
        out: &mut [u8],
    ) -> Result<Option<usize>, l2tunnel_aligned::Error> {
        let mut budget = OutboundBudget {
            packets: 1,
            wire_bytes: out.len() + 256,
        };
        self.0.poll_feedback(now, out, &mut budget)
    }

    pub(super) fn poll_data(
        &mut self,
        now: Duration,
        out: &mut [u8],
    ) -> Result<Option<usize>, l2tunnel_aligned::Error> {
        let mut budget = OutboundBudget {
            packets: 1,
            wire_bytes: out.len() + 256,
        };
        self.0.poll_data(now, out, &mut budget)
    }

    pub(super) fn receive_authenticated(
        &mut self,
        packet: &[u8],
        now: Duration,
        recv_channels: u8,
        delivered: &mut Vec<Vec<u8>>,
    ) -> bool {
        let ok = self.0.receive_authenticated(packet, now).is_ok();
        if !ok {
            return false;
        }
        self.drain_deliveries(now, recv_channels, delivered);
        true
    }

    fn drain_deliveries(&mut self, now: Duration, recv_channels: u8, delivered: &mut Vec<Vec<u8>>) {
        let count = recv_channels.clamp(1, MAX_HUB_MUX_CHANNELS);
        for _ in 0..64 {
            let mut progress = false;
            for ch in 0..count {
                let res = self.0.prepare(AlignedChannelId(ch), now, 8);
                match res {
                    Ok(AlignedPrepared::Ready) => {
                        let bytes = self.0.pending().map(|d| d.bytes.to_vec());
                        if let Some(pkt) = bytes {
                            delivered.push(pkt);
                        }
                        // The queue already owns this packet. Never pick it up
                        // again if cleanup failed after the handoff.
                        if self.0.commit_delivery(now).is_err() {
                            return;
                        }
                        progress = true;
                    }
                    Ok(AlignedPrepared::Progress) => progress = true,
                    Ok(AlignedPrepared::Idle) => {}
                    Err(_) => return,
                }
            }
            if !progress {
                break;
            }
        }
    }

    pub(super) fn feedback_deadline(&self) -> Option<Duration> {
        self.0.feedback_deadline()
    }
}

pub(super) fn build_aligned_config(
    layer: PacketLayer,
    prof: &HubNegotiatedProfile,
    channels: u8,
    for_packed: bool,
) -> io::Result<AlignedConfig> {
    let native_policy = match layer {
        PacketLayer::Ethernet => AlignedNativePolicy::RawEthernet,
        PacketLayer::Ip => AlignedNativePolicy::RawIp,
    };
    let max_dg = usize::from(prof.max_datagram_payload);
    let symbol = if for_packed {
        max_dg.saturating_sub(220).clamp(128, 1152)
    } else {
        max_dg.saturating_sub(176).clamp(128, 1200)
    };
    let max_frame_bytes = usize::from(prof.device_mtu.max(1518))
        .saturating_add(64)
        .min(MAX_HUB_INNER_PACKET);
    let largest_body = (max_frame_bytes + 29).clamp(69, 65_535);
    let max_fragments_per_record = largest_body.div_ceil(symbol.saturating_sub(8).max(64));
    let maximum_record = max_fragments_per_record
        .saturating_mul(symbol.saturating_sub(8))
        .min(65_535)
        .max(symbol.saturating_sub(3));
    let original = if for_packed {
        56 + 8 * 4 + symbol
    } else {
        aligned_envelope::HEADER_BYTES + symbol
    };
    let max_sources = 4usize;
    let fec_src_bytes = 44 + original;
    let fec_pkt_bytes = 56 + max_sources + 2 + fec_src_bytes;
    let repair_symbols = if prof.fec_numerator == 0 {
        0usize
    } else {
        let ratio = (usize::from(prof.fec_numerator) * max_sources)
            .div_ceil(usize::from(prof.fec_denominator.max(1)));
        ratio.clamp(1, 4)
    };
    let send_records = 32usize;
    let receive_records = 32usize;
    let max_restored = send_records + max_sources;
    let cfg = AlignedConfig {
        native_policy,
        receiver: aligned_receiver::Limits {
            body: aligned_body::Config {
                max_frame_bytes,
                symbol_bytes: symbol,
                elide_payload_length: false,
                predictive: false,
                timestamp_pair_dictionary: false,
                independent_short_frame_bytes: 0,
            },
            channels: u16::from(channels.clamp(1, MAX_HUB_MUX_CHANNELS)),
            first_record: aligned_receiver::RecordId(0),
            first_source: aligned_receiver::SourceId(0),
            record_window: 64,
            source_window: (receive_records + max_restored).max(64),
            lookahead_records: 8,
            lookahead_bytes: 8 * maximum_record.max(max_frame_bytes),
            lookahead_fragments: 8 * max_fragments_per_record,
            max_fragments_per_record,
            lifetime_ticks: 10_000,
        },
        recovery: ReliableConfig {
            arq: ArqConfig {
                max_source_bytes: original,
                send_bytes: send_records * original,
                receive_bytes: receive_records * original,
                send_records,
                receive_records,
                initial_rto: Duration::from_millis(80),
                maximum_rto: Duration::from_millis(400),
                ack_delay: Duration::from_millis(1),
                max_retries: 8,
            },
            fec: FecDecoderConfig {
                block: FecBlockConfig {
                    max_sources,
                    max_source_bytes: fec_src_bytes,
                    max_packet_bytes: fec_pkt_bytes,
                    max_work_per_symbol: 1_000_000,
                },
                max_generations: 8,
                max_symbols_per_generation: max_sources + repair_symbols,
                max_reserved_bytes: 2 * 1024 * 1024,
                max_lifetime_ticks: 500,
                generation_window: 64,
            },
            repair_symbols,
            flush_after: Duration::from_millis(2),
            max_restored_packets: max_restored,
            max_restored_bytes: max_restored * fec_src_bytes,
            outer_overhead_bytes: 48,
        },
        max_recovery_packet_bytes: 8 + fec_pkt_bytes,
    };
    if !for_packed {
        cfg.validate().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hub aligned config: {e}"),
            )
        })?;
    }
    Ok(cfg)
}

pub(super) fn build_packed_config(
    layer: PacketLayer,
    prof: &HubNegotiatedProfile,
    channels: u8,
) -> io::Result<aligned_packed::Config> {
    let base = build_aligned_config(layer, prof, channels, true)?;
    let cfg = aligned_packed::Config {
        base,
        hold_micros: 500,
        max_units: 4,
        work_limit: 4,
    };
    cfg.validate().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hub packed config: {e}"),
        )
    })?;
    Ok(cfg)
}
