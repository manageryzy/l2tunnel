//! Test-only comparison at the Hub UDP record boundary, before covering or
//! sealing. Each side owns independent state. The test never shares a live
//! socket, packet number space, or encryption key between the implementations.
use super::record_owner::{build_aligned_config, build_packed_config};
use super::*;
use l2tunnel::{record_configuration as config, record_engine as common};
use l2tunnel_core::{Duplex, traffic::TrafficPolicy};
use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};
use l2tunnel_management::Role;
use l2tunnel_pipeline as pipeline;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn configuration(profile: &HubNegotiatedProfile) -> TestResult<config::Configuration> {
    let (max_frame_bytes, records) = match profile.mode {
        HubDataPlaneMode::Aligned => {
            let cfg = build_aligned_config(PacketLayer::Ethernet, profile, 1, false)?;
            (
                cfg.receiver.body.max_frame_bytes,
                config::Profile::Aligned {
                    forward: cfg,
                    reverse: cfg,
                },
            )
        }
        HubDataPlaneMode::Packed => {
            let cfg = build_packed_config(PacketLayer::Ethernet, profile, 1)?;
            (
                cfg.base.receiver.body.max_frame_bytes,
                config::Profile::Packed {
                    forward: cfg,
                    reverse: cfg,
                },
            )
        }
        _ => return Err("unexpected pilot profile".into()),
    };
    let direction = config::CommonDirection::new(
        TrafficPolicy::tap(),
        pipeline::PipelineConfig {
            profile: pipeline::Profile::TapSystem,
            flows: pipeline::FlowTableConfig {
                capacity: 8,
                channels: 1,
                mapping: pipeline::Mapping::ConnectionRoundRobin,
                idle_timeout: Duration::from_secs(5),
            },
            parse: pipeline::ParseLimits {
                max_packet_bytes: max_frame_bytes,
                ..Default::default()
            },
            queue: pipeline::QueueLimits {
                bytes: 65536,
                packets: 32,
            },
        },
        10_000_000,
        8192,
        config::NativeWindow::Disabled,
    )?;
    Ok(config::Configuration::new(
        config::EnvelopeDigest::new([7; 32]),
        config::Descriptor::new(
            usize::from(profile.path_mtu),
            Duplex::Full,
            direction,
            direction,
            records,
        )?,
    )?)
}

mod workload;

fn hub_owner(profile: &HubNegotiatedProfile, role: Role, epoch: u32) -> TestResult<HubRecordOwner> {
    let hub = HubRecordOwner::new(
        profile.mode,
        PacketLayer::Ethernet,
        profile,
        epoch,
        role == Role::Client,
    )?
    .ok_or("missing Hub owner")?;
    Ok(hub)
}

fn common_owner(
    profile: &HubNegotiatedProfile,
    role: Role,
    epoch: u32,
) -> TestResult<Box<common::Engine>> {
    let candidate = Box::new(common::Engine::new_functional(
        configuration(profile)?,
        common::Context {
            session: 0x4c32_5448,
            epoch: u64::from(epoch),
            role,
        },
        common::Geometry {
            forward_overhead_bytes: 48,
            reverse_overhead_bytes: 48,
        },
        common::NativeLimits {
            stall_micros: 50_000,
        },
    )?);
    Ok(candidate)
}

fn poll_common(
    owner: &mut common::Engine,
    tick: common::Tick,
    number: u64,
    out: &mut [u8],
) -> TestResult<Option<common::Emission>> {
    let mut witnesses = [aligned_receiver::UnitWitness {
        identity: aligned_receiver::RecordIdentity {
            channel: aligned_receiver::ChannelId(0),
            record: aligned_receiver::RecordId(0),
        },
        index: 0,
        count: 1,
    }; 4];
    let mut budget = OutboundBudget {
        packets: 1,
        wire_bytes: out.len() + 256,
    };
    let candidate = owner.poll(tick, number, true, out, &mut budget, &mut witnesses)?;
    Ok(candidate)
}

struct Side {
    hub: HubRecordOwner,
    candidate: Box<common::Engine>,
    sequence: u64,
    delivered: Vec<Vec<u8>>,
}

impl Side {
    fn new(profile: &HubNegotiatedProfile, role: Role, epoch: u32) -> TestResult<Self> {
        let hub = hub_owner(profile, role, epoch)?;
        let candidate = common_owner(profile, role, epoch)?;
        Ok(Self {
            hub,
            candidate,
            sequence: 0,
            delivered: Vec::new(),
        })
    }

    fn offer(&mut self, frame: &[u8]) -> TestResult {
        let metadata = self
            .candidate
            .enqueue(common::Tick(0), frame.to_vec())
            .map_err(|e| format!("candidate admission: {:?}", e.kind))?;
        assert_eq!(metadata.binding.channel, 0);
        Ok(())
    }

    // Packed can retain a partial aggregation. Offer the same head again
    // only after both adapters report backpressure and a turn has elapsed.
    fn admit(&mut self, frame: &[u8], micros: u64) -> TestResult<bool> {
        let accepted = match self.hub.enqueue(0, frame, Duration::from_micros(micros)) {
            Ok(()) => true,
            Err(l2tunnel_aligned::Error::Busy) => false,
            Err(error) => return Err(error.into()),
        };
        let admitted = self.candidate.admit_one(common::Tick(micros))?;
        assert_eq!(accepted, admitted.is_some(), "admission at {micros} us");
        Ok(accepted)
    }

    fn cross_feed(
        &mut self,
        dst: &mut Self,
        micros: u64,
        drop_first: bool,
        stats: &mut Stats,
    ) -> TestResult<Option<Vec<Vec<u8>>>> {
        let now = Duration::from_micros(micros);
        let tick = common::Tick(micros);
        self.hub.tick(now)?;
        self.candidate.tick(tick)?;
        let mut old = [0; 2048];
        let mut new = [0; 2048];
        let old_frame = if let Some(n) = self.hub.poll_feedback(now, &mut old)? {
            Some((true, n))
        } else {
            self.hub.poll_data(now, &mut old)?.map(|n| (false, n))
        };
        let candidate = poll_common(&mut self.candidate, tick, self.sequence, &mut new)?;
        assert_eq!(
            old_frame,
            candidate.map(|e| (e.kind == common::EmissionKind::Feedback, e.bytes)),
            "frame at {micros} us"
        );
        let Some(emission) = candidate else {
            return Ok(None);
        };
        let n = emission.bytes;
        assert!(
            old[..n] == new[..n],
            "different record at {micros} us, sequence {}",
            self.sequence
        );
        assert_eq!(emission.wire_bytes, n + 48);
        if let Some(token) = self.candidate.pending_carrier_output() {
            self.candidate.confirm_carrier_output(tick, token)?;
        }
        self.sequence += 1;
        // A simulated send completed even when the link loses its output.
        if emission.kind == common::EmissionKind::Feedback {
            stats.feedback += 1;
        } else {
            stats.data += 1;
        }
        if drop_first && stats.lost == 0 && matches!(emission.kind, common::EmissionKind::Source(_))
        {
            stats.lost += 1;
            return Ok(None);
        }
        let mut originals = Vec::new();
        assert!(
            dst.hub
                .receive_authenticated(&new[..n], now, 1, &mut originals)
        );
        dst.candidate.accept_authenticated(
            tick,
            emission.security_number,
            emission.kind,
            &mut old[..n],
        )?;
        Ok(Some(originals))
    }

    fn send(
        &mut self,
        dst: &mut Self,
        micros: u64,
        drop_first: bool,
        stats: &mut Stats,
    ) -> TestResult {
        let Some(originals) = self.cross_feed(dst, micros, drop_first, stats)? else {
            return Ok(());
        };
        let tick = common::Tick(micros);
        let mut delivered = Vec::new();
        let mut native = [0; 2048];
        for _ in 0..64 {
            match dst.candidate.prepare_native(
                tick,
                8,
                common::Tick(micros + 50_000),
                &mut native,
            )? {
                common::NativePreparation::Idle => break,
                common::NativePreparation::Progress => continue,
                common::NativePreparation::AlreadyPending(_) => {
                    return Err("unexpected pending native".into());
                }
                common::NativePreparation::Ready(p) => {
                    delivered.push(native[..p.bytes()].to_vec());
                    dst.candidate.commit_native(tick, p.token())?;
                }
            }
        }
        assert!(
            originals == delivered,
            "native delivery mismatch at {micros} us"
        );
        dst.delivered.extend(delivered);
        Ok(())
    }
}

#[derive(Default, Debug)]
struct Stats {
    data: usize,
    feedback: usize,
    lost: usize,
    retries: usize,
}

fn frame(id: u8, len: usize) -> Vec<u8> {
    let mut packet = vec![id; len];
    packet[..54].fill(0);
    packet[..6].fill(1);
    packet[6..12].fill(2);
    packet[12..14].copy_from_slice(&[8, 0]);
    packet[14] = 0x45;
    packet[16..18].copy_from_slice(&((len - 14) as u16).to_be_bytes());
    packet[22] = 64;
    packet[23] = 6;
    packet[26..34].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    packet[34..38].copy_from_slice(&[4, 0, 1, 187]);
    packet[41] = id;
    packet[46] = 0x50;
    packet[47] = 0x10;
    packet
}

fn negotiate(mode: HubDataPlaneMode) -> TestResult<HubNegotiatedProfile> {
    let mut offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
    offer.preferred_mode = mode;
    offer.fec_numerator = 0;
    offer.fec_denominator = 1;
    offer.tx_mux_channels = 1;
    offer.rx_mux_channels = 1;
    let profile = HubNegotiatedProfile::negotiate(
        Some(&offer),
        &HubServerTransportPolicy::default(),
        0,
        ActiveCarrier::QuicLike,
        None,
    )
    .ok_or("Hub negotiation")?;
    assert_eq!(profile.mode, mode);
    Ok(profile)
}

fn compare(mode: HubDataPlaneMode, loss: bool) -> TestResult {
    let profile = negotiate(mode)?;
    let mut client = Side::new(&profile, Role::Client, 1)?;
    let mut server = Side::new(&profile, Role::Server, 1)?;
    let inputs = [frame(1, 100), frame(2, 1498), frame(3, 117)];
    for packet in &inputs {
        client.offer(packet)?;
    }
    let mut stats = Stats::default();
    let mut head = 0;
    for step in 1..=500 {
        while let Some(packet) = inputs.get(head) {
            if !client.admit(packet, (step - 1) * 1000)? {
                stats.retries += 1;
                break;
            }
            head += 1;
        }
        client.send(&mut server, step * 1000, loss, &mut stats)?;
        server.send(&mut client, step * 1000, false, &mut stats)?;
    }
    assert_eq!(head, inputs.len());
    assert!(server.delivered == inputs);
    assert!(client.delivered.is_empty());
    assert!(stats.data > 0 && stats.feedback > 0);
    assert_eq!(stats.lost, usize::from(loss));
    assert_eq!(stats.retries, usize::from(mode == HubDataPlaneMode::Packed));
    assert!(client.candidate.drained()? && server.candidate.drained()?);
    for side in [&client, &server] {
        let drained = side.hub.drained();
        assert_eq!(drained, side.candidate.drained()?);
    }
    eprintln!("Hub {mode:?} parity {stats:?}");
    Ok(())
}

// Hub hands native bytes to its delivery queue immediately. The proposed
// engine must retain a physical write until the caller confirms it, even
// when reverse feedback has already cleared all sender debt.
fn hold_native(
    profile: &HubNegotiatedProfile,
    epoch: u32,
) -> TestResult<(Side, common::PreparedNative)> {
    let mut client = Side::new(profile, Role::Client, epoch)?;
    let mut server = Side::new(profile, Role::Server, epoch)?;
    let packet = frame(epoch as u8, 100);
    client.offer(&packet)?;
    assert!(client.admit(&packet, 0)?);
    let mut stats = Stats::default();
    for micros in [1_000, 2_000, 3_000, 4_000, 5_000] {
        let Some(originals) = client.cross_feed(&mut server, micros, false, &mut stats)? else {
            continue;
        };
        assert!(originals.as_slice() == std::slice::from_ref(&packet));
        let mut bytes = [0; 2048];
        let deadline = common::Tick(20_000);
        let common::NativePreparation::Ready(pending) =
            server
                .candidate
                .prepare_native(common::Tick(micros), 8, deadline, &mut bytes)?
        else {
            return Err("missing native delivery".into());
        };
        assert_eq!(&bytes[..pending.bytes()], packet);
        assert_eq!(pending.deadline(), deadline);
        server.send(&mut client, 10_000, false, &mut stats)?;
        assert_eq!(stats.feedback, 1);
        assert!(client.candidate.drained()? && client.hub.drained());
        assert!(server.hub.drained());
        assert!(!server.candidate.drained()?);
        let retained = bytes;
        assert_eq!(
            server.candidate.prepare_native(
                common::Tick(15_000),
                8,
                common::Tick(60_000),
                &mut bytes,
            )?,
            common::NativePreparation::AlreadyPending(pending)
        );
        assert!(bytes == retained);
        return Ok((server, pending));
    }
    Err("no record emitted".into())
}

fn delayed_native(mode: HubDataPlaneMode) -> TestResult {
    let profile = negotiate(mode)?;
    let (mut slow, first) = hold_native(&profile, 1)?;
    let (mut healthy, second) = hold_native(&profile, 2)?;
    let before = common::Tick(19_999);
    assert_eq!(
        healthy.candidate.commit_native(before, first.token()),
        Err(common::Error::Token)
    );
    assert_eq!(healthy.candidate.pending_native(), Some(second));
    healthy.candidate.commit_native(before, second.token())?;
    assert_eq!(
        healthy.candidate.commit_native(before, second.token()),
        Err(common::Error::Token)
    );
    assert!(healthy.candidate.drained()?);
    slow.candidate.tick(before)?;
    assert_eq!(slow.candidate.pending_native(), Some(first));
    assert_eq!(
        slow.candidate.tick(first.deadline()),
        Err(common::Error::Expired)
    );
    assert_eq!(slow.candidate.drained(), Err(common::Error::Expired));
    healthy.candidate.tick(common::Tick(25_000))?;
    assert!(healthy.candidate.drained()?);
    Ok(())
}

fn trace(mode: HubDataPlaneMode) -> TestResult {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            compare(mode, false)
                .and_then(|()| compare(mode, true))
                .and_then(|()| delayed_native(mode))
                .map_err(|e| e.to_string())
        })?
        .join()
        .map_err(|_| "parity worker panicked")??;
    Ok(())
}

#[test]
fn aligned_shared_owner_offline_trace() -> TestResult {
    trace(HubDataPlaneMode::Aligned)
}

#[test]
fn packed_shared_owner_offline_trace() -> TestResult {
    trace(HubDataPlaneMode::Packed)
}

// A legacy Hub receiver expects the first byte of an uncompressed packet
// to be the destination MAC. Expose the exact extra byte it would see if
// we substituted Common Swift packing behind its unchanged wire envelope.
#[test]
fn swift_owner_requires_explicit_header_compatibility() -> TestResult {
    use l2tunnel_swift::{header, records};
    for mode in [HubDataPlaneMode::SwiftArq, HubDataPlaneMode::SwiftFec] {
        let mut offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
        offer.preferred_mode = mode;
        offer.preferred_compression = HubCompression::None;
        offer.fec_numerator = u16::from(mode == HubDataPlaneMode::SwiftFec);
        offer.fec_denominator = 3;
        offer.tx_mux_channels = 1;
        offer.rx_mux_channels = 1;
        let profile = HubNegotiatedProfile::negotiate(
            Some(&offer),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::QuicLike,
            None,
        )
        .ok_or("Swift negotiation")?;
        assert_eq!(profile.mode, mode);
        assert_eq!(profile.compression, HubCompression::None);
        let codec = swift_config_for(&profile, 1)?;
        let config = records::Config {
            codec,
            channels: 1,
            layer: records::Layer::Ethernet,
            max_native: codec.max_packet - header::MAX_EXPANSION,
        };
        let mut candidate = records::Engine::new(config)?;
        let mut peer = records::Engine::new(config)?;
        let mut hub = HubSessionPipeline::new(PacketLayer::Ethernet, Some(profile), 0)?;
        let mut legacy = HubSessionPipeline::new(PacketLayer::Ethernet, Some(profile), 0)?;
        let mut mixed = HubSessionPipeline::new(PacketLayer::Ethernet, Some(profile), 0)?;
        let mut packet = frame(17, 101);
        packet[12..14].copy_from_slice(&[0x88, 0xb5]); // deterministic literal
        assert!(hub.enqueue_inner_packet(0, &packet));
        assert_eq!(candidate.offer(0, &packet)?, records::Admission::Accepted);
        let mut wire = hub.poll_outbound(1000).ok_or("missing Swift source")?.bytes;
        assert_eq!(wire[0], TAG_SWIFT_DATA);
        let seed = records::RecordNumber(u64::from_be_bytes(wire[1..9].try_into()?));
        let mut body = candidate
            .poll(1000, seed, true)?
            .ok_or("missing candidate source")?
            .to_vec();
        assert_ne!(wire[9..], body);
        let mut delivered = Vec::new();
        legacy.on_wire_payload(1000, &wire, true, &mut delivered, &mut Vec::new());
        assert_eq!(delivered.as_slice(), std::slice::from_ref(&packet));
        wire.truncate(9);
        wire.extend_from_slice(&body);
        delivered.clear();
        mixed.on_wire_payload(1000, &wire, true, &mut delivered, &mut Vec::new());
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0][0], 0);
        assert_eq!(delivered[0][1..], packet);
        peer.accept(1000, seed, &mut body)?;
        assert_eq!(peer.pop()?, Some(packet.as_slice()));
    }
    Ok(())
}
