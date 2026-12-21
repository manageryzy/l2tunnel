//! Hub v2 measurements. A pipeline frame is counted at poll or dispatch.
//! The v5 wire and device groups require counters the Hub does not collect.
//! Keep the measured subset in a matching register page instead.
use super::meters_local::page;
use super::metrics_local::bundle_lanes;
use crate::carriers::Carrier;
use crate::hub_config::HubPacketCounts;
use crate::local::{LaneMetrics, METER_PAGE_LIMIT, MeterPage, MeterSide, Metrics, check_request};
use l2tunnel_meters::{Limits, Table};
use l2tunnel_runtime::bundle::SlotSnapshot;
use l2tunnel_runtime::hub::{
    HubClientControl, HubPeerMetrics, HubUdpStatsSnapshot, fabric::HostDeviceStats,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;

enum Scope<'a> {
    Client {
        senders: &'a [Option<l2tunnel_swift::SenderObservation>],
        elapsed_us: u64,
        device: Option<(u64, u64)>,
    },
    Server {
        elapsed_us: u64,
        device: HostDeviceStats,
        udp: Option<&'a HubUdpStatsSnapshot>,
    },
    Remote,
}

fn registers(m: &HubPeerMetrics, scope: Scope<'_>) -> Option<Table> {
    let mut table = Table::new(Limits::for_entries(68, 48)).ok()?;
    let mut put = |name, value| table.put_str(name, value).ok();
    if let Scope::Client { elapsed_us, .. } | Scope::Server { elapsed_us, .. } = scope {
        put("meta.version", l2tunnel_meters::catalog::VERSION)?;
        put("meta.sampled_us", elapsed_us)?;
    }
    if let Scope::Client {
        device: Some((read, written)),
        ..
    } = scope
    {
        put("runtime.device.read_packets", read)?;
        put("runtime.device.written_packets", written)?;
    }
    if let Scope::Server { device, .. } = scope {
        put("hub.device.attached", device.attached)?;
        put("hub.device.unattached_drops", device.unattached_drops)?;
        if device.attached > 0 {
            put("runtime.device.read_packets", device.read_packets)?;
            put("runtime.device.written_packets", device.written_packets)?;
            put(
                "runtime.device.backpressure_drops",
                device.backpressure_drops,
            )?;
            put("hub.device.read_errors", device.read_errors)?;
            put("hub.device.write_errors", device.write_errors)?;
        }
    }
    put("runtime.wire.hub.sent_packets", m.wire_tx_packets)?;
    put("runtime.wire.hub.sent_bytes", m.wire_tx_bytes)?;
    put("runtime.wire.hub.received_packets", m.wire_rx_packets)?;
    put("runtime.wire.hub.received_bytes", m.wire_rx_bytes)?;
    put("hub.tx.packets", m.tx_packets)?;
    put("hub.tx.bytes", m.tx_bytes)?;
    put("hub.tx.drops", m.tx_drops)?;
    put("hub.rx.packets", m.rx_packets)?;
    put("hub.rx.bytes", m.rx_bytes)?;
    put("hub.rx.drops", m.rx_drops)?;
    put("hub.mux.admitted_packets", m.mux_admitted_packets)?;
    put("swift.fec.sources", m.swift_sources)?;
    put("swift.fec.repairs", m.swift_repairs)?;
    put("swift.fec.retransmits", m.swift_retransmits)?;
    put("swift.fec.recovered", m.swift_recovered)?;
    put("swift.fec.duplicates", m.swift_duplicates)?;
    if !matches!(scope, Scope::Server { .. }) {
        if m.rtt_micros > 0 {
            put("swift.rtt_us", m.rtt_micros)?;
        }
        put("hub.rate_budget.bps", m.rate_budget_bps)?;
        put("hub.receive_rate_budget.bps", m.receive_rate_budget_bps)?;
        for (name, value) in [
            ("hub.mux.tx_channels", u64::from(m.tx_mux_channels)),
            ("hub.mux.rx_channels", u64::from(m.rx_mux_channels)),
            ("hub.record.epoch", u64::from(m.record_epoch)),
            ("hub.mtu.device", u64::from(m.device_mtu)),
            ("hub.mtu.path", u64::from(m.path_mtu)),
        ] {
            if value > 0 {
                put(name, value)?;
            }
        }
    }
    if let Scope::Server { udp: Some(udp), .. } = scope {
        for (name, value) in udp.fields() {
            table.put(format_args!("hub.udp.{name}"), value).ok()?;
        }
    }
    if let Scope::Client { senders, .. } = scope {
        for (idx, sender) in senders.iter().enumerate() {
            if let Some(sender) = sender {
                l2tunnel_runtime::publish_swift_tuning(&mut table, idx, sender).ok()?;
            }
        }
    }
    table.seal().ok()?;
    Some(table)
}

/// Build a local client table with measured attachment counts. Kept for
/// existing callers. Listener and remote samples have a different scope.
pub fn build_hub_meter_table(
    m: &HubPeerMetrics,
    device_read: u64,
    device_written: u64,
    elapsed_us: u64,
) -> Table {
    registers(
        m,
        Scope::Client {
            elapsed_us,
            device: Some((device_read, device_written)),
            senders: &[],
        },
    )
    .unwrap_or_else(Table::empty)
}

fn project(
    generation: u64,
    sampled_ms: u64,
    table: Table,
    carrier: String,
    lanes: Vec<LaneMetrics>,
) -> (Metrics, MeterPage) {
    let rate = |name| table.get(name).filter(|v| *v > 0).map(|v| v / 8);
    let width = |name| table.get(name).and_then(|v| u16::try_from(v).ok());
    let rtt_micros = table.get("swift.rtt_us");
    let mut unreported = vec![
        "wire".into(),
        "device".into(),
        "channel_counters".into(),
        "flow_counters".into(),
    ];
    if rtt_micros.is_none() {
        unreported.push("rtt".into());
    }
    if !lanes.is_empty() {
        unreported.push("lane_counters".into());
    }
    let metrics = Metrics {
        generation,
        sampled_ms,
        carrier,
        runtime_micros: table.get("meta.sampled_us"),
        wire: None,
        device: None,
        selected_send_rate: rate("hub.rate_budget.bps"),
        selected_receive_rate: rate("hub.receive_rate_budget.bps"),
        send_channels: width("hub.mux.tx_channels"),
        receive_channels: width("hub.mux.rx_channels"),
        rtt_micros,
        lanes,
        channels: Vec::new(),
        flows: Vec::new(),
        unreported,
    };
    let (entries, next) = page(&table, "", None, METER_PAGE_LIMIT);
    (
        metrics,
        MeterPage {
            side: MeterSide::Local,
            generation,
            sampled_ms,
            age_ms: None,
            entries,
            next,
        },
    )
}

// The authenticated Hub binding stays full-duplex as physical sockets
// disappear and rejoin. Never fill a retired slot with the parent label.
fn project_bundle(
    generation: u64,
    sampled_ms: u64,
    table: Table,
    slots: Vec<SlotSnapshot>,
) -> (Metrics, MeterPage) {
    project(
        generation,
        sampled_ms,
        table,
        "tcp".to_owned(),
        bundle_lanes(slots),
    )
}

/// Per-connection device observations. The attachment can outlive the session.
pub struct HubMeasurements {
    pub(super) generation: u64,
    started: Instant,
    device: Option<(AtomicU64, AtomicU64)>,
}

impl HubMeasurements {
    /// Start a fresh series when installing an authenticated control handle.
    pub fn new(generation: u64, attached: bool) -> Self {
        Self {
            generation,
            started: Instant::now(),
            device: attached.then(Default::default),
        }
    }

    /// Count only reads and successful writes on the local attachment.
    pub fn record(&self, counts: HubPacketCounts) {
        if let Some((read, written)) = &self.device {
            for (value, delta) in [(read, counts.device_read), (written, counts.device_written)] {
                if delta != 0 {
                    let _ = value.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                        Some(old.saturating_add(delta))
                    });
                }
            }
        }
    }

    pub(super) fn counts(&self) -> Option<(u64, u64)> {
        self.device
            .as_ref()
            .map(|(r, w)| (r.load(Ordering::Relaxed), w.load(Ordering::Relaxed)))
    }

    pub(super) fn elapsed_us(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    pub(super) fn table(&self, control: &HubClientControl) -> Option<Table> {
        registers(
            &control.metrics(),
            Scope::Client {
                elapsed_us: self.elapsed_us(),
                device: self.counts(),
                senders: &control.swift_senders(),
            },
        )
    }

    /// Read one client sample for the daemon or Android Local API.
    pub fn metrics(
        &self,
        control: &HubClientControl,
        local: &str,
        sampled_ms: u64,
    ) -> Option<(Metrics, MeterPage)> {
        let table = self.table(control)?;
        if let Some(slots) = control.bundle_slots() {
            return Some(project_bundle(self.generation, sampled_ms, table, slots));
        }
        let binding = control.lane_binding();
        let mut lanes = Vec::new();
        for b in [
            binding.uplink_data_lane,
            binding.downlink_data_lane.filter(|_| binding.paired),
        ]
        .into_iter()
        .flatten()
        {
            lanes.push(LaneMetrics {
                lane: u16::from(b.lane_id.0),
                carrier: Carrier::from_hub(b.carrier)
                    .map_or("unknown", |c| c.id)
                    .to_owned(),
                local: local.to_owned(),
                remote: b.remote_addr.to_string(),
                wire: None,
            });
        }
        let carrier = lanes.first()?.carrier.clone();
        Some(project(self.generation, sampled_ms, table, carrier, lanes))
    }

    /// Validate before requesting remote telemetry. The Hub payload has no
    /// remote attachment counters, sampling timestamp or age.
    pub async fn read(
        &self,
        control: &HubClientControl,
        side: MeterSide,
        prefix: &str,
        cursor: Option<&str>,
        limit: u16,
        service_started: Instant,
    ) -> Result<MeterPage, &'static str> {
        check_request(prefix, cursor, limit)?;
        let table = match side {
            MeterSide::Local => self.table(control),
            MeterSide::Remote => {
                let m = control
                    .request_remote_meters(Duration::from_secs(5))
                    .await
                    .map_err(|e| match e.kind() {
                        std::io::ErrorKind::TimedOut => "peer_timeout",
                        std::io::ErrorKind::WouldBlock => "busy",
                        _ => "remote_unavailable",
                    })?;
                registers(&m, Scope::Remote)
            }
        }
        .ok_or("status_unavailable")?;
        let (entries, next) = page(&table, prefix, cursor, limit);
        Ok(MeterPage {
            side,
            generation: self.generation,
            sampled_ms: u64::try_from(service_started.elapsed().as_millis()).unwrap_or(u64::MAX),
            age_ms: None,
            entries,
            next,
        })
    }
}

pub(super) fn listener_table(
    m: &HubPeerMetrics,
    elapsed_us: u64,
    device: HostDeviceStats,
    udp: Option<&HubUdpStatsSnapshot>,
) -> Option<Table> {
    registers(
        m,
        Scope::Server {
            elapsed_us,
            device,
            udp,
        },
    )
}

pub(super) fn listener_metrics(
    generation: u64,
    sampled_ms: u64,
    table: Table,
    listeners: String,
) -> (Metrics, MeterPage) {
    project(generation, sampled_ms, table, listeners, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_bundle_lanes_are_sparse_physical_sockets_not_mux_or_counters() {
        let peer = ([192, 0, 2, 10], 443).into();
        let slot = |slot, generation, port, suspect| SlotSnapshot {
            slot,
            generation,
            local: ([192, 0, 2, 11], port).into(),
            peer,
            suspect,
        };
        let sample = |slots| {
            let m = HubPeerMetrics {
                wire_tx_bytes: 80,
                tx_mux_channels: 1,
                rx_mux_channels: 4,
                ..Default::default()
            };
            let table = build_hub_meter_table(&m, 0, 0, 51);
            project_bundle(9, 15, table, slots).0
        };
        let sibling = slot(3, 1, 41003, true);
        let before = sample(vec![slot(0, 0, 41000, false), sibling]);
        assert_eq!(before.lanes.len(), 2);
        assert_eq!(before.lanes[0].local, "192.0.2.11:41000");
        let partial = sample(vec![sibling]);
        assert_eq!(partial.lanes, vec![before.lanes[1].clone()]);
        assert_eq!(partial.lanes[0].lane, 3);
        assert_eq!(partial.lanes[0].remote, peer.to_string());
        assert_eq!(partial.lanes[0].carrier, "tcp");
        assert!(partial.lanes[0].wire.is_none());
        assert!(partial.unreported.iter().any(|key| key == "lane_counters"));
        let outage = sample(Vec::new());
        assert_eq!(outage.carrier, "tcp");
        assert!(outage.lanes.is_empty());
        let after = sample(vec![slot(0, 1, 42000, false), sibling]);
        assert_eq!(after.lanes[0].lane, 0);
        assert_eq!(after.lanes[0].local, "192.0.2.11:42000");
        assert_eq!(after.lanes[1], before.lanes[1]);
        assert_eq!(after.generation, before.generation);
        assert_eq!(
            (after.send_channels, after.receive_channels),
            (Some(1), Some(4))
        );
    }

    #[test]
    fn hub_meter_scopes_preserve_real_zeros_and_exclude_substitutes() -> Result<(), &'static str> {
        let m = HubPeerMetrics {
            tx_packets: 45,
            rx_packets: 31,
            tx_drops: 3,
            rx_drops: 2,
            wire_rx_bytes: 99,
            swift_duplicates: 23,
            record_epoch: 4,
            tx_mux_channels: 2,
            rx_mux_channels: 4,
            device_mtu: 1500,
            path_mtu: 1400,
            rtt_micros: 42,
            ..Default::default()
        };
        let local = build_hub_meter_table(&m, 0, 2, 51);
        let sample = l2tunnel_swift::SenderObservation {
            repair_ratio: (3, 2),
            flight_limit: Some(1024),
            pacing: Some(l2tunnel_swift::pacing::Observation {
                effective_bps: 30_000_000,
                ceiling_bps: 40_000_000,
                decision: l2tunnel_swift::pacing::Decision::Backoff,
                ..Default::default()
            }),
            adaptation: Some(l2tunnel_swift::FecObservation {
                decision: l2tunnel_swift::FecDecision::Probe,
                acknowledged: 511,
                source_retry_permille: Some(12),
                ..Default::default()
            }),
            ..Default::default()
        };
        let paired = registers(
            &m,
            Scope::Client {
                elapsed_us: 51,
                device: Some((0, 2)),
                senders: &[Some(sample), Some(sample)],
            },
        )
        .ok_or("paired")?;
        assert_eq!(paired.get("swift.sender.ch0.pacing_bps"), Some(30_000_000));
        assert_eq!(paired.get("swift.sender.ch1.pacing_decision"), Some(2));
        assert_eq!(paired.get("swift.sender.ch0.decision"), Some(5));
        assert_eq!(paired.get("swift.sender.ch1.acknowledged"), Some(511));
        assert_eq!(paired.get("swift.sender.ch0.flight_limit"), Some(1024));
        assert_eq!(
            paired.get("swift.sender.ch1.source_retry_permille"),
            Some(12)
        );
        for (path, _) in paired.matching("swift.sender", None) {
            assert!(l2tunnel_meters::catalog::lookup(path).is_some(), "{path}");
        }
        let server = listener_table(&m, 64, HostDeviceStats::default(), None).ok_or("server")?;
        assert_eq!(server.get("hub.device.attached"), Some(0));
        assert_eq!(server.get("hub.device.unattached_drops"), Some(0));
        let udp = HubUdpStatsSnapshot {
            rx_worker_queue_full: 17,
            rx_unknown_session: 5,
            rx_max_datagram_bytes: 1400,
            ..Default::default()
        };
        let attached = listener_table(
            &m,
            64,
            HostDeviceStats {
                attached: 2,
                read_packets: 14,
                written_packets: 0,
                backpressure_drops: 3,
                read_errors: 1,
                write_errors: 4,
                unattached_drops: 9,
            },
            Some(&udp),
        )
        .ok_or("attached")?;
        assert_eq!(attached.get("runtime.device.read_packets"), Some(14));
        assert_eq!(attached.get("runtime.device.written_packets"), Some(0));
        assert_eq!(attached.get("runtime.device.backpressure_drops"), Some(3));
        assert_eq!(attached.get("hub.device.read_errors"), Some(1));
        assert_eq!(attached.get("hub.device.write_errors"), Some(4));
        assert_eq!(attached.get("hub.device.unattached_drops"), Some(9));
        assert_eq!(attached.get("hub.rx.drops"), Some(2));
        assert_eq!(attached.get("hub.udp.rx_worker_queue_full"), Some(17));
        assert_eq!(attached.get("hub.udp.rx_unknown_session"), Some(5));
        assert_eq!(attached.get("hub.udp.rx_aead_open_errors"), Some(0));
        assert_eq!(attached.get("hub.udp.rx_max_datagram_bytes"), Some(1400));
        let catalog = l2tunnel_meters::catalog::under("hub.udp");
        assert_eq!(attached.matching("hub.udp", None).count(), catalog.count());
        for (path, _) in attached.matching("hub.udp", None) {
            assert!(l2tunnel_meters::catalog::lookup(path).is_some(), "{path}");
        }
        let remote = registers(&m, Scope::Remote).ok_or("remote")?;
        assert_eq!(local.get("runtime.device.read_packets"), Some(0));
        assert_eq!(local.get("runtime.device.written_packets"), Some(2));
        assert_eq!(remote.get("meta.sampled_us"), None);
        assert_eq!(remote.get("hub.record.epoch"), Some(4));
        assert_eq!(server.get("hub.record.epoch"), None);
        for t in [&remote, &local] {
            assert!(t.matching("hub.device", None).next().is_none());
        }
        for t in [&remote, &server] {
            assert!(t.matching("runtime.device", None).next().is_none());
        }
        for t in [&local, &server, &remote] {
            assert!(t.matching("hub.udp", None).next().is_none());
            for (path, _) in t.matching("", None) {
                assert!(l2tunnel_meters::catalog::lookup(path).is_some(), "{path}");
            }
            assert_eq!(t.get("runtime.wire.hub.received_bytes"), Some(99));
            assert_eq!(t.get("hub.tx.drops"), Some(3));
            assert_eq!(t.get("hub.rx.drops"), Some(2));
            assert_eq!(t.get("swift.fec.duplicates"), Some(23));
            for path in [
                "runtime.device.pending_bytes",
                "runtime.device.oversize",
                "runtime.device.backpressure_drops",
                "runtime.wire.hub.accepted_bytes",
                "runtime.wire.hub.replay_rejections",
                "runtime.wire.hub.receive_errors",
            ] {
                assert_eq!(t.get(path), None, "{path}");
            }
        }
        Ok(())
    }
}
