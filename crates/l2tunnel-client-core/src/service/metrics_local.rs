//! Version-5 `metrics`: a typed view of the meter CSR (meter-csr decision 8).
//! Every counter comes from a CSR path. Physical TLS bundle endpoints come
//! from the authenticated slot monitor, other endpoints from Common status.
use super::*;
use crate::local::{
    CHANNEL_LIMIT, ChannelMetrics, DeviceCounters, FLOW_LIMIT, FlowMetrics, LANE_LIMIT,
    LaneMetrics, Metrics, Role, WireCounters,
};
use crate::secure_udp::common_status::Status;
use l2tunnel_meters::Table;
use l2tunnel_runtime::bundle::SlotSnapshot;

const WIRE: [&str; 9] = [
    "sent_packets",
    "sent_bytes",
    "accepted_packets",
    "accepted_bytes",
    "send_drops",
    "received_packets",
    "receive_errors",
    "rejected_packets",
    "replay_rejections",
];

fn get(table: Option<&Table>, path: &str) -> Option<u64> {
    table?.get(path)
}

/// Wire counters of one `runtime.wire` instance, only when all are present.
fn wire(table: Option<&Table>, instance: &str) -> Option<WireCounters> {
    let mut values = [0_u64; WIRE.len()];
    for (value, name) in values.iter_mut().zip(WIRE) {
        *value = get(table, &format!("runtime.wire.{instance}.{name}"))?;
    }
    let [
        sent_packets,
        sent_bytes,
        accepted_packets,
        accepted_bytes,
        send_drops,
        received_packets,
        receive_errors,
        rejected_packets,
        replay_rejections,
    ] = values;
    Some(WireCounters {
        sent_packets,
        sent_bytes,
        accepted_packets,
        accepted_bytes,
        send_drops,
        received_packets,
        receive_errors,
        rejected_packets,
        replay_rejections,
    })
}

fn device(table: Option<&Table>) -> Option<DeviceCounters> {
    let read = |name: &str| get(table, &format!("runtime.device.{name}"));
    Some(DeviceCounters {
        read_packets: read("read_packets")?,
        written_packets: read("written_packets")?,
        oversize: read("oversize")?,
        backpressure_drops: read("backpressure_drops")?,
        pending_packets: read("pending_packets")?,
        pending_bytes: read("pending_bytes")?,
    })
}

/// Instances under `prefix` whose next segment is `tag` plus an index.
fn instances(table: Option<&Table>, prefix: &str, tag: &str) -> Vec<u64> {
    let mut found: Vec<u64> = Vec::new();
    let Some(table) = table else {
        return found;
    };
    for (path, _) in table.matching(prefix, None) {
        let rest = path[prefix.len()..].trim_start_matches('.');
        let segment = rest.split('.').next().unwrap_or("");
        if let Some(index) = l2tunnel_meters::path::instance(segment, tag)
            && found.last() != Some(&index)
            && !found.contains(&index)
        {
            found.push(index);
        }
    }
    found
}

fn channels(table: Option<&Table>) -> Vec<ChannelMetrics> {
    instances(table, "mux.channel", "ch")
        .into_iter()
        .filter_map(|index| {
            let base = format!("mux.channel.ch{index}.tx");
            Some(ChannelMetrics {
                channel: u16::try_from(index).ok()?,
                queued_bytes: get(table, &format!("{base}.queued_bytes"))?,
                admitted: get(table, &format!("{base}.admitted"))?,
                dropped: get(table, &format!("{base}.refused"))?,
            })
        })
        .take(CHANNEL_LIMIT)
        .collect()
}

fn flows(table: Option<&Table>) -> Vec<FlowMetrics> {
    let mut flows: Vec<FlowMetrics> = instances(table, "mux", "flow")
        .into_iter()
        .filter_map(|index| {
            let state = get(table, &format!("mux.flow{index}.state"))
                .and_then(|code| usize::try_from(code).ok())
                .and_then(|code| l2tunnel_meters::catalog::FLOW_STATES.get(code))
                .copied()
                .unwrap_or("unknown");
            Some(FlowMetrics {
                flow: index,
                label: format!("flow {index}"),
                sent_bytes: get(table, &format!("mux.flow{index}.tx.bytes"))?,
                received_bytes: get(table, &format!("mux.flow{index}.rx.bytes"))?,
                state: state.to_owned(),
            })
        })
        .collect();
    // The busiest first, as the schema promises.
    flows
        .sort_by_key(|flow| std::cmp::Reverse(flow.sent_bytes.saturating_add(flow.received_bytes)));
    flows.truncate(FLOW_LIMIT);
    flows
}

/// Lanes of the running session: each raw lane, otherwise the one carrier
/// connection between `local` and `peer`.
fn lanes(status: &Status, role: Role) -> Vec<LaneMetrics> {
    if let Some(raw) = &status.raw_carrier {
        let lanes: Vec<LaneMetrics> = raw
            .lanes
            .iter()
            .enumerate()
            .filter_map(|(index, lane)| {
                let lane = lane.as_ref()?;
                let (local, remote) = if role == Role::Server {
                    (&lane.server, &lane.client)
                } else {
                    (&lane.client, &lane.server)
                };
                Some(LaneMetrics {
                    lane: u16::try_from(index).ok()?,
                    carrier: raw.effective.clone(),
                    local: local.clone(),
                    remote: remote.clone(),
                    wire: None,
                })
            })
            .take(LANE_LIMIT)
            .collect();
        if !lanes.is_empty() {
            return lanes;
        }
    }
    let carrier = if let Some(original) = &status.original_carrier {
        original.effective.clone()
    } else if let Some(effective) = status
        .maintained_carrier
        .as_ref()
        .and_then(|carrier| carrier.effective.as_ref())
    {
        effective.carrier.clone()
    } else {
        status.carrier.clone()
    };
    vec![LaneMetrics {
        lane: 0,
        carrier,
        local: status.local.clone(),
        remote: status.peer.clone(),
        wire: None,
    }]
}

/// A reconnect can fill any slot, so keep its physical ordinal rather than
/// numbering the surviving connections from zero. Addresses are local to
/// the observing endpoint on both roles.
pub(super) fn bundle_lanes(slots: Vec<SlotSnapshot>) -> Vec<LaneMetrics> {
    slots
        .into_iter()
        .take(LANE_LIMIT)
        .filter_map(|slot| {
            Some(LaneMetrics {
                lane: u16::try_from(slot.slot).ok()?,
                carrier: "tcp".to_owned(),
                local: slot.local.to_string(),
                remote: slot.peer.to_string(),
                wire: None,
            })
        })
        .collect()
}

/// What metrics read: one generation's CSR and observed lane inventory.
pub(super) struct Source<'a> {
    pub generation: u64,
    pub carrier: &'a str,
    pub table: Option<&'a Table>,
    pub lanes: Vec<LaneMetrics>,
    physical_bundle: bool,
}
impl<'a> Source<'a> {
    fn of(
        generation: u64,
        carrier: &'a str,
        table: Option<&'a Table>,
        slots: Option<Vec<SlotSnapshot>>,
        original_lanes: impl FnOnce() -> Vec<LaneMetrics>,
    ) -> Self {
        Self {
            generation,
            carrier,
            table,
            physical_bundle: slots.is_some(),
            lanes: slots.map_or_else(original_lanes, bundle_lanes),
        }
    }
}

/// Aggregate wire registers for a single Common frame.
pub(super) fn shared_wire(table: Option<&Table>) -> Option<WireCounters> {
    wire(table, "shared")
}

/// Project one running session's registers.
pub(super) fn project(source: Source<'_>, sampled_ms: u64) -> Metrics {
    let table = source.table;
    let aggregate = shared_wire(table);
    let mut lanes = source.lanes;
    // A bundle's Common registers refer to the logical authenticated
    // stream. Neither those nor the aggregate describe a surviving socket.
    if !source.physical_bundle {
        for lane in &mut lanes {
            lane.wire = wire(table, &format!("lane{}", lane.lane));
        }
    }
    let per_lane = lanes.iter().any(|lane| lane.wire.is_some());
    // A single carrier connection carries the whole wire aggregate.
    if !source.physical_bundle
        && !per_lane
        && let [lane] = lanes.as_mut_slice()
    {
        lane.wire = aggregate;
    }
    let rtt_micros = get(table, "runtime.session.rtt_us");
    let channels = channels(table);
    let flows = flows(table);
    let device = device(table);
    let mut unreported = Vec::new();
    if source.physical_bundle || (lanes.len() > 1 && !per_lane) {
        unreported.push("lane_counters".to_owned());
    }
    for (missing, name) in [
        (rtt_micros.is_none(), "rtt"),
        (channels.is_empty(), "channel_counters"),
        (flows.is_empty(), "flow_counters"),
        (aggregate.is_none(), "wire"),
        (device.is_none(), "device"),
    ] {
        if missing {
            unreported.push(name.to_owned());
        }
    }
    let channel = |path: &str| get(table, path).and_then(|value| u16::try_from(value).ok());
    Metrics {
        generation: source.generation,
        sampled_ms,
        carrier: source.carrier.to_owned(),
        runtime_micros: get(table, "meta.sampled_us"),
        wire: aggregate,
        device,
        selected_send_rate: get(table, "runtime.session.send_rate"),
        selected_receive_rate: get(table, "runtime.session.receive_rate"),
        send_channels: channel("runtime.session.send_channels"),
        receive_channels: channel("runtime.session.receive_channels"),
        rtt_micros,
        lanes,
        channels,
        flows,
        unreported,
    }
}

impl Handle {
    /// Counters of the running Common or Hub session; `None` when none is running.
    pub fn metrics(&self) -> Option<Metrics> {
        self.metrics_sample().map(|(metrics, _)| metrics)
    }

    pub(super) fn metrics_sample(&self) -> Option<(Metrics, Option<local::MeterPage>)> {
        let sampled_ms = u64::try_from(self.0.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (backend, role) = {
            let state = self.0.lock();
            (
                state.backend.clone()?,
                state
                    .plan
                    .as_ref()
                    .map_or(Role::Unconfigured, Prepared::role),
            )
        };
        let hub_sample = |(metrics, page)| (metrics, Some(page));
        let common = match backend {
            ObservedBackend::HubClient(hub) => return hub.metrics_view(sampled_ms).map(hub_sample),
            ObservedBackend::HubServer(hub) => return hub.metrics_view(sampled_ms).map(hub_sample),
            ObservedBackend::SecureUdpCommon(common) => common,
            ObservedBackend::Proxy(_) => return None,
        };
        // A second live lookup could combine one generation's lanes and
        // another's table during replacement.
        let frame = common.frame();
        let status = frame.status().ok()?;
        if !status.running || status.terminal.is_some() {
            return None;
        }
        let table = frame.runtime.as_ref()?.meters.as_deref();
        let slots = frame
            .requested
            .bundle_monitor()
            .map(|monitor| monitor.slots());
        // A completed disconnect/replacement invalidates the whole sample.
        // Check identity only, never fetch endpoints from another generation.
        if slots.is_some() {
            let state = self.0.lock();
            if !matches!(state.snapshot.phase, Phase::Connected | Phase::Applying)
                || !matches!(
                    state.backend.as_ref(),
                    Some(ObservedBackend::SecureUdpCommon(current)) if Arc::ptr_eq(current, &common)
                )
            {
                return None;
            }
        }
        let source = Source::of(status.generation, &status.carrier, table, slots, || {
            lanes(&status, role)
        });
        Some((project(source, sampled_ms), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lane(index: u16) -> LaneMetrics {
        LaneMetrics {
            lane: index,
            carrier: "udp".into(),
            local: "127.0.0.1:1".into(),
            remote: "127.0.0.1:2".into(),
            wire: None,
        }
    }
    fn table(registers: &[(&str, u64)]) -> Result<Table, Box<dyn std::error::Error>> {
        let mut table = Table::new(l2tunnel_meters::Limits::for_entries(64, 64))?;
        for (path, value) in registers {
            table.put_str(path, *value)?;
        }
        table.seal()?;
        Ok(table)
    }
    fn source<'a>(table: Option<&'a Table>, lanes: Vec<LaneMetrics>) -> Source<'a> {
        Source {
            generation: 3,
            carrier: "quic-like",
            table,
            lanes,
            physical_bundle: false,
        }
    }
    fn wire_registers(instance: &str) -> Vec<(String, u64)> {
        WIRE.iter()
            .enumerate()
            .map(|(index, name)| (format!("runtime.wire.{instance}.{name}"), index as u64 * 10))
            .collect()
    }

    #[test]
    fn one_lane_carries_the_aggregate_and_gaps_are_named() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut registers = wire_registers("shared");
        registers.push(("meta.sampled_us".into(), 9));
        registers.push(("runtime.session.send_rate".into(), 1_000));
        registers.push(("runtime.session.send_channels".into(), 2));
        let borrowed: Vec<(&str, u64)> = registers.iter().map(|(p, v)| (p.as_str(), *v)).collect();
        let table = table(&borrowed)?;
        let metrics = project(source(Some(&table), vec![lane(0)]), 42);
        assert_eq!((metrics.generation, metrics.sampled_ms), (3, 42));
        assert_eq!(metrics.runtime_micros, Some(9));
        assert_eq!(metrics.wire.map(|wire| wire.sent_bytes), Some(10));
        assert_eq!(metrics.lanes[0].wire, metrics.wire);
        assert_eq!(metrics.selected_send_rate, Some(1_000));
        assert_eq!(metrics.selected_receive_rate, None);
        assert_eq!(metrics.send_channels, Some(2));
        assert_eq!(metrics.device, None);
        assert_eq!(
            metrics.unreported,
            ["rtt", "channel_counters", "flow_counters", "device"]
        );
        Ok(())
    }

    #[test]
    fn several_lanes_never_split_the_aggregate() {
        let metrics = project(source(None, vec![lane(0), lane(1)]), 1);
        assert!(metrics.lanes.iter().all(|lane| lane.wire.is_none()));
        assert_eq!(metrics.unreported[0], "lane_counters");
        assert!(metrics.unreported.contains(&"wire".to_owned()));
    }

    #[test]
    fn common_bundle_metrics_preserve_slot_ids_across_outage_and_replacement()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut registers = wire_registers("shared");
        registers.extend(wire_registers("lane0"));
        registers.extend(wire_registers("lane3"));
        registers.push(("runtime.session.send_channels".into(), 1));
        let borrowed: Vec<_> = registers.iter().map(|(p, v)| (p.as_str(), *v)).collect();
        let table = table(&borrowed)?;
        let sample = |slots| {
            project(
                Source::of(7, "tcp", Some(&table), Some(slots), || vec![lane(0)]),
                42,
            )
        };
        let socket = |slot, generation, port| SlotSnapshot {
            slot,
            generation,
            local: std::net::SocketAddr::from(([192, 0, 2, 1], port)),
            peer: std::net::SocketAddr::from(([192, 0, 2, 2], 443)),
            suspect: false,
        };
        let primary = socket(0, 1, 41000);
        let sibling = socket(3, 1, 41003);
        let all = sample(vec![
            primary,
            socket(1, 1, 41001),
            socket(2, 1, 41002),
            sibling,
        ]);
        assert_eq!(all.lanes.len(), 4);
        assert_eq!(all.send_channels, Some(1));
        assert!(
            all.lanes
                .iter()
                .all(|l| l.carrier == "tcp" && l.wire.is_none())
        );
        let survivor = sample(vec![sibling]);
        assert_eq!(survivor.lanes.len(), 1);
        assert_eq!(survivor.lanes[0].lane, 3);
        assert_eq!(survivor.lanes[0].local, "192.0.2.1:41003");
        assert_eq!(survivor.lanes[0].remote, "192.0.2.2:443");
        assert!(survivor.lanes[0].wire.is_none());
        assert!(survivor.unreported.iter().any(|s| s == "lane_counters"));
        assert_eq!(survivor.wire.map(|w| w.sent_bytes), Some(10));
        assert!(sample(Vec::new()).lanes.is_empty());
        let rejoined = sample(vec![socket(0, 2, 42000), sibling]);
        assert_eq!(rejoined.lanes.len(), 2);
        assert_eq!(
            rejoined.generation, 7,
            "slot replacement is not a new session"
        );
        assert_eq!(rejoined.lanes[0].lane, 0);
        assert_eq!(rejoined.lanes[0].local, "192.0.2.1:42000");
        let encoded = serde_json::to_value(&rejoined)?;
        assert!(encoded["lanes"][0].get("wire").is_none());
        assert_eq!(serde_json::from_value::<Metrics>(encoded)?, rejoined);
        Ok(())
    }

    #[test]
    fn per_lane_channels_and_flows_come_from_paths() -> Result<(), Box<dyn std::error::Error>> {
        let mut registers = wire_registers("lane1");
        for (path, value) in [
            ("mux.channel.ch0.tx.queued_bytes", 5),
            ("mux.channel.ch0.tx.admitted", 6),
            ("mux.channel.ch0.tx.refused", 7),
            ("mux.flow3.tx.bytes", 10),
            ("mux.flow3.rx.bytes", 1),
            ("mux.flow3.state", 1),
            ("mux.flow9.tx.bytes", 100),
            ("mux.flow9.rx.bytes", 0),
        ] {
            registers.push((path.into(), value));
        }
        let borrowed: Vec<(&str, u64)> = registers.iter().map(|(p, v)| (p.as_str(), *v)).collect();
        let table = table(&borrowed)?;
        let metrics = project(source(Some(&table), vec![lane(0), lane(1)]), 1);
        assert_eq!(metrics.lanes[0].wire, None);
        assert_eq!(metrics.lanes[1].wire.map(|wire| wire.sent_bytes), Some(10));
        assert!(!metrics.unreported.contains(&"lane_counters".to_owned()));
        assert_eq!(metrics.channels.len(), 1);
        assert_eq!(metrics.channels[0].dropped, 7);
        assert_eq!(metrics.flows.len(), 2);
        assert_eq!(metrics.flows[0].flow, 9, "busiest first");
        assert_eq!(metrics.flows[0].state, "unknown");
        assert_eq!(metrics.flows[1].state, "active");
        Ok(())
    }
}
