//! Stable CLI, daemon and control-socket observation formats.
use l2tunnel_hub::{AssignedDebugInfo, HubLaneBinding, HubMuxMapping, HubNegotiatedProfile};
use l2tunnel_runtime::hub::{HubSessionExitReason, HubSessionTermination, HubSnapshot};
use l2tunnel_vxlan::Vni;
use std::io;

/// Format read-only server-assigned debug info as structured JSON for client CLI/GUI visibility.
pub fn assigned_debug_json(info: &AssignedDebugInfo) -> serde_json::Value {
    let mut fields = peer_assignment_json(info);
    fields["event"] = "hub_connected".into();
    fields["assigned_cid"] = format!("{:016x}", info.assigned_cid.0).into();
    fields["assigned_ssrc"] = format!("{:08x}", info.assigned_ssrc.0).into();
    fields["negotiated"] = info
        .negotiated
        .map(negotiated_debug_json)
        .unwrap_or_default();
    fields
}

/// Compatibility fields for a negotiated profile. Pass the live profile for
/// status and the original assignment for the immutable connect event.
pub fn negotiated_debug_json(n: HubNegotiatedProfile) -> serde_json::Value {
    serde_json::json!({
        "mode": format!("{:?}", n.mode),
        "protection": format!("{:?}", n.protection),
        "compression": format!("{:?}", n.compression),
        "fec_numerator": n.fec_numerator,
        "fec_denominator": n.fec_denominator,
        "device_mtu": n.device_mtu,
        "path_mtu": n.path_mtu,
        "rate_budget_bps": n.rate_budget_bps,
        "receive_rate_budget_bps": n.receive_rate_budget_bps,
        "use_quic_datagram": n.use_quic_datagram,
        "keepalive_secs": n.keepalive_secs,
        "idle_timeout_secs": n.idle_timeout_secs,
        "lane_role": n.lane_role.as_str(),
        "tx_mux_channels": n.tx_mux_channels,
        "rx_mux_channels": n.rx_mux_channels,
        "mux_mapping": match n.mux_mapping {
            HubMuxMapping::Crc32 => "crc32",
            HubMuxMapping::ConnectionRoundRobin => "connection-round-robin",
        },
    })
}

/// Assignment fields shared with the private Android status reader.
/// Connection IDs and media identifiers belong only to the CLI event.
pub fn peer_assignment_json(info: &AssignedDebugInfo) -> serde_json::Value {
    serde_json::json!({
        "peer_id": info.peer_id.0,
        "peer_name": info.peer_name,
        "forced_vni": info.forced_vni.map(Vni::get),
        "domain_id": info.domain_id.map(|d| d.0),
        "vrf_id": info.vrf_id,
        "assigned_ipv4": info.assigned_ipv4.map(|ip| ip.to_string()),
        "assigned_ipv6": info.assigned_ipv6.map(|ip| ip.to_string()),
        "isolated": info.isolated,
    })
}

fn lane_binding_json(binding: Option<HubLaneBinding>, server_fields: bool) -> serde_json::Value {
    match binding {
        Some(b) => {
            let mut lane = serde_json::json!({
                "lane_id": b.lane_id.0,
                "role": b.role.as_str(),
                "state": b.state.as_str(),
                "carrier": format!("{:?}", b.carrier),
                "channel": b.channel.as_str(),
                "remote_addr": b.remote_addr.to_string(),
                "cid": format!("{:016x}", b.cid.0),
                "ssrc": format!("{:08x}", b.ssrc.0),
            });
            // Client bindings have placeholders for these server observations.
            if server_fields {
                lane["generation"] = b.generation.into();
                lane["last_authenticated_micros"] = b.last_authenticated_micros.into();
            }
            lane
        }
        None => serde_json::json!({
            "state": "unbound",
        }),
    }
}

/// Format a typed [`HubSessionTermination`] as one structured JSON event (`"hub_disconnected"`).
pub fn hub_termination_json(term: &HubSessionTermination) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "event": "hub_disconnected",
        "reason": term.reason.code(),
        "intentional": term.reason.is_intentional(),
        "since_last_authenticated_rx_micros": term.since_last_authenticated_rx_micros,
        "session_uptime_micros": term.session_uptime_micros,
    });
    if let Some(map) = obj.as_object_mut() {
        match term.reason {
            HubSessionExitReason::IdleTimeout {
                idle_timeout_secs,
                since_last_authenticated_rx_micros,
            } => {
                map.insert(
                    "idle_timeout_secs".to_owned(),
                    serde_json::json!(idle_timeout_secs),
                );
                map.insert(
                    "since_last_authenticated_rx_micros".to_owned(),
                    serde_json::json!(since_last_authenticated_rx_micros),
                );
            }
            HubSessionExitReason::Io { kind, detail } => {
                map.insert("io_kind".to_owned(), serde_json::json!(format!("{kind:?}")));
                map.insert("detail".to_owned(), serde_json::json!(detail));
            }
            _ => {}
        }
    }
    obj
}

/// Map a typed [`HubSessionTermination`] to an `io::Result<()>` (`Ok(())` only on intentional shutdown).
pub fn hub_termination_to_io_result(term: &HubSessionTermination) -> io::Result<()> {
    match term.reason {
        HubSessionExitReason::Shutdown => Ok(()),
        HubSessionExitReason::IdleTimeout {
            idle_timeout_secs,
            since_last_authenticated_rx_micros,
        } => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "hub session idle timeout expired after {idle_timeout_secs}s (since_last_authenticated_rx_micros={since_last_authenticated_rx_micros})"
            ),
        )),
        HubSessionExitReason::DeviceClosed => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "hub local device closed",
        )),
        HubSessionExitReason::PeerClosed => Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "hub peer closed session",
        )),
        HubSessionExitReason::Cancelled => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "hub session cancelled",
        )),
        HubSessionExitReason::Io { kind, detail } => Err(io::Error::new(
            kind,
            format!("hub session I/O error: {detail}"),
        )),
    }
}

pub(super) fn peer_binding_json(
    binding: &l2tunnel_hub::HubPeerBindingSnapshot,
    server_fields: bool,
) -> serde_json::Value {
    serde_json::json!({
        "peer_id": binding.peer_id.0,
        "paired": binding.paired,
        "active_outer_connections": binding.active_outer_connections,
        "control_shares_data_channel": binding.control_shares_data_channel,
        "control_lane": lane_binding_json(binding.control_lane, server_fields),
        "uplink_data_lane": lane_binding_json(binding.uplink_data_lane, server_fields),
        "downlink_data_lane": lane_binding_json(binding.downlink_data_lane, server_fields),
    })
}

// Local only. Keep socket admission, record acceptance and inner delivery
// separate, without adding fields to the on-wire peer meter format.
#[cfg(target_os = "linux")]
pub(super) fn raw_ingress_json(
    snapshot: l2tunnel_runtime::hub::RawIngressSnapshot,
) -> serde_json::Value {
    let s = snapshot.socket;
    let d = snapshot.drain;
    serde_json::json!({
        "address_bound": s.address_bound,
        "received": s.received,
        "read_errors": s.errors,
        "malformed": s.malformed,
        "unmatched": s.unmatched,
        "empty": s.empty,
        "enqueued": s.enqueued,
        "full": s.full,
        "full_wait_us": s.full_wait_us,
        "max_full_wait_us": s.max_full_wait_us,
        "closed": s.closed,
        "peak_depth": s.peak_depth,
        "dequeued": d.dequeued,
        "empty_dequeued": d.empty,
        "invalid": d.invalid,
        "invalid_cover": d.invalid_cover,
        "open_failed": d.open_failed,
        "opened": d.opened,
        "decoded": d.decoded,
        "accepted": d.accepted,
        "port_full": d.port_full,
        "port_peak": d.port_peak,
        "port_yields": d.port_yields,
        "port_waits": d.port_waits,
        "port_timeouts": d.port_timeouts,
        "port_stalled": d.port_stalled,
        "max_port_wait_us": d.max_port_wait_us,
        "max_wait_us": d.max_wait_us,
        "wait_us_log2": d.wait_us_log2,
        "max_backlogged_gap_us": d.max_backlogged_gap_us,
    })
}

pub(super) fn peer_metrics_json(
    metrics: &l2tunnel_runtime::hub::HubPeerMetrics,
) -> serde_json::Value {
    serde_json::json!({
        "tx_packets": metrics.tx_packets,
        "tx_bytes": metrics.tx_bytes,
        "rx_packets": metrics.rx_packets,
        "rx_bytes": metrics.rx_bytes,
        "wire_tx_packets": metrics.wire_tx_packets,
        "wire_tx_bytes": metrics.wire_tx_bytes,
        "wire_rx_packets": metrics.wire_rx_packets,
        "wire_rx_bytes": metrics.wire_rx_bytes,
        "tx_drops": metrics.tx_drops,
        "rx_drops": metrics.rx_drops,
        "rtt_micros": metrics.rtt_micros,
        "swift_sources": metrics.swift_sources,
        "swift_repairs": metrics.swift_repairs,
        "swift_retransmits": metrics.swift_retransmits,
        "swift_recovered": metrics.swift_recovered,
        "swift_duplicates": metrics.swift_duplicates,
        "fec_numerator": metrics.fec_numerator,
        "fec_denominator": metrics.fec_denominator,
        "device_mtu": metrics.device_mtu,
        "path_mtu": metrics.path_mtu,
        "rate_budget_bps": metrics.rate_budget_bps,
        "receive_rate_budget_bps": metrics.receive_rate_budget_bps,
        "tx_mux_channels": metrics.tx_mux_channels,
        "rx_mux_channels": metrics.rx_mux_channels,
        "record_epoch": metrics.record_epoch,
        "mux_admitted_packets": metrics.mux_admitted_packets,
    })
}

/// Serialize a live [`HubSnapshot`] to structured JSON for the hub control API.
pub fn snapshot_to_json(snap: &HubSnapshot) -> serde_json::Value {
    let sessions: Vec<serde_json::Value> = snap
        .active_sessions
        .iter()
        .map(|s| {
            let mut session = serde_json::json!({
                "peer_id": s.peer_id.0,
                "lane_id": s.lane_id.0,
                "lane_role": s.lane_role.as_str(),
                "generation": s.generation,
                "carrier": format!("{:?}", s.carrier),
                "channel": s.channel.as_str(),
                "remote_addr": s.remote_addr.to_string(),
                "cid": format!("{:016x}", s.cid.0),
                "ssrc": format!("{:08x}", s.ssrc.0),
                "activated_micros": s.activated_micros,
                "last_authenticated_micros": s.last_authenticated_micros,
            });
            if let Some(sender) = snap.swift_lanes.get(&(s.peer_id, s.lane_id, s.generation)) {
                session["swift_fec"] = serde_json::json!({
                    "effective_ratio": sender.repair_ratio,
                    "pacing": sender.pacing.map(|p| serde_json::json!({
                        "ceiling_bps": p.ceiling_bps, "effective_bps": p.effective_bps,
                        "base_us": p.base_us, "excess_us": p.excess_us,
                        "decision": format!("{:?}", p.decision),
                    })),
                    "adaptation": sender.adaptation.map(|w| serde_json::json!({
                        "decision": format!("{:?}", w.decision),
                        "interval_us": w.interval_us, "sources": w.sources,
                        "windows": w.windows, "clean_windows": w.clean_windows,
                        "downstep_threshold": w.downstep_threshold, "settled_windows": w.settled_windows,
                        "past_window": w.past_window, "gaps": w.gaps,
                        "retry_permille": w.retry_permille, "reports": w.reports,
                        "missing": w.missing, "acknowledged": w.acknowledged,
                    })),
                });
                if let Some(limit) = sender.flight_limit {
                    session["swift_fec"]["raw_recovery"] = serde_json::json!({
                        "flight_limit": limit,
                        "source_retry_permille": sender.adaptation.and_then(|w| w.source_retry_permille),
                        "unconfirmed": sender.unconfirmed,
                        "queued_bytes": sender.queued_bytes,
                        "retransmit_pending": sender.retransmit_pending,
                        "ack_base": sender.ack_base,
                        "feedback_reports": sender.feedback_reports,
                        "head_requests": sender.head_requests,
                        "head_retry_batches": sender.head_retry_batches,
                        "tail_repairs": sender.stats.tail_repairs,
                        "rto_us": sender.rto_micros,
                    });
                }
            }
            if let Some(sample) = snap.quic_lanes.get(&(s.peer_id, s.lane_id, s.generation)) {
                let mut fields = serde_json::Map::new();
                fields.insert("sampled_us".into(), sample.sampled_us.into());
                fields.insert(
                    "rtt_conversion_overflow".into(),
                    sample.transport.rtt_conversion_overflow.into(),
                );
                for (name, value) in sample.transport.fields() {
                    fields.insert(name.into(), value.into());
                }
                if let Some(swift) = sample.swift {
                    fields.insert(
                        "swift_recovery".into(),
                        serde_json::json!({
                            "ack_base": swift.ack_base,
                            "feedback_reports": swift.feedback_reports,
                            "head_requests": swift.head_requests,
                            "head_retry_batches": swift.head_retry_batches,
                            "last_requested_head": swift.last_requested_head,
                            "tail_repairs": swift.stats.tail_repairs,
                            "rto_us": swift.rto_micros,
                            "probe_at_us": swift.probe_at_micros,
                        }),
                    );
                }
                session["quic_transport"] = fields.into();
            }
            session
        })
        .collect();
    let peer_bindings: serde_json::Map<String, serde_json::Value> = snap
        .peer_bindings
        .iter()
        .map(|(pid, b)| (pid.0.to_string(), peer_binding_json(b, true)))
        .collect();
    let fdb: Vec<serde_json::Value> = snap
        .fabric
        .fdb
        .iter()
        .map(|e| {
            serde_json::json!({
                "domain": e.domain.0,
                "vni": e.vni.map(Vni::get),
                "vlan": e.vlan,
                "mac": format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    e.mac.0[0], e.mac.0[1], e.mac.0[2], e.mac.0[3], e.mac.0[4], e.mac.0[5]
                ),
                "port": format!("{:?}", e.port),
                "last_seen_micros": e.last_seen_micros,
            })
        })
        .collect();
    let l2 = snap.fabric.l2.map(|s| {
        serde_json::json!({
            "forwarded_frames": s.forwarded_frames,
            "unicast_deliveries": s.unicast_deliveries,
            "bum_deliveries": s.bum_deliveries,
            "broadcast_deliveries": s.broadcast_deliveries,
            "multicast_deliveries": s.multicast_deliveries,
            "unknown_unicast_deliveries": s.unknown_unicast_deliveries,
            "bpdu_guard_drops": s.bpdu_guard_drops,
            "recursive_vxlan_drops": s.recursive_vxlan_drops,
            "mac_policy_drops": s.mac_policy_drops,
            "isolation_drops": s.isolation_drops,
            "bum_budget_drops": s.bum_budget_drops,
            "vlan_drops": s.vlan_drops,
            "loop_drops": s.loop_drops,
            "mcast_snooping_pruned": s.mcast_snooping_pruned,
            "flap_quarantines": s.flap_quarantines,
        })
    });
    let l3 = snap.fabric.l3.map(|r| {
        serde_json::json!({
            "routed_to_host": r.forwarded_to_host,
            "routed_to_peer": r.forwarded_to_peer,
            "routed_hairpin": r.hairpinned_client_to_client,
            "dropped_malformed": r.dropped_malformed,
            "dropped_spoofed_source": r.dropped_spoofed_source,
            "dropped_no_route": r.dropped_no_route,
            "dropped_client_to_client": r.dropped_client_to_client,
            "link_local_passed": r.routing_link_local_admitted,
        })
    });
    let udp: serde_json::Map<_, _> = snap
        .udp
        .fields()
        .map(|(name, value)| (name.to_owned(), value.into()))
        .collect();
    let peer_metrics: serde_json::Map<String, serde_json::Value> = snap
        .peer_metrics
        .iter()
        .map(|(pid, m)| (pid.0.to_string(), peer_metrics_json(m)))
        .collect();
    serde_json::json!({
        "ok": true,
        "mode": format!("{:?}", snap.mode),
        "udp_addr": snap.udp_addr.map(|a| a.to_string()),
        "udp_obfs_addr": snap.udp_obfs_addr.map(|a| a.to_string()),
        "tcp_addr": snap.tcp_addr.map(|a| a.to_string()),
        "https_addr": snap.https_addr.map(|a| a.to_string()),
        "quic_addr": snap.quic_addr.map(|a| a.to_string()),
        "raw_addr": snap.raw_addr.map(|a| a.to_string()),
        "configured_peers": snap.configured_peers,
        "active_sessions": sessions,
        "peer_bindings": peer_bindings,
        "peer_metrics": peer_metrics,
        "routing_control_packets": snap.fabric.routing_control_packets,
        "host_device": {
            "attached": snap.fabric.host_device.attached,
            "read_packets": snap.fabric.host_device.read_packets,
            "read_errors": snap.fabric.host_device.read_errors,
            "written_packets": snap.fabric.host_device.written_packets,
            "backpressure_drops": snap.fabric.host_device.backpressure_drops,
            "write_errors": snap.fabric.host_device.write_errors,
            "unattached_drops": snap.fabric.host_device.unattached_drops,
        },
        "udp": udp,
        "l2": l2,
        "l3": l3,
        "fdb": fdb,
    })
}
