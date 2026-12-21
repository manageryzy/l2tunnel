"""Disposable Hub Direct quiet-tail proof. Never deploy the generated sources.

Generate a fresh private tree under work/ with this script, build both binaries
there, then use that tree's run.sh with --mode hub --scenario tail --trace-records
--sustained-tail --device-witness. Only a whole epoch-one Direct UDP marker in
the two-endpoint TUN lab qualifies. No general native ACK semantics are added.
"""

import argparse
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tls_bundle_lab import analyze_faults, swift_witness as trace
    from tls_bundle_lab.private_source import BUNDLE, LAB, generate, replace
else:
    from . import analyze_faults, swift_witness as trace
    from .private_source import BUNDLE, LAB, generate, replace


def runtime(src):
    return (
        src
        + r"""

// Diagnostic copy only. Only the forward tuple can match. The application's
// echo uses the reverse tuple and must not supply an independent second proof.
pub(crate) fn lab_hub_frame(stage: &str, seq: u64, record: &[u8]) {
    if record.len() == 49 && record[..4] == 45u32.to_be_bytes()
        && record[4] == hub::session_pipeline::TAG_DIRECT_RAW
    {
        lab_hub_probe(stage, seq, &record[5..]);
    }
}

/// Private quiet-tail observer shared with the native Hub attachment.
#[doc(hidden)]
pub fn lab_hub_probe(stage: &str, seq: u64, packet: &[u8]) {
    if packet.len() != 44 || packet[0] != 0x45 || packet[9] != 17
        || packet[2..4] != [0, 44] || packet[6] & 0xbf != 0 || packet[7] != 0
        || packet[20..22] != 5112u16.to_be_bytes()
        || packet[22..24] != 5112u16.to_be_bytes() || packet[24..26] != [0, 24]
    {
        return;
    }
    static TRIAL: std::sync::OnceLock<Option<([u8; 8], u8)>> = std::sync::OnceLock::new();
    let Some((challenge, src)) = TRIAL.get_or_init(|| {
        let id = std::env::var("LAB_DEVICE_CHALLENGE").ok()?.parse::<u64>().ok()?;
        let node = std::env::var("LAB_DEVICE_SOURCE").ok()?.parse::<u8>().ok()?;
        (node <= 1).then_some((id.to_be_bytes(), node))
    }) else { return; };
    if packet[12..20] != [192, 168, 219, 1 + *src, 192, 168, 219, 2 - *src]
        || &packet[28..36] != challenge
    {
        return;
    }
    let Ok(index) = packet[36..].try_into() else { return; };
    let marker = u64::from_be_bytes(index);
    let hash = ring::digest::digest(&ring::digest::SHA256, packet);
    let mut words = [0u64; 4];
    for (word, part) in words.iter_mut().zip(hash.as_ref().chunks_exact(8)) {
        let Ok(bytes) = part.try_into() else { return; };
        *word = u64::from_be_bytes(bytes);
    }
    let [a, b, c, d] = words;
    eprintln!("HD_{stage} {marker} {src} {seq} {a} {b} {c} {d}");
}
"""
    )


def scheduler(src):
    anchor = "                if state.trace {\n                    let context = History::index(r.order);\n"
    return replace(
        src,
        anchor,
        anchor
        + """                    if r.hub_payload && matches!(r.order, Order::Data(_)) {
                        crate::lab_hub_frame("TX", seq, &r.bytes);
                    }
""",
    )


def reader(src):
    anchor = (
        "            let permit = r.consumed.try_reserve().map_err(|_| closed())?;\n"
    )
    return replace(
        src,
        anchor,
        anchor
        + '            crate::lab_hub_frame("READ", record.seq, &record.bytes);\n',
    )


def pipeline(src):
    anchor = "                delivered_packets.push(body.to_vec());\n            }\n            TAG_DIRECT_LZ4 =>"
    return replace(
        src,
        anchor,
        """                if strongly_authenticated && self.record_epoch == 1
                    && prof.protection == HubProtectionSuite::OuterTransportOnly
                    && self.layer == PacketLayer::Ip
                {
                    crate::lab_hub_probe("OPEN", 0, body);
                }
"""
        + anchor,
    )


def fabric(src):
    # Keep the public counters and single nonblocking transmit exactly as-is.
    src = replace(
        src,
        "        let (counter, outcome) = match device.map(|d| d.transmit(packet)) {",
        """        self.write_observed(device, packet, false)
    }

    fn write_observed(&mut self, device: Option<&mut HostDevice>, packet: &[u8], per_peer: bool) -> Outcome {
        let (counter, outcome) = match device.map(|d| {
            let trace = per_peer && d.layer() == PacketLayer::Ip;
            if trace { crate::lab_hub_probe("SERVER_TRY", 0, packet); }
            let result = d.transmit(packet);
            if trace && result.is_ok() { crate::lab_hub_probe("SERVER_OK", 0, packet); }
            result
        }) {""",
    )
    return replace(
        src,
        ".write(self.per_peer_devices.get_mut(&peer_id), packet)",
        """.write_observed(self.per_peer_devices.get_mut(&peer_id), packet,
                        self.mode == HubFabricMode::L3PerPeerTun)""",
    )


def attachment(src):
    return replace(
        src,
        """        let result = match dev.transmit(packet) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => dev.transmit(packet),""",
        """        #[cfg(unix)]
        let trace = matches!(path, IoPath::Native) && dev.layer() == l2tunnel_device::PacketLayer::Ip;
        #[cfg(not(unix))]
        let trace = false;
        let mut transmit = || {
            if trace { l2tunnel_runtime::lab_hub_probe("CLIENT_TRY", 0, packet); }
            let result = dev.transmit(packet);
            if trace && result.is_ok() { l2tunnel_runtime::lab_hub_probe("CLIENT_OK", 0, packet); }
            result
        };
        let result = match transmit() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => transmit(),""",
    )


def runner(src):
    src = replace(
        src, "    common_channels,\n", "    common_channels,\n    device_probe,\n"
    )
    src = replace(
        src,
        '    a.add_argument("--trace-records", action="store_true")',
        '    a.add_argument("--trace-records", action="store_true")\n'
        '    a.add_argument("--device-witness", action="store_true")',
    )
    src = replace(
        src,
        "    if o.swift_bracket and not o.swift_witness:",
        """    if o.device_witness and (
        o.mode != "hub" or not o.sustained_tail or o.routed_server
    ):
        a.error("--device-witness requires a two-endpoint Hub sustained tail")
    if o.swift_bracket and not o.swift_witness:""",
    )
    src = replace(
        src,
        '        settings["LAB_BOND_RECORD_TRACE"] = "1"',
        """        settings["LAB_BOND_RECORD_TRACE"] = "1"
        if o.device_witness:
            settings["LAB_DEVICE_SOURCE"] = str(int(o.direction == "up"))
            settings["LAB_DEVICE_CHALLENGE"] = str(int.from_bytes(probe_cookie, "big"))""",
    )
    src = replace(
        src,
        "challenge = probe_cookie if o.swift_witness else os.urandom(8)",
        "challenge = probe_cookie if o.swift_witness or o.device_witness else os.urandom(8)",
    )
    return replace(
        src,
        '            if o.swift_witness and results.get("ok"):',
        """            if o.device_witness:
                results["hub_device"] = device_probe.evaluate(d, json.loads(json.dumps(results)))
            if o.swift_witness and results.get("ok"):""",
    )


HUB = BUNDLE.parent / "hub"
TRANSFORMS = {
    BUNDLE.parent / "lib.rs": runtime,
    BUNDLE / "scheduler.rs": scheduler,
    BUNDLE / "records.rs": reader,
    HUB / "session_pipeline.rs": pipeline,
    HUB / "fabric.rs": fabric,
    Path("crates/l2tunnel-client-core/src/hub_config/attachment.rs"): attachment,
    LAB / "run.py": runner,
}


# Same bounded, strict numeric trace reader as the private Common witness.
# HD fields are marker, source node, sequence (or zero), four SHA-256 words.
STAGES = (
    b"HD_TX",
    b"HD_READ",
    b"HD_OPEN",
    b"HD_SERVER_TRY",
    b"HD_SERVER_OK",
    b"HD_CLIENT_TRY",
    b"HD_CLIENT_OK",
)
SCHEMA = {
    **dict.fromkeys(STAGES, 7),
    b"BOND_ISSUE": 4,
    b"BOND_REPAIR": 3,
    b"BOND_RX": 3,
    b"BOND_CONSUMED": 1,
}


def _evaluate(directory, row):
    require = trace._require
    require(
        row["mode"] == "hub"
        and row["scenario"] == "tail"
        and row["lanes"] in (2, 4)
        and row["direction"] in ("up", "down")
        and row["sustained_tail"] is True
        and row["trace_records"] is True
        and not row.get("routed_server")
        and len(row["events"]) == 1,
        "requires a two-endpoint Hub sustained tail",
    )
    require(
        row["ok"] is True
        and row["parent_generations"] == [1, 1]
        and row["parent_reconnected"] is False
        and row["disconnects"] == [0, 0],
        "failed trial or changed parent",
    )
    issues, missing, _ = analyze_faults.assess(row)
    require(not issues, "failed application or isolation gate")
    event = row["events"][0]
    src = int(row["direction"] == "up")
    bounds = [
        event["trace_" + phase] for phase in ("active", "offer", "request", "restoring")
    ]
    require(all(len(pair) == 2 for pair in bounds), "invalid endpoint offsets")
    cuts = list(zip(*bounds, strict=True))
    tx, rx = (
        trace._events(directory / str(node), SCHEMA, cuts[node])
        for node in (src, 1 - src)
    )
    marker = row["tail_seq"]
    attempt, accepted = STAGES[3:5] if src else STAGES[5:7]
    expected = ((tx, (b"HD_TX",)), (rx, (b"HD_READ", b"HD_OPEN", attempt, accepted)))
    evidence = {}
    for log, stages in expected:
        for kind in STAGES:
            hits = [item for item in log[kind] if item.fields[0] == marker]
            require(not hits or kind in stages, "wrong device or endpoint")
            if kind in stages:
                require(hits, "missing " + kind.decode(), "unverified")
                require(len(hits) == 1, "ambiguous " + kind.decode())
                evidence[kind] = hits[0]
    sent = evidence[b"HD_TX"]
    seq = sent.fields[2]
    for kind, item in evidence.items():
        ref = seq if kind in (b"HD_TX", b"HD_READ") else 0
        require(
            item.fields == (marker, src, ref, *sent.fields[3:]), "identity mismatch"
        )

    def selected(fields):
        return fields[0] == seq

    for log, kind in ((tx, b"HD_TX"), (rx, b"HD_READ")):
        trace._one(log, kind, lambda f: f[2] == seq, "reused record")
    issue = trace._one(tx, b"BOND_ISSUE", selected, "missing or repeated issue")
    repairs = [item for item in tx[b"BOND_REPAIR"] if selected(item.fields)]
    arrivals = [item for item in rx[b"BOND_RX"] if selected(item.fields)]
    require(arrivals, "no arrival", "unverified")
    first = arrivals[0]
    consumed = trace._one(rx, b"BOND_CONSUMED", selected, "missing or repeated receipt")
    trace._ordered(cuts[src], sent, issue, *repairs)
    # Success must be logged before the verified application request. A
    # syscall racing the observation is deliberately inconclusive.
    read = evidence[b"HD_READ"]
    trace._ordered(
        cuts[1 - src],
        first,
        read,
        evidence[b"HD_OPEN"],
        evidence[attempt],
        evidence[accepted],
    )
    require(
        read.end <= consumed.start and consumed.end <= cuts[1 - src][3],
        "reader receipt outside cut",
    )
    origin, via = issue.fields[1:3], first.fields[1:]
    trace._check_routes(row, event, via)
    require(
        all(item.fields[1:] in (origin, via) for item in arrivals)
        and all(
            item.fields[1:] != (event["slot"], event["epoch"])
            or item.start >= cuts[1 - src][3]
            for item in arrivals
        ),
        "unexpected route or victim arrival during cut",
    )
    report = row["record_trace"]
    tail = report["tail"]
    require(
        report["scope"] == "direct_ipv4_bucket"
        and report["anomalies"] == {}
        and report["collisions"] == []
        and report["ordering"]["status"] == "observed"
        and all(
            report["ordering"][f"same_{name}_inversions"] == 0
            for name in ("channel", "control", "feedback")
        ),
        "ambiguous or unordered reader trace",
    )
    # record_trace deliberately omits the association and sequence when
    # the full UDP bucket count disagrees, even with one in-window issue.
    require(
        type(tail["expected"]) is int
        and tail["expected"] == row["udp"]["sent"]
        and type(tail["observed"]) is int
        and tail["observed"] >= 0,
        "invalid UDP bucket counts",
    )
    require(
        tail["expected"] == tail["observed"],
        "UDP bucket record count differs from probe count",
        "unverified",
    )
    require(
        tail.get("association") == "unique_hub_udp"
        and tail["window_issues"] == tail["window_arrivals"] == 1
        and tail["seq"] == seq
        and tail["tag"] == issue.fields[3] == row["trace_tags"]["udp"]
        and tail["origin"] == list(origin)
        and tail["via"] == list(via)
        and tail["repairs"] == len(repairs)
        and tail["phases"] == ["during"] * 4,
        "ambiguous or inconsistent reader evidence",
    )
    if origin == (event["slot"], event["epoch"]):
        require(
            len(repairs) == 1 and repairs[0].fields[1:] == via,
            "no unique sibling repair",
            "unverified",
        )
        require(
            analyze_faults.tail_credit(row, issues, missing) == "unique_hub_udp",
            "original tail gate incomplete",
            "unverified",
        )
        status = "proven"
    else:
        # Never credit a healthy first choice as a recovery.
        require(origin == via and not repairs, "ambiguous healthy control")
        missing.discard("quiet tail without a unique victim-to-sibling record")
        if row.get("tail_drain"):
            missing -= {"across_bulk", "across_sparse"}
        require(not missing, "incomplete control", "unverified")
        status = "healthy"
    return dict(
        status=status,
        marker=marker,
        seq=seq,
        origin=list(origin),
        via=list(via),
        device="server_per_peer_tun" if src else "client_native_tun",
    )


def evaluate(directory, row):
    """Emit only a redacted verdict, never packet digests or trace contents."""
    try:
        return _evaluate(Path(directory), row)
    except trace._Stop as stop:
        status, reason = stop.args
        return dict(status=status, reason=reason)
    except (
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
        OverflowError,
    ):
        return dict(status="invalid", reason="malformed receipt or trace")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    generate(parser.parse_args().destination, TRANSFORMS, "device-trace.patch")
