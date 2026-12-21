"""Generate a disposable Linux-only TLS worker test tree. Never patch the source tree."""

import argparse
from pathlib import Path
import re
import sys

if __package__:
    from .private_source import ROOT as ROOT
    from .private_source import BUNDLE, LAB, generate, replace
else:
    # Isolated Python (-I) omits the script's directory from sys.path.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tls_bundle_lab.private_source import ROOT as ROOT
    from tls_bundle_lab.private_source import BUNDLE, LAB, generate, replace


# Compiled only inside the explicitly generated copy. Clock readings are on
# Linux CLOCK_MONOTONIC in the same time namespace as the Python observer.
WIRE = r"""
pub(super) fn lab_now() -> i128 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec)
}

// The selected worker may be on the receiving endpoint. Publish the exact
// stranded sequence to its sibling process in this trial's private directory.
static WATCH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
pub(super) fn lab_watched() -> Option<u64> {
    WATCH.get().copied()
}
pub(super) fn lab_watch(seq: u64) -> bool {
    if let Some(known) = WATCH.get() {
        return *known == seq;
    }
    if let Some(root) = std::env::var_os("TEST_WORKER_DIR")
        && let Ok(value) = std::fs::read_to_string(std::path::Path::new(&root).join("watch"))
        && let Ok(watched) = value.parse::<u64>()
    {
        let _ = WATCH.set(watched);
        return seq == watched;
    }
    false
}

impl Slot {
    fn lab_inject(&self, reader: bool, seq: u64) -> Option<&'static str> {
        let mode = std::env::var("TEST_WORKER_FAULT").ok()?;
        if reader != (mode == "reader") { return None; }
        let root = std::env::var_os("TEST_WORKER_DIR")?;
        let root = std::path::Path::new(&root);
        let trigger = root.join(format!("trigger-{}-{}", self.index, self.epoch));
        if !trigger.exists() || std::fs::rename(&trigger, root.join("used")).is_err() {
            return None;
        }
        if std::fs::write(root.join("watch.tmp"), seq.to_string()).is_err()
            || std::fs::rename(root.join("watch.tmp"), root.join("watch")).is_err()
        {
            return None;
        }
        eprintln!("LAB_INJECT {} {} {seq} {mode} {}", self.index, self.epoch, lab_now());
        match mode.as_str() {
            "blocked" => Some("blocked"),
            "eof" => Some("eof"),
            _ => panic!("isolated TLS worker failure"),
        }
    }
}
"""


def wire(src):
    src = replace(src, "impl Slot {", WIRE + "\nimpl Slot {")
    anchor = '                eprintln!("BOND_DOWN {} {} {}", self.slot, self.epoch, self.reason);'
    src = replace(
        src,
        anchor,
        anchor
        + """
                if self.reason == "read_eof" {
                    eprintln!("LAB_READ_EOF {} {} {}", self.slot, self.epoch, lab_now());
                }""",
    )
    anchor = "            let event = Event::Received(self.index, self.epoch, frame, progress);"
    src = replace(
        src,
        anchor,
        """            if !frame.payload.is_empty() {
                let _ = self.lab_inject(true, frame.seq);
            }
"""
        + anchor,
    )
    anchor = "                if payment.is_empty() {"
    src = replace(
        src,
        anchor,
        """                if let Some(&(seq, _)) = data.first()
                    && let Some(mode) = self.lab_inject(false, seq)
                {
                    if mode == "eof" {
                        // Send TLS close_notify before any byte of this batch.
                        // Keep the read half alive until the peer closes or the
                        // original write timeout fires, avoiding an early reset.
                        writer.shutdown().await?;
                        eprintln!("LAB_SHUTDOWN {} {} {seq} {}", self.index, self.epoch, lab_now());
                    }
                    std::future::pending::<()>().await;
                }
"""
        + anchor,
    )
    anchor = "            for &(seq, bytes) in &data {"
    return replace(
        src,
        anchor,
        """            let stamp = lab_now();
            for &(seq, bytes) in &data {
                if lab_watch(seq) {
                    eprintln!("LAB_TLS_FLUSH {} {} {seq} {stamp}", self.index, self.epoch);
                }""",
    )


def scheduler(src):
    # Label both the stranded sequence and later independent physical
    # completions in this disposable build. Never infer a channel from bytes.
    src = replace(src, "struct Pending {", "struct Pending {\n    lab_context: usize,")
    src = replace(
        src,
        "self.tx.push_back(Pending {",
        "self.tx.push_back(Pending {\n            lab_context: History::index(item.order),",
    )
    anchor = "                    self.out.flushed(seq)?;"
    src = replace(
        src,
        anchor,
        anchor
        + """
                    let stamp = super::wire::lab_now();
                    if super::wire::lab_watch(seq) {
                        eprintln!("LAB_ACCEPT {i} {epoch} {seq} {stamp}");
                    } else if let Some(watched) = super::wire::lab_watched()
                        && watched >= self.out.base && watched < seq
                        && let Some(original) = self.out.tx.get((watched - self.out.base) as usize)
                        && !original.flushed
                        && let Some(next) = self.out.tx.get((seq - self.out.base) as usize)
                        && original.track != 1 && next.track != 1 && original.track != next.track
                    {
                        eprintln!("LAB_PASS {i} {epoch} {watched} {seq} {} {} {stamp}",
                            original.lab_context, next.lab_context);
                    }""",
    )
    anchor = "                    self.input.insert(f.seq, f.payload, f.dependency)?;"
    src = replace(
        src,
        anchor,
        anchor
        + """
                    if super::wire::lab_watch(f.seq) {
                        eprintln!("LAB_RX {i} {epoch} {} {}", f.seq, super::wire::lab_now());
                    }""",
    )
    anchor = "            if state.input.consumed(seq).is_err(){break;}"
    src = replace(
        src,
        anchor,
        anchor
        + """
            if super::wire::lab_watched() == Some(seq) {
                eprintln!("LAB_CONSUMED {seq} {}", super::wire::lab_now());
            }""",
    )
    anchor = "        s.last_tx = now;\n        if repair {"
    return replace(
        src,
        anchor,
        anchor
        + """
            eprintln!("LAB_REPAIR {i} {} {seq} {}", s.epoch, super::wire::lab_now());""",
    )


def runner(src):
    anchor = "import benchmark_setup as setup"
    src = replace(
        src, anchor, "from tls_bundle_lab import worker_probe  # noqa: E402\n" + anchor
    )
    src = replace(
        src, '            "smoke",', '            "worker",\n            "smoke",'
    )
    src = replace(
        src,
        "    o = a.parse_args()",
        """    a.add_argument("--injection", choices=["blocked", "writer", "reader", "eof"], required=True)
    o = a.parse_args()
    if o.scenario != "worker" or o.lanes == 1 or o.trace_records:
        a.error("use --scenario worker --lanes 2|4 without --trace-records")""",
    )
    anchor = "        p = sp.Popen(pre + a, env=settings, stdout=journal, stderr=log)"
    src = replace(
        src,
        anchor,
        """        worker_env = dict(settings, TEST_WORKER_DIR=str(d))
        worker_env.pop("TEST_WORKER_FAULT", None)
        if i == worker_probe.fault_side(o):
            worker_env["TEST_WORKER_FAULT"] = o.injection
        p = sp.Popen(pre + a, env=worker_env, stdout=journal, stderr=log)""",
    )
    # Optional sustained parallel workload. Leave the primary stream,
    # sparse probe and UDP schedule unchanged, with four more checked TCPs.
    src = replace(
        src,
        '        or not o.trace_records\n        or o.scenario != "blocked"',
        '        or o.scenario != "worker"',
    )
    src = replace(
        src,
        "--trace-extra-flows requires a Common blocked record trace",
        "--trace-extra-flows requires a Common worker injection",
    )
    src = replace(
        src, "(256 if i else 16384)", "(4096 if i >= 2 else (256 if i else 16384))"
    )
    src = replace(src, "(0.008 if not i else 0.025)", "(0.025 if i == 1 else 0.008)")
    # No iptables rule exists for an injected worker. Keep its observation
    # window open until a replacement is mapped, with a finite failure bound.
    src = replace(
        src,
        '                if clock() >= until and "cleared" not in record:',
        '                if ("replacement" in record or now - record["active"] > 5) and "cleared" not in record:',
    )
    src = replace(
        src,
        '            if o.scenario in ("rst", "repeat", "rotate"):',
        """            if o.scenario == "worker":
                record["armed_ns"] = time.monotonic_ns()
                (d / f"trigger-{slot}-{epoch}").touch(exist_ok=False)
                rules = []
            elif o.scenario in ("rst", "repeat", "rotate"):""",
    )
    anchor = (
        '            if results["parent_reconnected"] or any(results["disconnects"]):'
    )
    src = replace(
        src,
        anchor,
        """            if o.injection == "eof" and results["parent_generations"] != [1, 1]:
                results.update(ok=False, error="missing unique parent generation")
"""
        + anchor,
    )
    anchor = '        require(not record.get("dropped") == 0, "ineffective block")'
    return replace(
        src,
        anchor,
        """        record["worker"] = worker_probe.measure(o, record, proc_logs(d))
        require("replacement" in record, "worker generation did not rejoin")
"""
        + anchor,
    )


def analyzer(src):
    src = replace(src, 'EVENTS = {"rst",', 'EVENTS = {"worker", "rst",')
    anchor = (
        '        vector("across", event.get("across_fault_ms"), limit, strict=True)'
    )
    src = replace(
        src,
        anchor,
        anchor
        + """
        if kind == "worker":
            worker = event.get("worker", {})
            if worker.get("mode") != row.get("injection") or "replacement" not in event:
                issues.append("missing worker proof or remap")
            for key in ("armed_to_trigger_ms","trigger_to_flush_ms","trigger_to_accept_ms"):
                if not duration(worker.get(key)):
                    issues.append("missing worker timing " + key)
                check(key, worker.get(key))
            if row.get("injection") == "eof":
                sender = int(row["direction"] == "up")
                slot, epoch = event["slot"], event["epoch"]
                route = worker.get("repaired_via", [])
                if (
                    gens != [1, 1]
                    or row.get("disconnects") != [0, 0]
                    or worker.get("side") != sender
                    or list(worker.get("origin", [])) != [slot, epoch]
                    or len(route) != 2 or route[0] == slot
                    or worker.get("seq", -1) < 0
                    or f"BOND_DOWN {slot} {epoch} read_eof" not in row["lane_lifecycle"][1 - sender]
                ):
                    issues.append("missing peer EOF or same-parent sibling repair")
                for key in ("trigger_to_shutdown_ms", "trigger_to_peer_eof_ms",
                            "trigger_to_peer_rx_ms", "trigger_to_peer_consumed_ms"):
                    if not duration(worker.get(key)):
                        issues.append("missing EOF timing " + key)
                    check(key, worker.get(key))
""",
    )
    src = replace(
        src,
        "UNVERIFIED independent writer failure and EOF.",
        "Worker and EOF coverage applies only to matching injection rows.",
    )
    return replace(
        src,
        '            if row.get("trace_extra_flows"):',
        """            if scenario == "worker":
                group = (*group[:3], "worker-" + row["injection"])
            elif row.get("trace_extra_flows"):""",
    )


def fault_side(o):
    return int(o.direction == "up") ^ int(o.injection == "reader")


def eof_evidence(logs, sender, target, route, seq, at, rows):
    """Require an actual peer EOF and delivery on the original surviving parent."""
    slot, epoch = target
    local, peer = logs[sender], logs[1 - sender]
    for log in logs:
        if (
            len(re.findall(r"(?m)^BOND_MAP 0 0 ", log)) != 1
            or "hub_disconnected" in log
            or "isolated TLS worker failure" in log
        ):
            raise ValueError("EOF trial lost the original parent or panicked")
    if any(via == target for _, via, _ in rows):
        raise ValueError("EOF target was a repair or flushed the selected sequence")
    reasons = re.findall(rf"(?m)^BOND_DOWN {slot} {epoch} (\S+)$", peer)
    if reasons != ["read_eof"]:
        raise ValueError("peer did not retire the selected generation on read EOF")

    def observed(log, event):
        stamps = re.findall(rf"(?m)^LAB_{event} (\d+)$", log)
        if len(stamps) != 1 or int(stamps[0]) < at:
            raise ValueError(f"missing, stale or ambiguous EOF evidence: {event}")
        return int(stamps[0])

    shutdown = observed(local, f"SHUTDOWN {slot} {epoch} {seq}")
    eof = observed(peer, f"READ_EOF {slot} {epoch}")
    # Require the first copy seen by the peer to be the matching repair.
    # Peer receive and reader consumption may precede sender flush observation.
    received = re.findall(rf"(?m)^LAB_RX (\d+) (\d+) {seq} (\d+)$", peer)
    if not received or tuple(map(int, received[0][:2])) != route:
        raise ValueError("no matching first sibling reception for EOF")
    rx = int(received[0][2])
    consumed = observed(peer, f"CONSUMED {seq}")
    if not at <= rx <= consumed:
        raise ValueError("invalid peer receipt order for EOF")
    return dict(
        trigger_to_shutdown_ms=(shutdown - at) / 1e6,
        trigger_to_peer_eof_ms=(eof - at) / 1e6,
        trigger_to_peer_rx_ms=(rx - at) / 1e6,
        trigger_to_peer_consumed_ms=(consumed - at) / 1e6,
    )


def measure(o, event, logs):
    """Join the exact failed sequence to its first successful sibling TLS flush."""
    sender = int(o.direction == "up")
    injected = [
        (i, int(slot), int(epoch), int(seq), mode, int(stamp))
        for i, log in enumerate(logs)
        for slot, epoch, seq, mode, stamp in re.findall(
            r"(?m)^LAB_INJECT (\d+) (\d+) (\d+) (reader|writer|blocked|eof) (\d+)$", log
        )
    ]
    target = (event["slot"], event["epoch"])
    if len(injected) != 1:
        raise ValueError("expected exactly one worker injection")
    side, slot, epoch, seq, mode, at = injected[0]
    if (
        (slot, epoch) != target
        or mode != o.injection
        or side != fault_side(o)
        or at < event["armed_ns"]
    ):
        raise ValueError("worker trigger did not match this direction and generation")
    if mode in ("reader", "writer") and "isolated TLS worker failure" not in logs[side]:
        raise ValueError("selected worker did not panic")
    if not re.search(rf"(?m)^BOND_DOWN {slot} {epoch} ", logs[side]):
        raise ValueError("injected generation not retired")
    rows = [
        (kind, (int(i), int(generation)), int(stamp))
        for kind, i, generation, stamp in re.findall(
            rf"(?m)^LAB_(REPAIR|TLS_FLUSH|ACCEPT) (\d+) (\d+) {seq} (\d+)$",
            logs[sender],
        )
    ]
    prior = [
        {(int(i), values[0]) for i, values in snapshot.items()}
        for snapshot in event["slots_before"]
    ]
    healthy = prior[0] & prior[1]
    # A repair can flush inline before dispatch returns. Validate its identity
    # and generation independently of these two local observation timestamps.
    if target not in healthy or any(
        kind == "REPAIR" and route == target and when <= at
        for kind, route, when in rows
    ):
        raise ValueError(
            "missing original generation or trigger landed on a prior repair"
        )
    repairs = {route for kind, route, when in rows if kind == "REPAIR" and when >= at}
    flushed = [
        (when, route)
        for kind, route, when in rows
        if kind == "TLS_FLUSH" and when >= at and route[0] != slot
    ]
    if not flushed:
        raise ValueError("no physical sibling flush of the injected sequence")
    flush, route = min(flushed)
    if route not in healthy or route not in repairs:
        raise ValueError(
            "first sibling flush lacks a matching repair and pre-fault generation"
        )
    accepted = [
        when
        for kind, via, when in rows
        if kind == "ACCEPT" and via == route and when >= flush
    ]
    if not accepted:
        raise ValueError("physical flush lacked scheduler confirmation")
    extra = (
        eof_evidence(logs, sender, target, route, seq, at, rows)
        if mode == "eof"
        else {}
    )
    # Count only later physical completions on an existing healthy sibling,
    # with the first track still unpaid and before the original TLS flush.
    bypass = []
    for match in re.findall(
        rf"(?m)^LAB_PASS (\d+) (\d+) {seq} (\d+) (\d+) (\d+) (\d+)$", logs[sender]
    ):
        lane, gen, later, before, after, stamp = map(int, match)
        if (
            at <= stamp < flush
            and (lane, gen) in healthy
            and lane != slot
            and later > seq
            and before < 1024
            and before != after
            and (after < 1024 or after == 1027)
        ):
            bypass.append(
                dict(
                    seq=later,
                    route=(lane, gen),
                    origin_channel=before,
                    context=after,
                    elapsed_ms=(stamp - at) / 1e6,
                )
            )
    return dict(
        concurrent_user=bypass,
        mode=mode,
        side=side,
        seq=seq,
        origin=target,
        repaired_via=route,
        trigger_ns=at,
        tls_flush_ns=flush,
        accepted_ns=min(accepted),
        armed_to_trigger_ms=(at - event["armed_ns"]) / 1e6,
        trigger_to_flush_ms=(flush - at) / 1e6,
        trigger_to_accept_ms=(min(accepted) - at) / 1e6,
        **extra,
    )


def prepare(destination):
    transforms = {
        BUNDLE / "wire.rs": wire,
        BUNDLE / "scheduler.rs": scheduler,
        LAB / "run.py": runner,
        LAB / "analyze_faults.py": analyzer,
    }
    generate(destination, transforms, "WORKER-ONLY.patch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    prepare(parser.parse_args().destination)
