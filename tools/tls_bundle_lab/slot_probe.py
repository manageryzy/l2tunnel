"""Generate a private single-slot rejoin fault lab. Never modify the source tree.

    python3 -IB tools/tls_bundle_lab/slot_probe.py work/slot-src

Build this disposable copy only. Use its run.sh with --scenario blocked,
--lanes 2 or 4, --slot N, --fault-seconds 15 and the usual mode/direction.
Four lanes also exercise an independent sibling turnover midway through the
hold. Two lanes retain the only good sibling throughout.
"""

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


def join(src):
    # Only the disposable client supervisor has this hook. Keep its generation
    # allocation, exponential backoff, ordinary dial, and authentication intact.
    anchor = "                generation = next;"
    src = replace(
        src,
        anchor,
        anchor
        + """
                let mut cut_after_challenge = false;
                if let Some(root) = std::env::var_os("TEST_SLOT_DIR") {
                    let path = std::path::Path::new(&root).join(format!("hold-{slot}"));
                    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
                    let ns = i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec);
                    let Ok(held) = path.try_exists() else {
                        eprintln!("LAB_SLOT_ERROR {slot} {generation}");
                        break;
                    };
                    let action = if held { "HELD" } else { "DIAL" };
                    eprintln!("LAB_SLOT {action} {slot} {generation} {ns}");
                    if held {
                        if std::env::var_os("TEST_SLOT_CHALLENGE").is_none() {
                            continue;
                        }
                        cut_after_challenge = true;
                    }
                }""",
    )

    # Exercise a normal authenticated TLS dial through the server challenge.
    # No challenge bytes or identities leave the disposable connection.
    anchor = "                    c.read_exact(&mut nonce).await?;"
    return replace(
        src,
        anchor,
        anchor
        + """
                    if cut_after_challenge {
                        let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
                        let ns = i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec);
                        eprintln!("LAB_CUT {slot} {generation} {ns}");
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }""",
    )


def runner(src):
    anchor = "import benchmark_setup as setup"
    src = replace(
        src, anchor, "from tls_bundle_lab import slot_probe  # noqa: E402\n" + anchor
    )
    anchor = "    o = a.parse_args()"
    src = replace(
        src,
        anchor,
        '    a.add_argument("--cut-at-challenge",action="store_true")\n' + anchor,
    )
    src = replace(
        src,
        anchor,
        anchor
        + """
    if o.scenario != "blocked" or o.lanes not in (2, 4) or not 3 <= o.fault_seconds <= 15:
        a.error("slot probe requires --scenario blocked --lanes 2|4 --fault-seconds 3..15")""",
    )
    src = replace(
        src,
        "        p = sp.Popen(pre + a, env=settings, stdout=journal, stderr=log)",
        """        endpoint_env = dict(settings, TEST_SLOT_DIR=str(d)) if i == 1 else settings
        if i == 1 and o.cut_at_challenge:
            endpoint_env["TEST_SLOT_CHALLENGE"] = "1"
        p = sp.Popen(pre + a, env=endpoint_env, stdout=journal, stderr=log)""",
    )
    # A blocked replacement cannot be identified from a new source port.
    # Erase only the original TCP tuple, with no port-wide SYN filter.
    src = replace(
        src,
        '            if o.scenario == "blocked" or o.sustained_tail:\n                rules.insert(0, rule("--tcp-flags SYN SYN"))',
        """            src, dst = (SERVER, CLIENT) if o.direction == "down" else (CLIENT, SERVER)
            rules = [rule(f"-s {src} -d {dst} {target}")]""",
    )
    anchor = '            record["start"] = clock() - start'
    src = replace(
        src,
        anchor,
        """            record["slot_hold"] = {"original_rule": rules[0]}
            gate = d / f"hold-{slot}"
            gate.touch(exist_ok=False)
"""
        + anchor,
    )
    anchor = '            record["active"] = clock() - start'
    src = replace(
        src,
        anchor,
        anchor + '\n            record["slot_hold"]["active_ns"] = time.monotonic_ns()',
    )
    anchor = '                if clock() >= until and "cleared" not in record:'
    src = replace(
        src,
        anchor,
        """                hold = record["slot_hold"]
                if (o.lanes == 4 and "reset_ns" not in hold and clock() < until
                    and now - record["active"] >= o.fault_seconds / 2
                    and f"LAB_SLOT HELD {slot} " in lines[1]):
                    port2 = slot_probe.sibling(record, map0, mappings(d), snap())
                    hold["reset_ns"] = time.monotonic_ns()
                    cmd(f"ss -K sport = :{PORT} dport = :{port2}".split())
"""
        + anchor,
    )
    anchor = '                        record["dropped"] = sum('
    src = replace(
        src,
        anchor,
        """                        cmd(pre + ["iptables", "-C", *rules[0]])
                        require(len([line for line in hits if "DROP" in line]) == 1,
                                "ambiguous original-tuple loss count")
"""
        + anchor,
    )
    anchor = '                    record["cleared"] = clock() - start'
    src = replace(
        src,
        anchor,
        """                    hold["release_ns"] = time.monotonic_ns()
                    gate.unlink()
"""
        + anchor,
    )
    anchor = '        require(not record.get("dropped") == 0, "ineffective block")'
    src = replace(
        src,
        anchor,
        anchor
        + "\n        slot_probe.verify(o, record, proc_logs(d))"
        + "\n        slot_probe.rejoin_times(record, proc_logs(d))",
    )
    return replace(
        src,
        '            if results["parent_reconnected"] or any(results["disconnects"]):',
        '            if results["parent_generations"] != [1, 1] or any(results["disconnects"]):',
    )


def sibling(event, original, current, sockets):
    """Return only the known peer port of the untouched, established sibling."""
    lane = (event["slot"] + 1) % 4
    epoch, port = original[lane]
    if (
        current.get(lane) != (epoch, port)
        or port == event["port"]
        or not 0 < port < 65536
        or port not in sockets
        or any(side[lane][0] != epoch for side in event["slots_before"])
    ):
        raise ValueError("sibling changed before the deliberate turnover")
    event["slot_hold"]["sibling"] = dict(slot=lane, epoch=epoch, port=port)
    return port


def active_generation(pair, slot):
    """Both endpoints sampled positive payload TX and RX on the same generation."""
    a, b = (side[slot] for side in pair)
    if a[0] != b[0] or min(a[1], a[2], b[1], b[2]) <= 0:
        raise ValueError(f"missing reciprocal payload on slot {slot}")
    return a[0]


def verify(o, event, logs):
    """Cross-check the actual hook decisions with the two endpoint snapshots."""
    hold = event["slot_hold"]
    start, end = hold["active_ns"], hold["release_ns"]
    slot, epoch = event["slot"], event["epoch"]
    if (
        slot != o.slot
        or event["dropped"] <= 0
        or end - start < o.fault_seconds * 1e9
        or event.get("replacement", -1) < event["cleared"]
        or any("LAB_SLOT_ERROR" in log for log in logs)
        or "LAB_SLOT " in logs[0]
    ):
        raise ValueError("incomplete or ambiguous slot hold")
    before, during, after = (
        event[key] for key in ("slots_before", "slots_during", "slots_after")
    )
    if active_generation(before, slot) != epoch or any(
        side[slot][0] != epoch for side in during
    ):
        raise ValueError("wrong original generation or early replacement")
    for log in logs:
        if len(re.findall(r"(?m)^BOND_MAP 0 0 ", log)) != 1:
            raise ValueError("missing or replaced parent")
        if len(re.findall(rf"(?m)^BOND_DOWN {slot} {epoch} ", log)) != 1:
            raise ValueError("original slot was not retired on both endpoints")
    attempts = [
        (action, int(lane), int(gen), int(ns))
        for action, lane, gen, ns in re.findall(
            r"(?m)^LAB_SLOT (HELD|DIAL) (\d+) (\d+) (\d+)$", logs[1]
        )
        if int(ns) >= start
    ]
    held = [(gen, ns) for action, lane, gen, ns in attempts if action == "HELD"]
    if (
        len(held) < 2
        or any(
            (action == "HELD") != (lane == slot and ns < end)
            for action, lane, _, ns in attempts
        )
        or any(gen != epoch + i for i, (gen, _) in enumerate(held, 1))
        or any(a[1] >= b[1] for a, b in zip(held, held[1:]))
    ):
        raise ValueError("unproven repeated holds or unrelated slot held")
    recovered = active_generation(after, slot)
    first_released = held[-1][0] + 1
    if recovered != first_released and all(
        re.search(rf"(?m)^BOND_MAP {slot} {first_released} ", log) for log in logs
    ):
        raise ValueError("first released generation mapped then was replaced")
    if recovered != first_released or not any(
        lane == slot and gen == recovered and ns >= end for _, lane, gen, ns in attempts
    ):
        raise ValueError("target did not recover on its first released dial")
    cuts = [
        tuple(map(int, match))
        for match in re.findall(r"(?m)^LAB_CUT (\d+) (\d+) (\d+)$", logs[1])
    ]
    if "LAB_CUT " in logs[0] or len(cuts) != logs[1].count("LAB_CUT "):
        raise ValueError("malformed challenge cut or unexpected endpoint")
    if getattr(o, "cut_at_challenge", False):
        # An attempt started inside the hold may finish after the gate
        # reopens. It must end before the following attempt on this slot.
        released = min(
            ns for _, lane, gen, ns in attempts if lane == slot and gen == recovered
        )
        upper = [t for _, t in held[1:]] + [released]
        if len(cuts) != len(held) or any(
            target != slot or g != gen or not begin <= observed <= limit
            for (target, g, observed), (gen, begin), limit in zip(
                cuts, held, upper, strict=True
            )
        ):
            raise ValueError("missing or mismatched challenge cut")
        hold["challenge_cuts"] = cuts
    elif cuts:
        raise ValueError("unexpected challenge cut")
    hold.update(held=held, recovered_epoch=recovered)
    changed = {slot}
    if o.lanes == 4:
        if "sibling" not in hold or "reset_ns" not in hold:
            raise ValueError("sibling turnover did not run inside the hold")
        sibling_info = hold["sibling"]
        other = sibling_info["slot"]
        changed.add(other)
        reset = hold["reset_ns"]
        generation = active_generation(during, other)
        if (
            other != (slot + 1) % 4
            or not held[0][1] < reset < held[-1][1]
            or active_generation(before, other) != sibling_info["epoch"]
            or generation <= sibling_info["epoch"]
            or active_generation(after, other) != generation
            or not any(
                lane == other and gen == generation and reset <= ns < end
                for _, lane, gen, ns in attempts
            )
            or any(
                f"BOND_DOWN {other} {sibling_info['epoch']} " not in log for log in logs
            )
        ):
            raise ValueError("missing independent sibling turnover during hold")
        sibling_info["recovered_epoch"] = generation
    for lane in set(range(o.lanes)) - changed:
        old = active_generation(before, lane)
        if (
            old != active_generation(during, lane)
            or old != active_generation(after, lane)
            or any(
                b[lane][1] <= a[lane][1] or b[lane][2] <= a[lane][2]
                for a, b in zip(before, during, strict=True)
            )
        ):
            raise ValueError("unrelated lane failed to carry traffic during hold")
    hold["decisions"] = attempts


def scheduler(src):
    """Measure each direction of the *same* socket generation in the private copy."""
    src = replace(
        src,
        "struct Slot {",
        """fn lab_now() -> i128 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec)
}

struct Slot {
    lab_first: Option<u64>,""",
    )
    src = replace(src, "verified: false,", "verified: false, lab_first: None,")
    anchor = "                    slot.verified = true;"
    src = replace(
        src,
        anchor,
        """                    if !slot.verified {
                        eprintln!("LAB_READY {i} {epoch} {}", lab_now());
                    }
"""
        + anchor,
    )
    anchor = "                    self.input.insert(f.seq, f.payload, f.dependency)?;"
    src = replace(
        src,
        anchor,
        """                    let first = slot.lab_first.is_none()
                        && !matches!(f.dependency, Dependency::Control(_))
                        && f.seq >= self.input.next && !self.input.stored.contains_key(&f.seq);
"""
        + anchor
        + """
                    if first {
                        slot.lab_first = Some(f.seq);
                        eprintln!("LAB_FRESH {i} {epoch} {} {}", f.seq, lab_now());
                    }""",
    )
    anchor = "            if state.input.consumed(seq).is_err(){break;}"
    return replace(
        src,
        anchor,
        anchor
        + """
            for (i,slot) in state.slots.iter().enumerate() {
                if let Some(s) = slot && s.lab_first == Some(seq) {
                    eprintln!("LAB_READ {i} {} {seq} {}", s.epoch, lab_now());
                }
            }""",
    )


def rejoin_times(record, logs):
    """The scheduler logs RX and reader completion, not a TUN write."""
    slot = record["slot"]
    hold = record["slot_hold"]
    epoch = hold["recovered_epoch"]
    release = hold["release_ns"]

    def marker(log, label, fields):
        values = re.findall(rf"(?m)^LAB_{label} {slot} {epoch} (.+)$", log)
        if len(values) != 1 or not re.fullmatch(
            r"[0-9]{1,20}" + r"( [0-9]{1,20})" * (fields - 1), values[0]
        ):
            raise ValueError(f"missing or ambiguous replacement {label} evidence")
        return tuple(map(int, values[0].split()))

    observations = {}
    for side, sender, receiver in (("down", 0, 1), ("up", 1, 0)):
        (ready,) = marker(logs[sender], "READY", 1)
        seq, rx = marker(logs[receiver], "FRESH", 2)
        consumed, read = marker(logs[receiver], "READ", 2)
        if seq != consumed or not release <= ready <= rx <= read:
            raise ValueError("replacement identity or clock mismatch")
        observations[side] = dict(
            sequence=seq,
            ready_ns=ready,
            rx_ns=rx,
            consumed_ns=read,
            release_ready_ms=(ready - release) / 1e6,
            ready_rx_ms=(rx - ready) / 1e6,
            ready_consumed_ms=(read - ready) / 1e6,
            release_consumed_ms=(read - release) / 1e6,
        )
    hold["first_record"] = observations


def prepare(destination):
    transforms = {
        BUNDLE / "join.rs": join,
        BUNDLE / "scheduler.rs": scheduler,
        LAB / "run.py": runner,
    }
    generate(destination, transforms, "SLOT-ONLY.patch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    prepare(parser.parse_args().destination)
