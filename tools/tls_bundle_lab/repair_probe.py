"""Generate a private Linux trace build for the repair timing audit.

Run the copied lab with stderr redirected to a per-run events file. Only
numeric observations marked by this helper may enter its two audit logs.
"""

import argparse
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tls_bundle_lab.private_source import BUNDLE, LAB, generate, replace
else:
    from .private_source import BUNDLE, LAB, generate, replace

CLOCK = """
pub(super) fn lab_ns() -> i128 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec)
}
"""


def scheduler(src):
    point = "if (1..=2048).contains(&len)"
    src = replace(
        src,
        point,
        "let lab_start = if repair && self.trace { super::wire::lab_ns() } else { 0 };\n"
        + point,
    )
    for anchor, extra in (
        (
            'eprintln!("BOND_ISSUE {seq} {i} {} {context}", key.1);',
            'eprintln!("BOND_REC {seq} {}", r.bytes.len());',
        ),
        (
            'eprintln!("BOND_RX {} {i} {epoch}", f.seq);',
            'eprintln!("LAB_RX {} {i} {epoch} {}", f.seq, super::wire::lab_ns());',
        ),
        (
            'eprintln!("BOND_REPAIR {seq} {i} {}", s.epoch);',
            'eprintln!("LAB_QUEUE {seq} {i} {} {}", s.epoch, lab_start);',
        ),
        (
            "owner.publish(last, std::mem::take(&mut state.out.freed), issued);",
            'if state.trace { eprintln!("LAB_BASE {} {}", state.out.base, super::wire::lab_ns()); }',
        ),
    ):
        src = replace(src, anchor, anchor + "\n" + extra)
    return src


def wire(src):
    anchor = "if stage(&mut batch, serial, echo, &frame).is_err() {"
    return (
        replace(
            src,
            anchor,
            'if !frame.payload.is_empty() { eprintln!("LAB_STAGE {} {} {} {}",frame.seq,self.index,self.epoch,lab_ns()); }\n'
            + anchor,
        )
        + CLOCK
    )


def runner(src):
    src = replace(
        src,
        "    o = a.parse_args()",
        """    o = a.parse_args()
    if o.trace_records or o.lanes == 1 or o.scenario not in ("clean", "loss"):
        a.error("repair tracing requires multi-lane clean or loss without --trace-records")""",
    )
    src = replace(
        src,
        "    if o.trace_records:\n        global trace_logs",
        '    settings["LAB_BOND_RECORD_TRACE"] = "1"\n    if o.trace_records:\n        global trace_logs',
    )
    return replace(
        src,
        "            logs = proc_logs(d)\n            if o.lanes > 1:",
        r"""            logs = proc_logs(d)
            for index, log in enumerate(logs):
                for line in log.splitlines():
                    if re.fullmatch(
                        r"(?:BOND_(?:MAP|ISSUE|REC|REPAIR|RX|CONSUMED)|LAB_(?:STAGE|QUEUE|RX|BASE))(?: [0-9]+)+",
                        line,
                    ):
                        print("TRACE", index, line, file=sys.stderr)
            if o.lanes > 1:""",
    )


def split(directory):
    """Run unprivileged, after the namespace exits. Never copy journals."""
    with (
        (directory / "events").open("rb") as events,
        (directory / "0").open("xb") as server,
        (directory / "1").open("xb") as client,
    ):
        for row in events:
            if not row.startswith(b"TRACE "):
                continue
            event = re.fullmatch(
                rb"TRACE ([01]) ((?:BOND_(?:MAP|ISSUE|REC|REPAIR|RX|CONSUMED)|LAB_(?:STAGE|QUEUE|RX|BASE))(?: [0-9]{1,20}){1,4}\n)",
                row,
            )
            if not event:
                raise ValueError("invalid trace marker")
            (server if event[1] == b"0" else client).write(event[2])


def prepare(destination):
    generate(
        destination,
        {
            BUNDLE / "wire.rs": wire,
            BUNDLE / "scheduler.rs": scheduler,
            LAB / "run.py": runner,
        },
        "REPAIR-ONLY.patch",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--split", action="store_true")
    args = parser.parse_args()
    (split if args.split else prepare)(args.destination)
