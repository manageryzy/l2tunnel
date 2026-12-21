"""Generate the disposable three-endpoint Hub Direct forwarding witness.

Set LAB_FORWARD_CHALLENGE (random 8 bytes as an unsigned big-endian decimal),
LAB_FORWARD_SOURCE and LAB_FORWARD_DEST (distinct inner IPv4 addresses) in
all three lab processes. Both UDP ports are 5112. Only the forward challenge
and u64 marker payload is observed. Keep each process's numeric stderr local.
Never deploy this diagnostic build or use its timing as a throughput baseline.
"""

import argparse
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tls_bundle_lab import device_probe
    from tls_bundle_lab.private_source import BUNDLE, generate, replace
else:
    from . import device_probe
    from .private_source import BUNDLE, generate, replace


def runtime(src):
    return (
        src
        + r"""

// Private forwarding lab. All stages use a forward-only trial challenge and
// the complete 44-byte IP packet, including both checksum fields. The Hub's
// in-process ToPeer path copies the IP header without touching the TTL.
pub(crate) struct LabForward {
    marker: u64,
    challenge: u64,
    hash: [u64; 4],
}

impl LabForward {
    pub(crate) fn frame(record: &[u8]) -> Option<Self> {
        if record.len() != 49 || record[..4] != 45u32.to_be_bytes()
            || record[4] != hub::session_pipeline::TAG_DIRECT_RAW
        {
            return None;
        }
        Self::packet(&record[5..])
    }

    pub(crate) fn packet(packet: &[u8]) -> Option<Self> {
        if packet.len() != 44 || packet[0] != 0x45 || packet[9] != 17
            || packet[2..4] != [0, 44] || packet[6] & 0xbf != 0 || packet[7] != 0
            || packet[20..22] != 5112u16.to_be_bytes()
            || packet[22..24] != 5112u16.to_be_bytes() || packet[24..26] != [0, 24]
        {
            return None;
        }
        type Trial = ([u8; 8], [u8; 4], [u8; 4]);
        static TRIAL: std::sync::OnceLock<Option<Trial>> = std::sync::OnceLock::new();
        let (challenge, src, dst) = TRIAL.get_or_init(|| {
            let id = std::env::var("LAB_FORWARD_CHALLENGE").ok()?.parse::<u64>().ok()?;
            let address = |name| std::env::var(name).ok()?.parse::<std::net::Ipv4Addr>().ok();
            let source = address("LAB_FORWARD_SOURCE")?;
            let target = address("LAB_FORWARD_DEST")?;
            (source != target).then_some((id.to_be_bytes(), source.octets(), target.octets()))
        }).as_ref()?;
        if &packet[12..16] != src || &packet[16..20] != dst || &packet[28..36] != challenge {
            return None;
        }
        let marker = u64::from_be_bytes(packet[36..].try_into().ok()?);
        let digest = ring::digest::digest(&ring::digest::SHA256, packet);
        let mut hash = [0u64; 4];
        for (word, bytes) in hash.iter_mut().zip(digest.as_ref().chunks_exact(8)) {
            *word = u64::from_be_bytes(bytes.try_into().ok()?);
        }
        Some(Self { marker, challenge: u64::from_be_bytes(*challenge), hash })
    }

    pub(crate) fn emit(&self, stage: &str, x: u64, y: u64, z: u64) {
        let [a, b, c, d] = self.hash;
        eprintln!("HF_{stage} {} {} {x} {y} {z} {a} {b} {c} {d}", self.marker, self.challenge);
    }
}

/// Refuse the selected test datagram once. No write takes place on this attempt.
#[doc(hidden)]
pub fn lab_refuse_once(packet: &[u8]) -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    static REFUSED: AtomicBool = AtomicBool::new(false);
    let Some(sample) = LabForward::packet(packet) else { return false; };
    if std::env::var("LAB_FORWARD_REFUSE").ok().and_then(|x| x.parse::<u64>().ok()) != Some(sample.marker)
        || REFUSED.swap(true, Ordering::Relaxed)
    {
        return false;
    }
    sample.emit("REFUSED", 0, 0, 0);
    true
}

pub(crate) fn lab_hub_frame(stage: &str, seq: u64, record: &[u8]) {
    if let Some(item) = LabForward::frame(record) {
        item.emit(stage, seq, 0, 0);
    }
}

/// Private observer shared with the native Hub client attachment.
#[doc(hidden)]
pub fn lab_hub_probe(stage: &str, seq: u64, packet: &[u8]) {
    if let Some(item) = LabForward::packet(packet) {
        item.emit(stage, seq, 0, 0);
    }
}
"""
    )


def scheduler(src):
    # Take the fingerprint before move, publish only on successful dispatch
    # or accepted current-generation arrival. RX includes later duplicates.
    src = replace(
        src,
        "        let repair = kind == Dispatch::Repair;\n",
        """        let repair = kind == Dispatch::Repair;
        let observation = crate::LabForward::frame(&bytes);
""",
    )
    src = replace(
        src,
        "        if len > 0 && s.unflushed == 0 {",
        """        if let Some(item) = observation {
            item.emit(if repair { "REPAIR" } else { "ISSUE" }, seq, i as u64, s.epoch);
        }
        if len > 0 && s.unflushed == 0 {""",
    )
    return replace(
        src,
        "                    self.input.insert(f.seq, f.payload, f.dependency)?;",
        """                    let observation = crate::LabForward::frame(&f.payload);
                    self.input.insert(f.seq, f.payload, f.dependency)?;
                    if let Some(item) = observation {
                        item.emit("RX", f.seq, i as u64, epoch);
                    }""",
    )


def server(src):
    # Observe dequeued, current-generation ingress. A quota refusal, cancelled
    # command or replaced peer can never produce this event.
    return replace(
        src,
        "                                    fabric.settle_client_packet(source, &packet.bytes, lanes.is_current(source), terminal);",
        """                                    let current = lanes.is_current(source);
                                    if current && let Some(item) = crate::LabForward::packet(&packet.bytes) {
                                        item.emit("INGRESS", u64::from(source.peer_id.0), 0, 0);
                                    }
                                    fabric.settle_client_packet(source, &packet.bytes, current, terminal);""",
    )


def fabric(src):
    # Queue admission and device completion remain separate observations.
    return replace(
        src,
        "                            tx.try_send_outcome(packet.to_vec())",
        """                            let observation = crate::LabForward::packet(packet);
                            if let Some(item) = &observation {
                                item.emit("FORWARD_TRY", u64::from(peer_id.0), u64::from(peer.0), 0);
                            }
                            let outcome = tx.try_send_outcome(packet.to_vec());
                            if outcome == PortAdmission::Accepted
                                && let Some(item) = observation
                            {
                                item.emit("FORWARD", u64::from(peer_id.0), u64::from(peer.0), 0);
                            }
                            outcome""",
    )


def attachment(src):
    # Optional synthetic error before, and instead of, one native transmit.
    # A refused call must never count as a successful kernel handoff.
    anchor = '            if trace { l2tunnel_runtime::lab_hub_probe("CLIENT_TRY", 0, packet); }'
    return replace(
        device_probe.attachment(src),
        anchor,
        """            if trace && l2tunnel_runtime::lab_refuse_once(packet) {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
"""
        + anchor,
    )


HUB = BUNDLE.parent / "hub"
TRANSFORMS = {
    BUNDLE.parent / "lib.rs": runtime,
    BUNDLE / "scheduler.rs": scheduler,
    BUNDLE / "records.rs": device_probe.reader,
    HUB / "session_pipeline.rs": device_probe.pipeline,
    HUB / "server.rs": server,
    HUB / "fabric.rs": fabric,
    Path("crates/l2tunnel-client-core/src/hub_config/attachment.rs"): attachment,
}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    generate(parser.parse_args().destination, TRANSFORMS, "forward-trace.patch")
