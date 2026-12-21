"""Build a test-only Common Swift tail witness in a fresh private source tree.

The overlay joins the test UDP sequence to the admitted native record, packed
source interval and sealed bytes. Only a direct first authenticated acceptance
and a committed device write qualify. See swift_witness.py for the verifier.
"""

import argparse
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from tls_bundle_lab.private_source import generate, replace
else:
    from .private_source import generate, replace


def record_engine(src):
    src = replace(
        src,
        "\n    /// Bound a record-bundle preparation batch across parked sender changes.\n",
        """
    /// Read-only view in the isolated witness build.
    pub fn lab_swift(&self) -> Option<&swift::records::Engine> {
        if let Owner::Swift(owner) = &self.owner {
            Some(owner.engine())
        } else {
            None
        }
    }
    /// Bound a record-bundle preparation batch across parked sender changes.
""",
    )
    return src


def scheduler(src):
    src = replace(
        src,
        "                if state.trace {\n                    let context = History::index(r.order);\n",
        """                if state.trace {
                    if let Some(payload) = r.bytes.get(5..)
                        && let Some(prefix) =
                            r.bytes.get(..4).and_then(|p| <&[u8; 4]>::try_from(p).ok())
                        && u32::from_be_bytes(*prefix) as usize == payload.len() + 1
                    {
                        eprintln!("SW_LINK {seq} {}", crate::lab::digest(payload));
                    }
                    let context = History::index(r.order);
""",
    )
    return src


def runtime(src):
    src = replace(
        src,
        '        Ok(Link::paired(first, second))\n    })\n    .await\n    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "carrier pairing timeout"))?\n}\n',
        """        Ok(Link::paired(first, second))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "carrier pairing timeout"))?
}

mod lab {
    pub fn probe(bytes: &[u8]) -> Option<u64> {
        static COOKIE: std::sync::OnceLock<Option<[u8; 8]>> = std::sync::OnceLock::new();
        let cookie = COOKIE
            .get_or_init(|| {
                std::env::var("LAB_SWIFT_CHALLENGE")
                    .ok()?
                    .parse::<u64>()
                    .ok()
                    .map(u64::to_be_bytes)
            })
            .as_ref()?;
        if bytes.len() != 16 || bytes.get(..8)? != cookie {
            return None;
        }
        Some(u64::from_be_bytes(bytes[8..].try_into().ok()?))
    }
    pub fn digest(bytes: &[u8]) -> String {
        ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}
""",
    )
    return src


def prepare(src):
    src = replace(
        src,
        "                if let Some(runtime) = self.common.as_deref_mut() {\n                    runtime.mux_counters.record_tx(\n",
        """                if let Some(runtime) = self.common.as_deref_mut() {
                    if let engine::ProfileIdentity::Swift(id) = admitted.permit.identity
                        && let Some((c, n, probe, start, end)) =
                            state.engine(epoch)?.lab_swift().and_then(|s| s.lab_packet)
                        && (c, n) == (id.channel.index(), id.record.0)
                        && let Some(index) = crate::lab::probe(&probe)
                    {
                        eprintln!("SW_PACK {c} {n} {index} {start} {end}");
                    }
                    runtime.mux_counters.record_tx(
""",
    )
    src = replace(
        src,
        "        }\n        let credited = (!pending.feedback).then_some((sealed.number.0, sealed.bytes));\n",
        """        }
        if !pending.feedback
            && pending.fragment.is_none()
            && let Some((c, seq, n, start, end)) = self
                .transaction
                .engine(core::Epoch(pending.scope.epoch.0))?
                .lab_swift()
                .and_then(|s| s.lab_source)
            && n == sealed.number.0
        {
            eprintln!("SW_CUT {c} {seq} {n} {start} {end}");
            eprintln!(
                "SW_SEAL {} {n} {}",
                pending.scope.epoch.0,
                crate::lab::digest(&runtime.wire[..sealed.bytes])
            );
        }
        let credited = (!pending.feedback).then_some((sealed.number.0, sealed.bytes));
""",
    )
    return src


def receive(src):
    src = replace(
        src,
        "        };\n        if rolling_data\n",
        """        };
        if accepted.is_ok()
            && opened.authenticated
            && !opened.feedback
            && let Some((c, s, n)) = state
                .engine(epoch)?
                .lab_swift()
                .and_then(|s| s.lab_received)
            && n == opened.number.0
        {
            eprintln!("SW_LEARN {c} {s} {n}");
            eprintln!("SW_ACCEPT {} {n}", epoch.0);
        }
        if rolling_data
""",
    )
    return src


def common_native(src):
    src = replace(
        src,
        "        self.native_retry_at = 0;\n        let result = if captured {\n",
        """        self.native_retry_at = 0;
        let marker = if !captured
            && packet.bytes().len() == 44
            && packet.bytes()[0] == 0x45
            && packet.bytes()[9] == 17
            && packet.bytes()[2..4] == [0, 44]
            && packet.bytes()[24..26] == [0, 24]
        {
            crate::lab::probe(&packet.bytes()[28..])
        } else {
            None
        };
        if let Some(q) = marker
            && let engine::ProfileIdentity::Swift(id) = metadata.identity
        {
            eprintln!(
                "SW_ATTEMPT {} {} {} {q}",
                epoch.0,
                id.channel.index(),
                id.record.0
            );
        }
        let result = if captured {
""",
    )
    src = replace(
        src,
        "            committed?;\n            let visits = self.transaction.engine(epoch)?.native_scan_visits();\n",
        """            committed?;
            if let Some(q) = marker
                && let engine::ProfileIdentity::Swift(id) = metadata.identity
            {
                eprintln!(
                    "SW_WRITE {} {} {} {q}",
                    epoch.0,
                    id.channel.index(),
                    id.record.0
                );
            }
            let visits = self.transaction.engine(epoch)?.native_scan_visits();
""",
    )
    return src


def receiver(src):
    src = replace(
        src,
        "impl Receiver {\n    /// Allocate bounded state.\n",
        """impl Receiver {
    pub(crate) fn lab_sequence(&self, body: &[u8]) -> Option<u64> {
        if body.first() != Some(&KIND_SOURCE) {
            return None;
        }
        expand(self.base, read_u32(body.get(1..)?)?)
    }
    /// Allocate bounded state.
""",
    )
    return src


def records(src):
    src = replace(
        src,
        "pub struct Engine {\n    send: Config,\n",
        """pub struct Engine {
    /// Last accepted UDP probe candidate and its packed stream interval.
    pub lab_packet: Option<(usize, u64, [u8; 16], u64, u64)>,
    /// Newly cut source, including the full 64-bit sequence.
    pub lab_source: Option<(usize, u64, u64, u64, u64)>,
    /// Most recent direct first acceptance. No parity solve or late duplicate.
    pub lab_received: Option<(usize, u64, u64)>,
    send: Config,
""",
    )
    src = replace(
        src,
        "            next_output: 0,\n            pending_output: None,\n",
        """            next_output: 0,
            lab_packet: None,
            lab_source: None,
            lab_received: None,
            pending_output: None,
""",
    )
    src = replace(
        src,
        "        }\n        self.admitted[channel] = admitted;\n",
        """        }
        self.lab_packet = (|| {
            if packet.len() != 44
                || packet[0] != 0x45
                || packet[9] != 17
                || packet[2..4] != [0, 44]
                || packet[24..26] != [0, 24]
            {
                return None;
            }
            let sender = &self.senders[channel];
            let end = sender
                .stats()
                .packed_bytes
                .checked_add(sender.queued() as u64)?;
            let start = end.checked_sub((crate::FRAME_PREFIX + self.record.len()) as u64)?;
            Some((
                channel,
                identity.record.0,
                packet[28..].try_into().ok()?,
                start,
                end,
            ))
        })();
        self.admitted[channel] = admitted;
""",
    )
    src = replace(
        src,
        "            if let Some(data) = self.senders[channel].prepare_kind(now, number.0, &mut self.body)? {\n                self.body[0] = tagged(self.body[0], channel);\n",
        """            if let Some(data) = self.senders[channel].prepare_kind(now, number.0, &mut self.body)? {
                self.lab_source = (|| {
                    let crate::sender::PreparedData::Source {
                        sequence,
                        first: true,
                        ..
                    } = data
                    else {
                        return None;
                    };
                    let end = self.senders[channel].stats().packed_bytes;
                    let start =
                        end.checked_sub(self.body.len().checked_sub(crate::SOURCE_HEADER)? as u64)?;
                    Some((channel, sequence, number.0, start, end))
                })();
                self.body[0] = tagged(self.body[0], channel);
""",
    )
    src = replace(
        src,
        "            self.ready |= 1 << channel;\n            return self.receivers[channel]\n                .on_datagram(number.0, body)\n                .map_err(Error::Codec);\n        }\n",
        """            self.ready |= 1 << channel;
            let r = &mut self.receivers[channel];
            let before = r.stats().sources;
            let seq = r.lab_sequence(body);
            r.on_datagram(number.0, body).map_err(Error::Codec)?;
            self.lab_received = seq
                .filter(|_| r.stats().sources > before)
                .map(|n| (channel, n, number.0));
            return Ok(());
        }
""",
    )
    return src


TRANSFORMS = {
    "crates/l2tunnel/src/record_engine.rs": record_engine,
    "crates/l2tunnel-runtime/src/bundle/scheduler.rs": scheduler,
    "crates/l2tunnel-runtime/src/lib.rs": runtime,
    "crates/l2tunnel-runtime/src/secure_udp/transport/common_io/prepare.rs": prepare,
    "crates/l2tunnel-runtime/src/secure_udp/transport/common_io/receive.rs": receive,
    "crates/l2tunnel-runtime/src/secure_udp/transport/common_native.rs": common_native,
    "crates/l2tunnel-swift/src/receiver.rs": receiver,
    "crates/l2tunnel-swift/src/records.rs": records,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    generate(args.destination, TRANSFORMS, "swift-trace.patch")


if __name__ == "__main__":
    main()
