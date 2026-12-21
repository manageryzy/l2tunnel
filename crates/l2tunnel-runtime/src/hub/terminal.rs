//! One server-side L3 ledger per authenticated TLS bundle generation.
//! Counts complete decoded packets at the port, not TLS records. A native
//! write and custody by the next peer's port are different terminal events.
//! These local observations never grant wire credit or acknowledge an endpoint.

use super::LaneKey;
use std::{
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

// Stable numeric order in the opt-in BOND_TERMINAL lab line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    IngressPackets,
    IngressBytes,
    InboxFull,
    InboxClosed,
    Stale,
    Cancelled,
    PolicyDrop,
    NativeWritten,
    NativeFull,
    NativeError,
    NativeMissing,
    ForwardAccepted,
    ForwardFull,
    ForwardBytes,
    ForwardClosed,
    ForwardMissing,
}
const OUTCOMES: usize = Outcome::ForwardMissing as usize + 1;

#[derive(Default)]
struct Counts {
    packets: AtomicU64,
    bytes: AtomicU64,
}

impl Counts {
    fn record(&self, bytes: u64) {
        let _ = self
            .packets
            .fetch_update(Relaxed, Relaxed, |v| Some(v.saturating_add(1)));
        let _ = self
            .bytes
            .fetch_update(Relaxed, Relaxed, |v| Some(v.saturating_add(bytes)));
    }

    fn pair(&self) -> (u64, u64) {
        (self.packets.load(Relaxed), self.bytes.load(Relaxed))
    }
}

pub(super) struct Ledger {
    source: LaneKey,
    offered: Counts,
    pending: Counts,
    peak: Counts,
    ended: [Counts; OUTCOMES],
}

impl Ledger {
    pub(super) fn new(source: LaneKey) -> Arc<Self> {
        Arc::new(Self {
            source,
            offered: Counts::default(),
            pending: Counts::default(),
            peak: Counts::default(),
            ended: Default::default(),
        })
    }

    pub(super) fn reject(&self, outcome: Outcome, bytes: u64) {
        self.offered.record(bytes);
        self.ended[outcome as usize].record(bytes);
    }

    // Called only after acquiring the inbox slot and both peer permits.
    // Simultaneous debt is bounded by those existing quotas, not lifetime
    // counters. No separate payload, completion queue or response task.
    pub(super) fn admit(self: &Arc<Self>, bytes: u64) -> Ticket {
        self.offered.record(bytes);
        let n = self.pending.packets.fetch_add(1, Relaxed) + 1;
        let size = self.pending.bytes.fetch_add(bytes, Relaxed) + bytes;
        self.peak.packets.fetch_max(n, Relaxed);
        self.peak.bytes.fetch_max(size, Relaxed);
        Ticket {
            ledger: Some(self.clone()),
            bytes,
        }
    }

    fn report_to(&self, mut out: impl Write) -> std::io::Result<()> {
        write!(
            out,
            "BOND_TERMINAL {} {} {}",
            self.source.peer_id.0, self.source.lane_id.0, self.source.generation
        )?;
        for counts in [&self.offered, &self.pending, &self.peak]
            .into_iter()
            .chain(&self.ended)
        {
            let (packets, bytes) = counts.pair();
            write!(out, " {packets} {bytes}")?;
        }
        writeln!(out)
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        // The closure and all admitted commands have gone away. No racing
        // increments, including when the fabric shuts down before the worker.
        let mut line = Vec::with_capacity(256);
        if self.report_to(&mut line).is_ok() {
            let _ = std::io::stderr().write_all(&line);
        }
    }
}

// Exactly one owner per accepted command. A dropped command (including
// cancellation of a batch already removed from the inbox) never pays success.
pub(crate) struct Ticket {
    ledger: Option<Arc<Ledger>>,
    bytes: u64,
}

impl Ticket {
    pub(super) fn finish(mut self, outcome: Outcome) {
        self.settle(outcome);
    }

    fn settle(&mut self, outcome: Outcome) {
        if let Some(ledger) = self.ledger.take() {
            ledger.ended[outcome as usize].record(self.bytes);
            ledger.pending.packets.fetch_sub(1, Relaxed);
            ledger.pending.bytes.fetch_sub(self.bytes, Relaxed);
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.settle(Outcome::Cancelled);
    }
}

#[cfg(test)]
mod tests;
