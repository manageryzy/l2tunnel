//! One local TX bucket per authenticated TLS parent. Units are encoded
//! bundle bytes at the TLS plaintext boundary, including pulse-only writes.
//! Never reuse logical data credit or infer packet/IP sizes from TLS writes.
use super::{CHUNK, invalid, wire::HEADER};
use std::{
    io,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::time::Instant;

// One byte in bit-nanoseconds. Keep fractional credit across short polls.
const SCALE: u128 = 8_000_000_000;
const PULSE: u64 = 1024;
pub(super) const CONTROL: u64 = 2048;
const SLOTS: usize = 4;

fn parse(raw: Option<&str>) -> io::Result<Option<u64>> {
    let Some(raw) = raw else { return Ok(None) };
    if raw.bytes().all(|b| b.is_ascii_digit())
        && let Ok(value @ 1_000_000..=10_000_000_000) = raw.parse::<u64>()
    {
        return Ok(Some(value));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "LAB_BUNDLE_TX_BPS must be an integer in 1000000..=10000000000",
    ))
}

pub(super) fn configured() -> io::Result<Option<Limit>> {
    let raw = std::env::var_os("LAB_BUNDLE_TX_BPS");
    let text = raw
        .as_ref()
        .map(|s| {
            s.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "non-ASCII LAB_BUNDLE_TX_BPS")
            })
        })
        .transpose()?;
    Ok(parse(text)?.map(Limit::new))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    Data,
    Repair,
    ControlRepair,
    Control,
    Pulse,
}

#[derive(Default, Clone, Copy)]
pub(super) struct Snapshot {
    pub bps: u64,
    pub burst: u64,
    pub elapsed_us: u64,
    pub pending: u64,
    pub paid: u64,
    pub uncertain: u64,
    pub data: u64,
    pub repair: u64,
    pub control: u64,
    pub pulse: u64,
    pub throttled: u64,
    pub released: u64,
    pub peak: u64,
}

impl Snapshot {
    pub(super) fn report(self) {
        eprintln!(
            "BOND_BUDGET {} {} {} {} {} {} {} {} {} {} {} {} {}",
            self.bps,
            self.burst,
            self.elapsed_us,
            self.pending,
            self.paid,
            self.uncertain,
            self.data,
            self.repair,
            self.control,
            self.pulse,
            self.throttled,
            self.released,
            self.peak
        );
    }
}

// A pending heartbeat must not keep a full-size repair from fitting
// on the only survivor. Only the portion of controls above their own
// allowance competes with that socket's bulk share.
#[derive(Default, Clone, Copy)]
struct Held {
    pulse: u64,
    control: u64,
    bulk: u64,
}
impl Held {
    fn counter(&mut self, class: Class) -> &mut u64 {
        match class {
            Class::Pulse => &mut self.pulse,
            Class::Control | Class::ControlRepair => &mut self.control,
            Class::Data | Class::Repair => &mut self.bulk,
        }
    }
    fn protected(self, class: Class) -> u64 {
        match class {
            Class::Pulse => 0,
            Class::Control | Class::ControlRepair => PULSE - self.pulse,
            Class::Data | Class::Repair => {
                PULSE - self.pulse + CONTROL.saturating_sub(self.control)
            }
        }
    }
}
struct Ledger {
    start: Instant,
    updated: Instant,
    credit: u128,
    per_slot: u64,
    held: [Held; SLOTS],
    stats: Snapshot,
}
impl Ledger {
    // Credit includes every outstanding reservation. Even after a long
    // stall, a release cannot create extra credit above one shared burst.
    fn refill(&mut self, now: Instant) {
        if now > self.updated {
            let gain = (now - self.updated)
                .as_nanos()
                .saturating_mul(self.stats.bps.into());
            self.credit = self
                .credit
                .saturating_add(gain)
                .min(u128::from(self.stats.burst) * SCALE);
            self.updated = now;
        }
    }

    fn room(&self, slot: usize, class: Class, cost: u64) -> bool {
        self.held.get(slot).is_some_and(|entry| {
            let mut h = *entry;
            *h.counter(class) += cost;
            h.pulse <= PULSE && h.bulk + h.control.saturating_sub(CONTROL) <= self.per_slot
        })
    }
}

#[derive(Clone)]
pub(super) struct Limit(Arc<Mutex<Ledger>>);

impl Limit {
    pub(super) fn new(bps: u64) -> Self {
        // Two maintenance ticks of credit, at least two maximum records.
        // A single blocked slot can hold at most one tick of bulk credit.
        // Use the same burst and control allowance at either width.
        let share = (bps / 8 / 250).max((CHUNK + HEADER) as u64);
        let burst = share * 2 + (PULSE + CONTROL) * SLOTS as u64;
        let now = Instant::now();
        Self(Arc::new(Mutex::new(Ledger {
            start: now,
            updated: now,
            credit: u128::from(burst) * SCALE,
            per_slot: share,
            held: [Held::default(); SLOTS],
            stats: Snapshot {
                bps,
                burst,
                ..Snapshot::default()
            },
        })))
    }
    fn lock(&self) -> MutexGuard<'_, Ledger> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub(super) fn snapshot(&self) -> Snapshot {
        let l = self.lock();
        Snapshot {
            elapsed_us: Instant::now()
                .duration_since(l.start)
                .as_micros()
                .min(u64::MAX.into()) as u64,
            ..l.stats
        }
    }
    pub(super) fn available_slots(&self, payload: usize, class: Class) -> [bool; SLOTS] {
        let l = self.lock();
        std::array::from_fn(|i| l.room(i, class, (payload + HEADER) as u64))
    }
    pub(super) fn reserve(
        &self,
        slot: usize,
        payload: usize,
        class: Class,
        now: Instant,
    ) -> Option<Ticket> {
        if payload > CHUNK || (payload == 0) != (class == Class::Pulse) {
            return None;
        }
        let cost = (payload + HEADER) as u64;
        let mut l = self.lock();
        l.refill(now);
        let protected: u64 = l.held.iter().map(|h| h.protected(class)).sum();
        let needed = l.stats.pending + cost + protected;
        if !l.room(slot, class, cost) || u128::from(needed) * SCALE > l.credit {
            l.stats.throttled = l.stats.throttled.saturating_add(1);
            return None;
        }
        *l.held[slot].counter(class) += cost;
        l.stats.pending += cost;
        l.stats.peak = l.stats.peak.max(l.stats.pending);
        Some(Ticket {
            limit: self.clone(),
            slot: slot as u8,
            class,
            held: cost as u16,
        })
    }
}

// Only the scheduler can mint this linear capability. Queued frames, the
// writer batch and its drop path transfer ownership without a callback
// into a possibly replaced generation. A failed enqueue simply drops it.
pub(super) struct Ticket {
    limit: Limit,
    slot: u8,
    class: Class,
    held: u16,
}
const _: () = assert!(CHUNK + HEADER <= u16::MAX as usize);

impl Ticket {
    fn settle(&mut self, amount: usize, flushed: bool) {
        if self.held == 0 {
            return;
        }
        let mut l = self.limit.lock();
        l.refill(Instant::now());
        let held = u64::from(std::mem::take(&mut self.held));
        let cost = amount as u64;
        *l.held[usize::from(self.slot)].counter(self.class) -= held;
        l.credit -= u128::from(cost) * SCALE;
        let s = &mut l.stats;
        s.pending -= held;
        s.released = s.released.saturating_add(held - cost);
        if flushed {
            let bucket = match self.class {
                Class::Data => &mut s.data,
                Class::Repair | Class::ControlRepair => &mut s.repair,
                Class::Control => &mut s.control,
                Class::Pulse => &mut s.pulse,
            };
            *bucket = bucket.saturating_add(cost);
            s.paid = s.paid.saturating_add(cost);
        } else {
            s.uncertain = s.uncertain.saturating_add(cost);
        }
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        self.settle(0, false);
    }
}

#[derive(Default)]
pub(super) struct Batch {
    frames: Vec<(Ticket, usize)>,
    accepted: usize,
}

impl Batch {
    pub(super) fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
    pub(super) fn push(&mut self, ticket: Ticket, len: usize) -> io::Result<()> {
        let held = usize::from(ticket.held);
        if len > held || len <= held - HEADER {
            return Err(invalid());
        }
        self.frames.push((ticket, len));
        Ok(())
    }
    pub(super) fn accepted(&mut self, n: usize) {
        self.accepted = self.accepted.saturating_add(n);
    }
    pub(super) fn finish(&mut self) {
        for (mut t, len) in self.frames.drain(..) {
            t.settle(len, true);
        }
        self.accepted = 0;
    }
}
impl Drop for Batch {
    fn drop(&mut self) {
        // A prefix accepted by TLS without a successful flush is not a
        // record receipt. Do not return its credit on error or cancellation.
        for (t, len) in &mut self.frames {
            let cost = (*len).min(self.accepted);
            self.accepted -= cost;
            t.settle(cost, false);
        }
    }
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
