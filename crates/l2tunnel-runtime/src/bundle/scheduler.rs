//! One owner for all physical slots of a full-duplex TLS transport.
//! Sequence numbers are never reused within this authenticated parent.
//! A late task can neither tear down a replacement nor mutate its receipts.
use super::{
    BYTES, CHUNK, Delivery, Dependency, Order, Owner, RETAIN, Submission, WINDOW,
    budget::Class,
    delivery::Inbox,
    invalid,
    monitor::Publisher,
    records::{CHANNELS, TRACKS},
    wire::{Dispatch, Event, Frame},
};
use std::{collections::VecDeque, io, sync::Arc, time::Duration};
use tokio::{
    sync::mpsc,
    time::{Instant, MissedTickBehavior},
};

// Four maintenance ticks without even one completed local write.
// This clock is independent of the route RTT and remote echo progress.
const WRITE_STALL: Duration = Duration::from_millis(16);
// Bulk writes can legitimately wait for kernel send space on a full
// bottleneck. Applying the short deadline to a large outstanding batch
// amplifies queue pressure through needless copies on the other slots.
const BULK_STALL: Duration = Duration::from_millis(80);
const SHORT_BACKLOG: usize = 4096;
const HEARTBEAT: Duration = Duration::from_millis(55);
const SUSPECT: Duration = Duration::from_millis(240);
// A healthy TCP socket can deliver a large batch behind its sibling. Only
// speculate when the original path has also stopped echoing fresh serials.
const SILENT: Duration = Duration::from_millis(105);
const GAP: Duration = Duration::from_millis(20);
const RETRY: Duration = Duration::from_millis(200);
type Key = (usize, u64);

// A denied repair needs either a queue seat or this socket's bulk
// credit. Keep the claim on the generation, never on a future occupant.
#[derive(Clone, Copy)]
enum Hold {
    None,
    Vacancy,
    Share,
}

struct Slot {
    hold: Hold,
    epoch: u64,
    send: mpsc::Sender<Frame>,
    writer: Option<super::drive::Assist<&'static str>>,
    last_rx: Instant,
    verified: bool,
    retired: bool,
    suspect: bool,
    last_tx: Instant,
    blocked_until: Instant,
    unflushed: usize,
    // First outstanding submission or last actual payload flush.
    write_progress: Instant,
    tx: u64,
    rx: u64,
    repairs: u64,
}
impl Slot {
    fn permits(&self, control: bool) -> bool {
        match self.hold {
            Hold::None => true,
            Hold::Vacancy => self.send.capacity() > 1,
            Hold::Share => control,
        }
    }
    fn write_stalled(&self, now: Instant) -> bool {
        let limit = if self.unflushed > SHORT_BACKLOG {
            BULK_STALL
        } else {
            WRITE_STALL
        };
        self.unflushed != 0 && now.duration_since(self.write_progress) >= limit
    }
    fn ready(&self, now: Instant) -> bool {
        self.eligible(now) && self.send.capacity() > 0
    }
    fn eligible(&self, now: Instant) -> bool {
        // The original parent has just completed the authenticated preface.
        // Every additional socket must echo one pulse before carrying data.
        (self.epoch == 0 || self.verified)
            && !self.retired
            && !self.write_stalled(now)
            && now >= self.blocked_until
            && now.duration_since(self.last_rx) < SUSPECT
            && !self.send.is_closed()
    }
}
struct Pending {
    hub_bulk: bool,
    dependency: Dependency,
    track: usize,
    bytes: Arc<[u8]>,
    route: Key,
    born: Instant,
    sent: Instant,
    flushed: bool,
    received: bool,
}
#[derive(Default)]
struct Window {
    base: u64,
    paid: u64,
    peer: u64,
    cursor: [u64; TRACKS],
    flushed: [u64; TRACKS],
    freed: (usize, usize),
    tx: VecDeque<Pending>,
    bytes: usize,
    peak_count: usize,
    peak_bytes: usize,
}
impl Window {
    fn end(&self) -> u64 {
        self.base + self.tx.len() as u64
    }
    fn store(&mut self, item: Submission, route: Key, now: Instant, dependency: Dependency) {
        self.bytes += item.bytes.len();
        self.tx.push_back(Pending {
            hub_bulk: item.hub_bulk(),
            dependency,
            track: item.track,
            bytes: item.bytes,
            route,
            born: now,
            sent: now,
            flushed: false,
            received: false,
        });
        self.peak_count = self.peak_count.max(self.tx.len());
        self.peak_bytes = self.peak_bytes.max(self.bytes);
    }
    fn acknowledge(&mut self, ack: u64, mut bits: u64) -> io::Result<()> {
        if ack > self.end() {
            return Err(invalid());
        }
        if ack < self.base {
            return Ok(());
        }
        if bits != 0 && u64::from(64 - bits.leading_zeros()) > self.end() - ack {
            return Err(invalid());
        }
        self.peer = self.peer.max(ack);
        while bits != 0 {
            let pos = (ack - self.base) as usize + bits.trailing_zeros() as usize;
            self.tx[pos].received = true;
            bits &= bits - 1;
        }
        self.retire();
        Ok(())
    }
    fn retire(&mut self) {
        while self.base < self.paid.min(self.peer) {
            if let Some(item) = self.tx.pop_front() {
                self.bytes -= item.bytes.len();
                self.freed.0 += 1;
                self.freed.1 += item.bytes.len();
            }
            self.base += 1;
        }
    }
    fn flushed(&mut self, seq: u64) -> io::Result<()> {
        if seq < self.base {
            return Ok(());
        }
        if seq >= self.end() {
            return Err(invalid());
        }
        self.tx[(seq - self.base) as usize].flushed = true;
        // Each Common writer can flush independently. Hub has
        // one physical writer frontier. Neither can retire a missing byte.
        while self
            .tx
            .get((self.paid - self.base) as usize)
            .is_some_and(|r| r.flushed)
        {
            self.paid += 1;
        }
        for track in 0..TRACKS {
            while let Some(r) = self.tx.get((self.cursor[track] - self.base) as usize) {
                if r.dependency == Dependency::Fence && self.cursor[track] >= self.paid {
                    break;
                }
                if r.track == track {
                    if !r.flushed {
                        break;
                    }
                    self.flushed[track] = self.flushed[track]
                        .checked_add(r.bytes.len() as u64)
                        .ok_or_else(invalid)?;
                }
                self.cursor[track] += 1;
            }
        }
        self.retire();
        Ok(())
    }
}
// Each context is chained to its own predecessor and, transitively, the
// most recent global fence. The distance is bounded by the source window.
// Context IDs are local to the sending application and never cross the wire.
struct History {
    last: Box<[Option<u64>]>,
    fence: Option<u64>,
    user_barrier: Option<u64>,
    users: u64,
}
impl History {
    fn new() -> Self {
        Self {
            last: vec![None; CHANNELS + 4].into_boxed_slice(),
            fence: None,
            user_barrier: None,
            users: 0,
        }
    }
    fn index(order: Order) -> usize {
        match order {
            Order::Control => CHANNELS,
            Order::Fence => CHANNELS + 1,
            Order::UserBarrier => CHANNELS + 2,
            Order::Feedback => CHANNELS + 3,
            Order::Data(i) => usize::from(i),
        }
    }
    fn dependency(&self, order: Order, base: u64, seq: u64) -> Dependency {
        let pred = match order {
            Order::Fence => return Dependency::Fence,
            Order::UserBarrier => return Dependency::Users(self.users),
            Order::Control => self.last[CHANNELS],
            Order::Data(_) | Order::Feedback => {
                self.last[Self::index(order)].max(self.user_barrier)
            }
        };
        let delta = match pred.max(self.fence) {
            Some(n) if n >= base => (seq - n) as u16,
            _ => 0,
        };
        if order == Order::Control {
            Dependency::Control(delta)
        } else {
            Dependency::After(delta)
        }
    }
    fn issued(&mut self, order: Order, seq: u64) {
        // One count per original, never per repair. The sequence limit is
        // checked before issuance, so this prefix count cannot overflow.
        self.users += u64::from(order != Order::Control);
        match order {
            Order::Fence => self.fence = Some(seq),
            Order::UserBarrier => self.user_barrier = Some(seq),
            _ => self.last[Self::index(order)] = Some(seq),
        }
    }
}
// Per-parent, per-direction payload byte counters. The first five
// reasons are disjoint. The last three describe overlapping subsets.
#[derive(Default)]
struct RepairBytes {
    retired: u64,
    writer: u64,
    silence: u64,
    hole: u64,
    retry: u64,
    beyond_mask: u64,
    unflushed: u64,
    young: u64,
}

impl RepairBytes {
    fn report(&self) {
        eprintln!(
            "BOND_COPIES {} {} {} {} {} {} {} {}",
            self.retired,
            self.writer,
            self.silence,
            self.hole,
            self.retry,
            self.beyond_mask,
            self.unflushed,
            self.young,
        );
    }
}

struct State {
    publisher: Publisher,
    copies: RepairBytes,
    repair_waiting: bool,
    // Only a shared bucket shortage can stop bulk on every slot.
    credit_waiting: bool,
    history: History,
    slots: Vec<Option<Slot>>,
    cursor: usize,
    out: Window,
    input: Inbox,
    stalled: Option<Instant>,
    was_live: bool,
    metrics: bool,
    trace: bool,
    gap: Option<(u64, Instant)>,
}
impl State {
    fn new(publisher: Publisher) -> Self {
        let n = publisher.0.width();
        Self {
            publisher,
            copies: RepairBytes::default(),
            repair_waiting: false,
            credit_waiting: false,
            history: History::new(),
            slots: (0..n).map(|_| None).collect(),
            cursor: 0,
            out: Window::default(),
            input: Inbox::default(),
            stalled: None,
            was_live: false,
            metrics: std::env::var_os("LAB_BOND_METRICS").as_deref()
                == Some(std::ffi::OsStr::new("1")),
            trace: std::env::var_os("LAB_BOND_METRICS").as_deref()
                == Some(std::ffi::OsStr::new("1"))
                && std::env::var_os("LAB_BOND_RECORD_TRACE").as_deref()
                    == Some(std::ffi::OsStr::new("1")),
            gap: None,
        }
    }
    fn choose(&self, now: Instant, avoid: Option<Key>) -> Option<usize> {
        self.choose_among(now, avoid, [true; 4])
    }
    fn choose_among(&self, now: Instant, avoid: Option<Key>, allowed: [bool; 4]) -> Option<usize> {
        (0..self.slots.len())
            .map(|i| (i + self.cursor) % self.slots.len())
            .filter_map(|i| {
                let s = self.slots[i].as_ref()?;
                // Keep round-robin for small differences, but avoid a
                // stalled ACK path or a writer with a growing byte backlog.
                (allowed[i] && s.ready(now) && Some((i, s.epoch)) != avoid).then_some((
                    i,
                    (
                        now.duration_since(s.last_rx) >= SILENT,
                        s.unflushed / (CHUNK / 2),
                    ),
                ))
            })
            .min_by_key(|&(_, score)| score)
            .map(|(i, _)| i)
    }
    fn dispatch(
        &mut self,
        i: usize,
        seq: u64,
        bytes: Arc<[u8]>,
        now: Instant,
        kind: Dispatch,
        dependency: Dependency,
    ) -> Option<Key> {
        let len = bytes.len() as u64;
        let repair = kind == Dispatch::Repair;
        let control = matches!(dependency, Dependency::Control(_));
        let avoid = || {
            if !repair {
                return None;
            }
            self.out
                .tx
                .get(usize::try_from(seq.checked_sub(self.out.base)?).ok()?)
                .map(|p| p.route)
        };
        let permitted = |slot: usize| {
            self.slots
                .get(slot)
                .and_then(Option::as_ref)
                .is_some_and(|s| s.permits(control))
        };
        let mut i = i;
        if self.repair_waiting && len != 0 {
            if !control && self.credit_waiting {
                return None;
            }
            if !permitted(i) {
                i = self.choose_among(now, avoid(), std::array::from_fn(permitted))?;
            }
        }
        let ticket = if let Some(limit) = &self.publisher.0.limit {
            let class = if len == 0 {
                Class::Pulse
            } else if repair && control {
                Class::ControlRepair
            } else if repair {
                Class::Repair
            } else if control {
                Class::Control
            } else {
                Class::Data
            };
            // The common case needs one ledger lock. Only a socket share
            // denial can benefit from trying another route in this tick.
            let mut candidate = limit.reserve(i, bytes.len(), class, now);
            if candidate.is_none() && class != Class::Pulse {
                let allowed = limit.available_slots(bytes.len(), class);
                if !allowed[i] {
                    let mask = std::array::from_fn(|k| allowed[k] && permitted(k));
                    let Some(alternative) = self.choose_among(now, avoid(), mask) else {
                        if repair {
                            self.repair_waiting = true;
                            self.slots[i].as_mut()?.hold = Hold::Share;
                        }
                        return None;
                    };
                    i = alternative;
                    candidate = limit.reserve(i, bytes.len(), class, now);
                }
                if repair && candidate.is_none() {
                    self.repair_waiting = true;
                    self.credit_waiting = true;
                }
            }
            Some(candidate?)
        } else {
            None
        };
        let s = self.slots[i].as_mut()?;
        let frame = Frame {
            ticket,
            dispatch: kind,
            dependency,
            seq,
            ack: self.input.next,
            bits: self.input.mask(),
            payload: bytes,
        };
        if (1..=2048).contains(&len)
            && let Some(writer) = &s.writer
        {
            writer.publish(|| s.send.try_send(frame)).ok()?;
        } else {
            s.send.try_send(frame).ok()?;
        }
        if len > 0 && s.unflushed == 0 {
            s.write_progress = now;
        }
        s.unflushed += len as usize;
        s.tx = s.tx.saturating_add(len);
        s.last_tx = now;
        if repair {
            s.repairs = s.repairs.saturating_add(1);
            if self.trace {
                eprintln!("BOND_REPAIR {seq} {i} {}", s.epoch);
            }
        }
        let key = (i, s.epoch);
        if len > 0 {
            self.cursor = (i + 1) % self.slots.len();
        }
        self.input.dirty = false;
        Some(key)
    }
    fn event(&mut self, e: Event, now: Instant) -> io::Result<()> {
        match e {
            Event::Up(i, epoch, send, writer, addresses) => {
                if self.slots[i].as_ref().is_none_or(|old| epoch > old.epoch) {
                    self.publisher.install(i, epoch, addresses);
                    self.slots[i] = Some(Slot {
                        hold: Hold::None,
                        epoch,
                        send,
                        writer,
                        last_rx: now,
                        verified: false,
                        retired: false,
                        suspect: false,
                        last_tx: now - HEARTBEAT,
                        blocked_until: now,
                        unflushed: 0,
                        write_progress: now,
                        tx: 0,
                        rx: 0,
                        repairs: 0,
                    });
                }
            }
            Event::Down(i, epoch) => {
                if let Some(s) = self.slots[i].as_mut().filter(|s| s.epoch == epoch) {
                    s.retired = true;
                    self.publisher.install(i, epoch, None);
                }
            }
            Event::Flushed(i, epoch, seq, bytes) => {
                if let Some(s) = self.slots[i].as_mut().filter(|s| s.epoch == epoch) {
                    s.unflushed = s.unflushed.saturating_sub(bytes);
                    s.write_progress = now;
                    self.out.flushed(seq)?;
                }
            }
            Event::Received(i, epoch, f, advanced) => {
                let Some(slot) = self.slots[i].as_mut().filter(|s| s.epoch == epoch) else {
                    return Ok(());
                };
                self.out.acknowledge(f.ack, f.bits)?;
                if self.gap.is_some_and(|(a, _)| a < self.out.peer) {
                    self.gap = None
                }
                if f.bits > 1 && f.ack == self.out.peer && f.bits & 1 == 0 {
                    self.gap.get_or_insert((f.ack, now));
                }
                if advanced {
                    slot.last_rx = now;
                    slot.verified = true;
                }
                if !f.payload.is_empty() {
                    slot.rx = slot.rx.saturating_add(f.payload.len() as u64);
                    self.input.insert(f.seq, f.payload, f.dependency)?;
                    if self.trace {
                        eprintln!("BOND_RX {} {i} {epoch}", f.seq);
                    }
                }
            }
        }
        Ok(())
    }
    fn pulses(&mut self, now: Instant) {
        if self.input.dirty
            && let Some(i) = self.choose(now, None)
        {
            self.dispatch(
                i,
                0,
                Arc::from([]),
                now,
                Dispatch::Immediate,
                Dependency::Fence,
            );
        }
        // A pulse can probe an excluded path but does not discharge an ACK
        // owed on an available path.
        let owed = self.input.dirty;
        for i in 0..self.slots.len() {
            if self.slots[i]
                .as_ref()
                .is_some_and(|s| !s.retired && now.duration_since(s.last_tx) >= HEARTBEAT)
            {
                self.dispatch(
                    i,
                    0,
                    Arc::from([]),
                    now,
                    Dispatch::Immediate,
                    Dependency::Fence,
                );
            }
        }
        self.input.dirty = owed;
    }
    fn maintain(&mut self, now: Instant) -> io::Result<()> {
        // Slot registration is not evidence of forward progress. Even repeated
        // successful joins cannot extend the lifetime of the oldest unpaid byte.
        if self
            .out
            .tx
            .front()
            .is_some_and(|p| now.duration_since(p.born) >= RETAIN)
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        for (i, s) in self.slots.iter_mut().enumerate() {
            if let Some(s) = s {
                s.hold = Hold::None;
                let excluded = s.retired
                    || s.send.is_closed()
                    || s.write_stalled(now)
                    || now.duration_since(s.last_rx) >= SUSPECT
                    || now < s.blocked_until;
                if excluded && !s.suspect && self.metrics {
                    eprintln!("BOND_SUSPECT {i} {}", s.epoch);
                }
                if excluded != s.suspect {
                    self.publisher.suspect(i, excluded);
                    s.suspect = excluded;
                }
            }
        }
        let defer_pulse = self.repair_waiting;
        if !defer_pulse {
            self.pulses(now);
        }
        let live = self.slots.iter().flatten().any(|s| {
            s.verified
                && !s.retired
                && !s.send.is_closed()
                && now.duration_since(s.last_rx) < SUSPECT
        });
        // Arm before the first live tick, including during the outage.
        // Never treat initial connection setup as a backlog to replay.
        let prolonged = self.was_live
            && self
                .stalled
                .is_some_and(|start| now.duration_since(start) >= super::STALE);
        self.input.recovery_tick(now, prolonged);
        if live {
            self.was_live = true;
            self.stalled = None
        } else if now.duration_since(*self.stalled.get_or_insert(now)) >= RETAIN {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // Recompute on every maintenance pass, including after a late ACK.
        // Let the oldest denied repair accumulate enough credit for a full
        // record before fresh data can spend the next refill.
        self.repair_waiting = false;
        self.credit_waiting = false;
        let mut allowance = 32;
        // Silence while an ACK is held behind a gap says nothing about
        // later, out-of-bitmap chunks on a healthy lane. Timer repair
        // targets the oldest gap, including a quiet tail. Only real loss
        // of slot progress or its retirement moves unrelated records.
        for j in 0..self.out.tx.len() {
            let seq = self.out.base + j as u64;
            let p = &self.out.tx[j];
            if self.credit_waiting && !matches!(p.dependency, Dependency::Control(_)) {
                continue;
            }
            if (seq < self.out.peer || p.received) && p.flushed {
                continue;
            }
            let route = p.route;
            let age = now.duration_since(p.sent);
            // A TLS batch can deliver a prefix and then stall before
            // flush. Its peer ACK cannot settle local physical debt.
            // Move only unpaid records on a stalled writer. Previously
            // flushed traffic still follows the network loss policy.
            let slot = self.slots[route.0].as_ref().filter(|s| s.epoch == route.1);
            let retired = slot.is_none_or(|s| s.retired || s.send.is_closed());
            let down = retired || slot.is_some_and(|s| now.duration_since(s.last_rx) >= SUSPECT);
            let stranded = !p.flushed && slot.is_some_and(|s| s.write_stalled(now));
            if !down && !stranded && slot.is_some_and(|s| now.duration_since(s.last_rx) < SILENT) {
                continue;
            }
            let hole = self
                .gap
                .is_some_and(|(n, t)| n == seq && now.duration_since(t) >= GAP && p.sent <= t);
            if !down && !stranded && !hole && (age < RETRY || seq != self.out.base) {
                continue;
            }
            // An echo can be delayed behind TCP recovery on the return
            // path. After excluding that lane, first fill holes the peer
            // can actually identify. A missing bit outside its 64-bit
            // receipt window is not evidence that a payload went missing.
            // Let two pulse intervals expose newly received ranges before
            // copying the distant Hub bulk backlog. Never delay a retired route,
            // physical flush debt, control, a barrier or the quiet tail
            // at the head. No clock is reset by this deferral.
            if !retired
                && p.flushed
                && p.hub_bulk
                && seq.saturating_sub(self.out.peer) >= u64::from(u64::BITS)
                && slot.is_some_and(|s| now.duration_since(s.last_rx) < SUSPECT + HEARTBEAT * 2)
            {
                continue;
            }
            let Some(i) = self.choose(now, Some(route)) else {
                // Reserve the next seat on full alternatives. The
                // original may still carry other records and repairs.
                for (index, entry) in self.slots.iter_mut().enumerate() {
                    if let Some(s) = entry
                        && (index, s.epoch) != route
                        && s.eligible(now)
                        && matches!(s.hold, Hold::None)
                    {
                        s.hold = Hold::Vacancy;
                        self.repair_waiting = true;
                    }
                }
                if self.choose(now, None).is_none() {
                    break;
                }
                continue;
            };
            let bytes = p.bytes.clone();
            if let Some(key) = self.dispatch(i, seq, bytes, now, Dispatch::Repair, p.dependency) {
                if hole
                    && let Some(old) = self.slots[route.0].as_mut().filter(|s| s.epoch == route.1)
                {
                    old.blocked_until = now + Duration::from_millis(100);
                }
                let p = &mut self.out.tx[j];
                if self.metrics {
                    let count = p.bytes.len() as u64;
                    let c = &mut self.copies;
                    let reason = if retired {
                        &mut c.retired
                    } else if stranded {
                        &mut c.writer
                    } else if down {
                        &mut c.silence
                    } else if hole {
                        &mut c.hole
                    } else {
                        &mut c.retry
                    };
                    *reason = reason.saturating_add(count);
                    if seq.saturating_sub(self.out.peer) >= 64 {
                        c.beyond_mask = c.beyond_mask.saturating_add(count);
                    }
                    if !p.flushed {
                        c.unflushed = c.unflushed.saturating_add(count);
                    }
                    if age < SILENT {
                        c.young = c.young.saturating_add(count);
                    }
                }
                p.route = key;
                p.sent = now;
                allowance -= 1;
                if allowance == 0 {
                    break;
                }
            } else if self.credit_waiting
                && matches!(self.out.tx[j].dependency, Dependency::Control(_))
            {
                // No later control can be delivered ahead of this one.
                break;
            }
        }
        if defer_pulse {
            // A repair carries the current ACK and bitmap. Let it use a
            // sole vacancy first, then service any remaining ACK or probe.
            self.pulses(now);
        }
        Ok(())
    }
}

// Common controls have their own flush cursor. Hub has a single writer
// whose flush covers all its submissions, including any skipped data.
// A control can pass admitted data only before the next global fence.
// Source credits are retained until issue, so lookahead cannot grow the
// queue or steal the places set aside for authenticated controls.
fn bypass(
    staged: &mut Option<Submission>,
    waiting: &mut VecDeque<Submission>,
    source: &mut mpsc::Receiver<Submission>,
    max_payload: usize,
) -> Option<usize> {
    if staged
        .as_ref()
        .is_none_or(|r| matches!(r.order, Order::Fence | Order::Control))
    {
        return None;
    }
    while waiting.len() < source.max_capacity() {
        let Ok(r) = source.try_recv() else { break };
        waiting.push_back(r);
    }
    let next = waiting
        .iter()
        .position(|r| matches!(r.order, Order::Fence | Order::Control));
    if let Some(index) = next
        && waiting[index].order == Order::Control
        && waiting[index].bytes.len() <= max_payload
        && let Some(control) = waiting.remove(index)
        && let Some(old) = staged.replace(control)
    {
        waiting.push_front(old);
        return Some(index);
    }
    None
}

// Once a control overtakes a blocked data head, give that exact head
// first choice of the next vacancy. A low-rate parent may take multiple
// heartbeats to earn one full record even when a writer is idle.
#[derive(PartialEq, Eq)]
enum Turn {
    Normal,
    Promoted,
    Displaced(Instant),
    // A follow-up control is tentative until the lane accepts it.
    Refill { since: Instant, index: usize },
}
impl Turn {
    fn issued(&mut self, now: Instant) {
        *self = match self {
            Self::Promoted | Self::Refill { .. } => Self::Displaced(now),
            Self::Normal | Self::Displaced(_) => Self::Normal,
        };
    }
    fn promote(
        &mut self,
        staged: &mut Option<Submission>,
        waiting: &mut VecDeque<Submission>,
        source: &mut mpsc::Receiver<Submission>,
    ) -> bool {
        if *self == Self::Normal && bypass(staged, waiting, source, CHUNK).is_some() {
            *self = Self::Promoted;
            return true;
        }
        false
    }

    // Only after trying the displaced record on an available socket.
    // Even at 1 Mbps, 55 ms earns 6875 bytes. One small control can use
    // at most 2048 of those bytes, with its worst-case header included.
    // It still requires a normal ticket and cannot skip an older control.
    fn during_refill(
        &mut self,
        now: Instant,
        staged: &mut Option<Submission>,
        waiting: &mut VecDeque<Submission>,
        source: &mut mpsc::Receiver<Submission>,
    ) -> bool {
        let limit = super::budget::CONTROL as usize - super::wire::HEADER;
        if let Self::Displaced(since) = *self
            && now.duration_since(since) >= HEARTBEAT
            && let Some(index) = bypass(staged, waiting, source, limit)
        {
            *self = Self::Refill { since, index };
            return true;
        }
        false
    }

    // Only the scheduler mutates waiting. No receipt or other issue can
    // intervene between a tentative promotion and this rollback. If
    // credit or the last vacancy was reserved, give the displaced record
    // first choice again when the scheduler next wakes.
    fn restore(&mut self, staged: &mut Option<Submission>, waiting: &mut VecDeque<Submission>) {
        if let Self::Refill { since, index } = *self
            && let Some(data) = waiting.pop_front()
            && let Some(control) = staged.replace(data)
        {
            waiting.insert(index, control);
            *self = Self::Displaced(since);
        }
    }
}

pub(super) async fn run(
    publisher: Publisher,
    mut events: mpsc::Receiver<Event>,
    mut source: mpsc::Receiver<Submission>,
    dest: mpsc::Sender<Delivery>,
    mut receipts: mpsc::Receiver<u64>,
    owner: Owner,
) {
    let mut state = State::new(publisher);
    let mut tick = tokio::time::interval(Duration::from_millis(4));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let metrics = state.metrics;
    let mut report = Instant::now();
    let mut staged: Option<Submission> = None;
    let mut waiting = VecDeque::new();
    let mut last = [0; TRACKS];
    let mut blocked = false;
    let mut turn = Turn::Normal;
    loop {
        if state.input.drain(&dest).is_err() {
            break;
        }
        let now = Instant::now();
        let available = state.choose(now, None);
        let mut issued = false;
        if blocked && available.is_some() {
            // A control may have arrived while every queue was full.
            turn.promote(&mut staged, &mut waiting, &mut source);
        }
        if let (Some(i), Some(r)) = (available, staged.as_ref()) {
            let seq = state.out.end();
            if seq == u64::MAX
                || state.out.tx.len() >= WINDOW
                || state.out.bytes > BYTES - r.bytes.len()
            {
                break;
            }
            let dependency = state.history.dependency(r.order, state.out.base, seq);
            let kind = if r.hub_payload && r.order == Order::Fence {
                Dispatch::FencedPayload
            } else if r.batchable() {
                Dispatch::Batchable
            } else {
                Dispatch::Immediate
            };
            if let Some(key) = state.dispatch(i, seq, r.bytes.clone(), now, kind, dependency)
                && let Some(r) = staged.take()
            {
                if state.trace {
                    let context = History::index(r.order);
                    let (i, _) = key;
                    eprintln!("BOND_ISSUE {seq} {i} {} {context}", key.1);
                }
                issued = true;
                turn.issued(now);
                state.history.issued(r.order, seq);
                state.out.store(r, key, now, dependency);
            }
        }
        if issued || state.out.flushed != last || state.out.freed.0 != 0 {
            last = state.out.flushed;
            owner.publish(last, std::mem::take(&mut state.out.freed), issued);
        }
        blocked = staged.is_some() || available.is_none();
        if staged.is_none() && !waiting.is_empty() {
            staged = waiting.pop_front();
            continue;
        }
        if staged.is_some()
            && available.is_some()
            && (turn.promote(&mut staged, &mut waiting, &mut source)
                || (state.publisher.0.limit.is_some()
                    && turn.during_refill(now, &mut staged, &mut waiting, &mut source)))
        {
            continue;
        }
        // Do not retry the tentative control until another event or tick.
        if !issued && staged.is_some() {
            turn.restore(&mut staged, &mut waiting);
        }
        tokio::select! {
         item=source.recv(),if staged.is_none()=>{
          let Some(r)=item else{break};staged=Some(r);
         }
         seq=receipts.recv()=>{
            let Some(seq)=seq else{break};
            if state.input.consumed(seq).is_err(){break;}
            if state.trace { eprintln!("BOND_CONSUMED {seq}"); }
         }
         event=events.recv()=>{
          let Some(e)=event else{break};
          if state.event(e,Instant::now()).is_err(){break}
         }
         _=tick.tick()=>{
          let now=Instant::now();
          if state.maintain(now).is_err(){break}
          if metrics && now.duration_since(report)>=Duration::from_millis(250){
           for (i,s) in state.slots.iter().enumerate(){
            if let Some(s)=s{eprintln!("BOND_STAT {} {} {} {} {} {} {}",i,s.epoch,s.tx,s.rx,state.out.peak_count,state.out.peak_bytes,s.repairs);}
           }
           state.copies.report();
           if let Some(limit) = &state.publisher.0.limit { limit.snapshot().report(); }
           report=now;
          }
         }
        }
    }
}

#[cfg(test)]
#[path = "scheduler_tests.rs"]
mod tests;
