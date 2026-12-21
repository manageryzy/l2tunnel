//! Native-byte admission and actual device delivery, independent of recovery ACKs.
mod prefix;
use super::*;
use crate::flow_control::{delivery_window as window, target::Micros};
use std::mem::size_of;

/// Exact original native completion retained until the existing reliable control
/// owner accepts it. Copying this value does not establish peer authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeDelivery {
    identity: receiver::RecordIdentity,
    bytes: usize,
    deadline: Tick,
}
impl NativeDelivery {
    /// Actual codec identity committed after a whole native device write.
    pub const fn identity(self) -> receiver::RecordIdentity {
        self.identity
    }
    /// Native bytes since the previous queue admission for this receipt.
    pub const fn bytes(self) -> usize {
        self.bytes
    }
    /// Original native handoff cap, never renewed by control backpressure.
    pub const fn deadline(self) -> Tick {
        self.deadline
    }
}

#[derive(Clone, Copy)]
struct Original {
    identity: receiver::RecordIdentity,
    ordinal: u64,
    admitted: Tick,
    parts: Option<usize>,
    sent: usize,
    latest: Tick,
}
#[derive(Clone, Copy)]
pub(super) struct Plan {
    send: Option<window::Config>,
    receive: bool,
    channels: usize,
    parts: usize,
    witnesses: usize,
    heap: usize,
    swift: bool,
    prefix_width: usize,
}
fn limits(profile: configuration::DirectionProfile<'_>) -> Result<receiver::Limits, Error> {
    use configuration::DirectionProfile as P;
    match profile {
        P::Aligned(c) => Ok(c.receiver),
        P::AlignedCompact(c) => Ok(c.receiver),
        P::Packed(c) => Ok(c.base.receiver),
        P::PackedCompact(c) => Ok(c.base.receiver),
        P::Rolling { config, .. } => Ok(config.receiver),
        P::Research { config, .. } => Ok(config.receiver),
        P::Striped(config) => Ok(config.receiver),
        // Neither a Swift byte stream nor the connection owner has unit bitmaps.
        P::Swift(_) | P::PerConnectionCompact(_) => {
            Err(Error::Unsupported(Capability::NativeWindow))
        }
    }
}
pub(super) fn validate(view: configuration::DirectionView<'_>) -> Result<(), Error> {
    if let configuration::NativeWindow::Delivery(policy) = view.common().native_window() {
        policy.validate().map_err(Error::NativeWindow)?;
        let maximum = match view.profile() {
            configuration::DirectionProfile::Swift(config) => config.max_native,
            profile => limits(profile)?.body.max_frame_bytes,
        };
        if policy.max_packet_bytes < maximum as u64 {
            return Err(Error::Configuration);
        }
    }
    Ok(())
}
impl Plan {
    pub(super) fn new(
        c: &configuration::Configuration,
        role: Role,
        witnesses: usize,
    ) -> Result<Option<Self>, Error> {
        let local = c.descriptor().local(role);
        let send = match local.send().common().native_window() {
            configuration::NativeWindow::Disabled => None,
            configuration::NativeWindow::Delivery(policy) => Some(policy),
        };
        let receive = matches!(
            local.receive().common().native_window(),
            configuration::NativeWindow::Delivery(_)
        );
        if send.is_none() && !receive {
            return Ok(None);
        }
        validate(local.send())?;
        validate(local.receive())?;
        let channels = usize::from(local.send().channels());
        let swift = matches!(
            local.send().profile(),
            configuration::DirectionProfile::Swift(_)
        );
        let parts = if send.is_some() && !swift {
            limits(local.send().profile())?.max_fragments_per_record
        } else {
            0
        };
        let mut heap = 0usize;
        if let Some(policy) = send {
            let bitmap = parts
                .div_ceil(64)
                .checked_mul(size_of::<u64>())
                .ok_or(Error::Arithmetic)?;
            heap = policy
                .metadata_bytes()
                .map_err(Error::NativeWindow)?
                .checked_add(
                    policy
                        .max_records
                        .checked_mul(size_of::<Option<Original>>() + bitmap)
                        .ok_or(Error::Arithmetic)?,
                )
                .and_then(|n| n.checked_add(channels * size_of::<Option<u64>>()))
                .and_then(|n| n.checked_add(witnesses * size_of::<receiver::UnitWitness>()))
                .ok_or(Error::Arithmetic)?;
            if swift {
                heap = heap
                    .checked_add(
                        channels
                            .checked_mul(size_of::<Chain>())
                            .ok_or(Error::Arithmetic)?,
                    )
                    .and_then(|n| {
                        n.checked_add(policy.max_records.checked_mul(size_of::<Extent>())?)
                    })
                    .ok_or(Error::Arithmetic)?;
            }
            if heap > policy.metadata_limit_bytes {
                return Err(Error::NativeWindow(window::Error::Configuration));
            }
        }
        let prefix_width = match (
            local.receive().profile(),
            local.receive().common().native_window(),
        ) {
            (
                configuration::DirectionProfile::Swift(_),
                configuration::NativeWindow::Delivery(policy),
            ) => {
                let width = usize::from(local.receive().channels());
                let bytes = width
                    .checked_mul(size_of::<prefix::Slot>())
                    .ok_or(Error::Arithmetic)?;
                if bytes > policy.metadata_limit_bytes {
                    return Err(Error::NativeWindow(window::Error::Configuration));
                }
                heap = heap.checked_add(bytes).ok_or(Error::Arithmetic)?;
                width
            }
            _ => 0,
        };
        Ok(Some(Self {
            prefix_width,
            send,
            receive,
            channels,
            parts,
            witnesses,
            swift,
            heap,
        }))
    }
    pub(super) const fn heap_bytes(self) -> usize {
        self.heap
    }
}
// Each channel is packed independently. Link the fixed controller slots so
// one symbol can finish several records or only part of a record in O(crossings).
#[derive(Clone, Copy, Default)]
struct Chain {
    delivered: u64,
    head: Option<usize>,
    tail: Option<usize>,
}
#[derive(Clone, Copy, Default)]
struct Extent {
    prepared_at: u64,
    remaining: usize,
    next: Option<usize>,
}
struct Sender {
    chains: Vec<Chain>,
    extents: Vec<Extent>,
    controller: window::Controller,
    entries: Vec<Option<Original>>,
    bits: Vec<u64>,
    retired: Vec<Option<u64>>,
    pending: Vec<receiver::UnitWitness>,
    pending_len: usize,
    words: usize,
    parts: usize,
    retired_ordinal: u64,
}
pub(super) struct State {
    prefixes: prefix::Prefixes,
    sender: Option<Sender>,
    receive: bool,
    delivery: Option<NativeDelivery>,
    heap: usize,
}
fn reserved<T: Clone>(len: usize, value: T) -> Result<Vec<T>, Error> {
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| Error::NativeWindow(window::Error::Memory))?;
    if out.capacity() != len {
        return Err(Error::Invariant);
    }
    out.resize(len, value);
    Ok(out)
}
fn identity(value: ProfileIdentity) -> Result<receiver::RecordIdentity, Error> {
    match value {
        ProfileIdentity::Swift(id) => Ok(receiver::RecordIdentity {
            channel: receiver::ChannelId(
                u8::try_from(id.channel.index()).map_err(|_| Error::Invariant)?,
            ),
            record: receiver::RecordId(id.record.0),
        }),
        ProfileIdentity::Aligned(id)
        | ProfileIdentity::Packed(id)
        | ProfileIdentity::Rolling(id)
        | ProfileIdentity::Striped(id)
        | ProfileIdentity::Research(id) => Ok(id),
        _ => Err(Error::Unsupported(Capability::NativeWindow)),
    }
}
impl State {
    pub(super) fn new(plan: Plan) -> Result<Self, Error> {
        let sender = plan
            .send
            .map(|policy| -> Result<_, Error> {
                let words = plan.parts.div_ceil(64);
                Ok(Sender {
                    chains: reserved(if plan.swift { plan.channels } else { 0 }, Chain::default())?,
                    extents: reserved(
                        if plan.swift { policy.max_records } else { 0 },
                        Extent::default(),
                    )?,
                    controller: window::Controller::new(policy, Micros(0))
                        .map_err(Error::NativeWindow)?,
                    entries: reserved(policy.max_records, None)?,
                    bits: reserved(
                        policy
                            .max_records
                            .checked_mul(words)
                            .ok_or(Error::Arithmetic)?,
                        0,
                    )?,
                    retired: reserved(plan.channels, None)?,
                    pending: reserved(
                        plan.witnesses,
                        receiver::UnitWitness {
                            identity: receiver::RecordIdentity {
                                channel: receiver::ChannelId(0),
                                record: receiver::RecordId(0),
                            },
                            index: 0,
                            count: 1,
                        },
                    )?,
                    pending_len: 0,
                    words,
                    parts: plan.parts,
                    retired_ordinal: 0,
                })
            })
            .transpose()?;
        Ok(Self {
            sender,
            receive: plan.receive,
            prefixes: prefix::Prefixes::new(plan.prefix_width)?,
            delivery: None,
            heap: plan.heap,
        })
    }
    pub(super) fn usage(&self) -> (usize, usize) {
        // Controller, entries and retired plus either two Swift tables
        // or the reserved unit bitmap and witness scratch (when present).
        (
            self.heap,
            usize::from(self.prefixes.enabled())
                + self.sender.as_ref().map_or(0, |s| {
                    3 + usize::from(!s.bits.is_empty())
                        + usize::from(!s.pending.is_empty())
                        + usize::from(!s.chains.is_empty())
                        + usize::from(!s.extents.is_empty())
                }),
        )
    }
    pub(super) fn preview(&mut self, now: Tick, bytes: usize) -> Result<bool, Error> {
        let Some(sender) = &mut self.sender else {
            return Ok(true);
        };
        match sender.controller.preview_admit(bytes as u64, Micros(now.0)) {
            Ok(()) => Ok(true),
            Err(window::Error::Blocked) => Ok(false),
            Err(error) => Err(Error::NativeWindow(error)),
        }
    }
    pub(super) fn admitted(
        &mut self,
        now: Tick,
        id: ProfileIdentity,
        bytes: usize,
        packed: Option<usize>,
    ) -> Result<(), Error> {
        let Some(sender) = &mut self.sender else {
            return Ok(());
        };
        if packed.is_some() != matches!(id, ProfileIdentity::Swift(_))
            || packed.is_some() == sender.chains.is_empty()
            || packed == Some(0)
        {
            return Err(Error::Invariant);
        }
        let id = identity(id)?;
        if usize::from(id.channel.0) >= sender.retired.len() {
            return Err(Error::Invariant);
        }
        let end = sender
            .controller
            .admit(bytes as u64, Micros(now.0))
            .map_err(Error::NativeWindow)?;
        let index = ((end.records - 1) % sender.entries.len() as u64) as usize;
        if sender.entries[index].is_some() {
            return Err(Error::Invariant);
        }
        if let Some(remaining) = packed {
            let chain = &mut sender.chains[usize::from(id.channel.0)];
            if let Some(tail) = chain.tail.replace(index) {
                sender.extents[tail].next = Some(index);
            } else {
                chain.head = Some(index);
            }
            sender.extents[index] = Extent {
                prepared_at: now.0,
                remaining,
                next: None,
            };
        }
        sender.entries[index] = Some(Original {
            identity: id,
            ordinal: end.records,
            admitted: now,
            parts: None,
            sent: 0,
            latest: now,
        });
        sender.bits[index * sender.words..(index + 1) * sender.words].fill(0);
        Ok(())
    }
    pub(super) fn capture(&mut self, units: &[receiver::UnitWitness]) -> Result<(), Error> {
        let Some(sender) = &mut self.sender else {
            return Ok(());
        };
        if sender.pending_len != 0 || units.len() > sender.pending.len() {
            return Err(Error::Invariant);
        }
        for unit in units {
            if unit.count == 0 || unit.count > sender.parts || unit.index >= unit.count {
                return Err(Error::Invariant);
            }
        }
        sender.pending[..units.len()].copy_from_slice(units);
        sender.pending_len = units.len();
        Ok(())
    }
    // A Swift channel cannot prepare another source while its previous
    // output is parked. Other channels may finish out of ordinal order.
    pub(super) fn confirm_swift(
        &mut self,
        now: Tick,
        actual: Tick,
        prepared: Tick,
        channel: usize,
        mut bytes: usize,
    ) -> Result<(), Error> {
        let Some(sender) = &mut self.sender else {
            return Ok(());
        };
        if prepared > actual || actual > now {
            return Err(Error::Time);
        }
        if bytes == 0 {
            return Err(Error::Invariant);
        }
        let chain = sender.chains.get_mut(channel).ok_or(Error::Invariant)?;
        while bytes != 0 {
            let index = chain.head.ok_or(Error::Invariant)?;
            let extent = &mut sender.extents[index];
            let entry = sender.entries[index].as_mut().ok_or(Error::Invariant)?;
            if prepared < entry.latest
                || extent.remaining == 0
                || usize::from(entry.identity.channel.0) != channel
            {
                return Err(Error::Invariant);
            }
            // A receipt may race a delayed write callback. Keep the earliest
            // possible time for the final contributing original separately.
            extent.prepared_at = prepared.0;
            entry.latest = actual;
            let consumed = extent.remaining.min(bytes);
            bytes -= consumed;
            extent.remaining -= consumed;
            if extent.remaining == 0 {
                sender
                    .controller
                    .confirm_record_flushed_at(entry.ordinal, Micros(actual.0), Micros(now.0))
                    .map_err(Error::NativeWindow)?;
                chain.head = extent.next.take();
                if chain.head.is_none() {
                    chain.tail = None;
                }
            }
        }
        sender.retire(now)
    }
    pub(super) fn confirm(&mut self, now: Tick, actual: Tick) -> Result<(), Error> {
        let Some(sender) = &mut self.sender else {
            return Ok(());
        };
        let n = std::mem::take(&mut sender.pending_len);
        if actual > now {
            return Err(Error::Time);
        }
        for i in 0..n {
            let unit = sender.pending[i];
            // Context bodies and already retired native duplicates grant no debt.
            let Some(index) = sender
                .entries
                .iter()
                .position(|entry| entry.is_some_and(|e| e.identity == unit.identity))
            else {
                continue;
            };
            let mut entry = sender.entries[index].ok_or(Error::Invariant)?;
            if actual < entry.admitted || entry.parts.is_some_and(|parts| parts != unit.count) {
                return Err(Error::Invariant);
            }
            entry.parts = Some(unit.count);
            let bit = index * sender.words + unit.index / 64;
            let mask = 1 << (unit.index % 64);
            if sender.bits[bit] & mask != 0 {
                continue;
            }
            entry.sent = entry.sent.checked_add(1).ok_or(Error::Arithmetic)?;
            entry.latest = entry.latest.max(actual);
            sender.bits[bit] |= mask;
            sender.entries[index] = Some(entry);
            if entry.sent == unit.count {
                sender
                    .controller
                    .confirm_record_flushed_at(entry.ordinal, Micros(entry.latest.0), Micros(now.0))
                    .map_err(Error::NativeWindow)?;
            }
        }
        sender.retire(now)
    }
    pub(super) fn tick(&mut self, now: Tick) -> Result<(), Error> {
        if self.delivery.is_some_and(|d| now >= d.deadline)
            || self.prefixes.deadline().is_some_and(|d| now >= d)
        {
            return Err(Error::Expired);
        }
        if let Some(sender) = &mut self.sender {
            sender
                .controller
                .tick(Micros(now.0))
                .map_err(Error::NativeWindow)?;
        }
        Ok(())
    }
    pub(super) fn deadline(&self, now: Tick) -> Result<Option<Tick>, Error> {
        Ok(self
            .status(now)?
            .and_then(|s| s.next_flush_deadline)
            .map(|d| Tick(d.0))
            .into_iter()
            .chain(self.delivery.map(|d| d.deadline))
            .chain(self.prefixes.deadline())
            .min())
    }
    pub(super) fn status(&self, now: Tick) -> Result<Option<window::Status>, Error> {
        self.sender
            .as_ref()
            .map(|s| {
                s.controller
                    .status(Micros(now.0))
                    .map_err(Error::NativeWindow)
            })
            .transpose()
    }
    pub(super) fn drained(&self, now: Tick) -> Result<bool, Error> {
        Ok(self.delivery.is_none()
            && self.prefixes.deadline().is_none()
            && self.status(now)?.is_none_or(|s| s.retained_records == 0))
    }
    pub(super) fn committed(&mut self, pending: PreparedNative) -> Result<(), Error> {
        if !self.receive {
            return Ok(());
        }
        if self.delivery.is_some() {
            return Err(Error::Invariant);
        }
        let delivery = NativeDelivery {
            identity: identity(pending.identity())?,
            bytes: pending.bytes(),
            deadline: pending.deadline(),
        };
        if self.prefixes.enabled() {
            return self.prefixes.commit(delivery);
        }
        self.delivery = Some(delivery);
        Ok(())
    }
    fn delivered(
        &mut self,
        received: Tick,
        now: Tick,
        id: receiver::RecordIdentity,
        pending_original_bytes: usize,
    ) -> Result<(), Error> {
        let sender = self
            .sender
            .as_mut()
            .ok_or(Error::Unsupported(Capability::NativeWindow))?;
        let Some(ordinal) = sender.delivery_ordinal(id, received, pending_original_bytes)? else {
            return Ok(());
        };
        sender
            .controller
            .delivered_record_at(ordinal, Micros(received.0), Micros(now.0))
            .map_err(Error::NativeWindow)?;
        sender.retire(now)
    }
}
impl Sender {
    // Validate the exact record (or the end of a channel prefix) before
    // returning any credit. A retired duplicate has no remaining authority.
    fn delivery_ordinal(
        &self,
        id: receiver::RecordIdentity,
        received: Tick,
        pending_original_bytes: usize,
    ) -> Result<Option<u64>, Error> {
        let channel = usize::from(id.channel.0);
        let prior = self.retired.get(channel).ok_or(Error::Configuration)?;
        if prior.is_some_and(|end| id.record.0 <= end) {
            return Ok(None);
        }
        let (index, entry) = self
            .entries
            .iter()
            .enumerate()
            .find_map(|(i, entry)| entry.filter(|e| e.identity == id).map(|e| (i, e)))
            .ok_or(Error::NativeWindow(window::Error::Feedback))?;
        if let Some(extent) = self.extents.get(index) {
            // Swift admission and original preparation are FIFO per channel.
            // Validate the entire prefix before any earlier ordinal can retire.
            if received < entry.admitted || received.0 < extent.prepared_at {
                return Err(Error::NativeWindow(window::Error::Feedback));
            }
            if extent.remaining != 0 {
                self.require_swift_coverage(channel, index, pending_original_bytes)?;
            }
        }
        Ok(Some(entry.ordinal))
    }
    // One original Swift symbol may cover multiple records. Charge all
    // unconfirmed bytes up to and including this tail on its own channel.
    // A peer can observe a complete symbol before the physical callback,
    // but cannot have received a suffix still waiting in the packer.
    fn require_swift_coverage(
        &self,
        channel: usize,
        target: usize,
        mut remaining: usize,
    ) -> Result<(), Error> {
        let mut next = self.chains[channel].head;
        while let Some(index) = next {
            let extent = self.extents[index];
            if extent.remaining == 0 {
                return Err(Error::Invariant);
            }
            remaining = remaining
                .checked_sub(extent.remaining)
                .ok_or(Error::NativeWindow(window::Error::Feedback))?;
            if index == target {
                return Ok(());
            }
            next = extent.next;
        }
        Err(Error::Invariant)
    }
    fn retire(&mut self, now: Tick) -> Result<(), Error> {
        let status = self
            .controller
            .status(Micros(now.0))
            .map_err(Error::NativeWindow)?;
        let prefix = status
            .admitted
            .records
            .checked_sub(status.retained_records as u64)
            .ok_or(Error::Invariant)?;
        while self.retired_ordinal < prefix {
            let next = self
                .retired_ordinal
                .checked_add(1)
                .ok_or(Error::Arithmetic)?;
            let index = ((next - 1) % self.entries.len() as u64) as usize;
            let entry = self.entries[index]
                .take()
                .filter(|e| e.ordinal == next)
                .ok_or(Error::Invariant)?;
            self.retired[usize::from(entry.identity.channel.0)] = Some(entry.identity.record.0);
            self.retired_ordinal = next;
        }
        Ok(())
    }
}
impl Engine {
    // Swift sources are whole records here. The LX fragment adapter is
    // Rolling/Research only. Never infer custody from a reserved fragment.
    fn swift_pending_coverage(&self, channel: receiver::ChannelId, received: Tick) -> usize {
        let Owner::Swift(owner) = &self.owner else {
            return 0;
        };
        if self.fragments.is_some() {
            return 0;
        }
        let engine = owner.engine();
        engine
            .pending_output()
            .into_iter()
            .chain(engine.parked_output())
            .filter(|w| w.prepared_at() <= received.0)
            .filter_map(|w| engine.original_extent(w))
            .find_map(|(id, bytes)| (id.index() == usize::from(channel.0)).then_some(bytes))
            .unwrap_or(0)
    }
    /// Actual cumulative native debt and physical flush facts for this generation.
    pub fn native_window_status(&self, now: Tick) -> Result<Option<window::Status>, Error> {
        self.native_window
            .as_ref()
            .map(|state| state.status(now))
            .transpose()
            .map(Option::flatten)
    }
    /// A whole-device completion or the tail of a contiguous Swift channel prefix.
    pub fn pending_native_delivery(&self) -> Option<NativeDelivery> {
        self.native_window
            .as_ref()
            .and_then(|state| state.delivery.or_else(|| state.prefixes.next()))
    }
    /// Consume only the exact receipt after the existing control owner accepts it.
    pub fn native_delivery_queued(&mut self, delivery: NativeDelivery) -> Result<(), Error> {
        let state = self.native_window.as_mut().ok_or(Error::Token)?;
        if state.prefixes.enabled() {
            return state.prefixes.queued(delivery);
        }
        if state.delivery != Some(delivery) {
            return Err(Error::Token);
        }
        state.delivery = None;
        Ok(())
    }
    /// Apply caller-authenticated exact native device identity, never an ARQ ACK.
    /// Scope, direction and strong authentication remain the caller's obligation.
    pub fn accept_native_delivery(
        &mut self,
        received: Tick,
        now: Tick,
        id: receiver::RecordIdentity,
    ) -> Result<(), Error> {
        self.advance(now)?;
        if received > now {
            return Err(Error::Time);
        }
        let pending = self.swift_pending_coverage(id.channel, received);
        self.native_window
            .as_mut()
            .ok_or(Error::Unsupported(Capability::NativeWindow))?
            .delivered(received, now, id, pending)
    }
}

#[cfg(test)]
#[path = "native_window_tests.rs"]
mod tests;
