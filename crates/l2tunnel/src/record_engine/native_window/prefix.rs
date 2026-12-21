//! Coalesce only Swift's strictly ordered, whole native writes on each channel.
//! Keep the earliest unpaid deadline even as a later write extends the prefix.
use super::*;

#[derive(Default, Clone, Copy)]
pub(super) struct Slot {
    committed: u64,
    receipt: Option<NativeDelivery>,
}

pub(super) struct Prefixes {
    slots: Vec<Slot>,
    turn: usize,
    deadline: Option<Tick>,
}

impl Prefixes {
    pub(super) fn new(width: usize) -> Result<Self, Error> {
        Ok(Self {
            slots: reserved(width, Slot::default())?,
            turn: 0,
            deadline: None,
        })
    }
    pub(super) fn enabled(&self) -> bool {
        !self.slots.is_empty()
    }
    pub(super) fn deadline(&self) -> Option<Tick> {
        self.deadline
    }
    pub(super) fn commit(&mut self, mut delivery: NativeDelivery) -> Result<(), Error> {
        let slot = self
            .slots
            .get_mut(usize::from(delivery.identity.channel.0))
            .ok_or(Error::Invariant)?;
        if delivery.identity.record.0 != slot.committed {
            return Err(Error::Invariant);
        }
        if let Some(previous) = slot.receipt {
            delivery.deadline = delivery.deadline.min(previous.deadline);
            delivery.bytes = delivery
                .bytes
                .checked_add(previous.bytes)
                .ok_or(Error::Arithmetic)?;
        }
        slot.committed = slot.committed.checked_add(1).ok_or(Error::Arithmetic)?;
        self.deadline = Some(
            self.deadline
                .map_or(delivery.deadline, |d| d.min(delivery.deadline)),
        );
        slot.receipt = Some(delivery);
        Ok(())
    }
    pub(super) fn next(&self) -> Option<NativeDelivery> {
        self.deadline?;
        self.slots[self.turn..]
            .iter()
            .chain(&self.slots[..self.turn])
            .find_map(|slot| slot.receipt)
    }
    pub(super) fn queued(&mut self, delivery: NativeDelivery) -> Result<(), Error> {
        if self.next() != Some(delivery) {
            return Err(Error::Token);
        }
        let i = usize::from(delivery.identity.channel.0);
        self.slots[i].receipt = None;
        self.turn = (i + 1) % self.slots.len();
        self.deadline = self
            .slots
            .iter()
            .filter_map(|slot| slot.receipt.map(|r| r.deadline))
            .min();
        Ok(())
    }
}

impl Engine {
    /// Exact per-record protocols must hand off one receipt before reading
    /// another native. Swift can retain one exclusive prefix per channel.
    pub fn native_receipt_blocks_read(&self) -> bool {
        self.native_window
            .as_ref()
            .is_some_and(|w| w.delivery.is_some())
    }

    /// Apply an authenticated, exclusive Swift channel prefix. Validate the
    /// last ID and its actual source coverage before granting any credit.
    /// A later channel ordinal does not acknowledge intervening siblings.
    pub fn accept_native_prefix(
        &mut self,
        received: Tick,
        now: Tick,
        channel: u16,
        records: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        if received > now {
            return Err(Error::Time);
        }
        let id = receiver::RecordIdentity {
            channel: receiver::ChannelId(u8::try_from(channel).map_err(|_| Error::Configuration)?),
            record: receiver::RecordId(
                records
                    .checked_sub(1)
                    .ok_or(Error::NativeWindow(window::Error::Feedback))?,
            ),
        };
        let pending = self.swift_pending_coverage(id.channel, received);
        let sender = self
            .native_window
            .as_mut()
            .and_then(|s| s.sender.as_mut())
            .filter(|s| !s.chains.is_empty())
            .ok_or(Error::Unsupported(Capability::NativeWindow))?;
        let Some(tail) = sender.delivery_ordinal(id, received, pending)? else {
            return Ok(());
        };
        // Replay of an unretired prefix cannot create a new RTT sample.
        let prefix = sender.chains[usize::from(channel)].delivered;
        if records <= prefix {
            return Ok(());
        }
        for ordinal in (sender.retired_ordinal + 1)..=tail {
            let index = ((ordinal - 1) % sender.entries.len() as u64) as usize;
            let entry = sender.entries[index]
                .filter(|e| e.ordinal == ordinal)
                .ok_or(Error::Invariant)?;
            if entry.identity.channel == id.channel && entry.identity.record.0 >= prefix {
                sender
                    .controller
                    .delivered_record_at(ordinal, Micros(received.0), Micros(now.0))
                    .map_err(Error::NativeWindow)?;
            }
        }
        sender.chains[usize::from(channel)].delivered = records;
        sender.retire(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn receipt(channel: u8, record: u64, deadline: u64) -> NativeDelivery {
        NativeDelivery {
            identity: receiver::RecordIdentity {
                channel: receiver::ChannelId(channel),
                record: receiver::RecordId(record),
            },
            bytes: 127,
            deadline: Tick(deadline),
        }
    }
    #[test]
    fn coalesce_only_contiguous_commits_keep_oldest_deadline_and_rotate() -> Result<(), Error> {
        let mut w = Prefixes::new(2)?;
        let first = receipt(0, 0, 80);
        w.commit(first)?;
        assert_eq!(w.commit(receipt(0, 2, 100)), Err(Error::Invariant));
        assert_eq!(w.commit(first), Err(Error::Invariant));
        let sibling = receipt(1, 0, 90);
        w.commit(sibling)?;
        w.commit(receipt(0, 1, 120))?;
        assert_eq!(w.deadline(), Some(Tick(80)));
        assert_eq!(w.queued(first), Err(Error::Token));
        assert_eq!(w.queued(sibling), Err(Error::Token));
        let extended = NativeDelivery {
            bytes: 254,
            ..receipt(0, 1, 80)
        };
        assert_eq!(w.next(), Some(extended));
        w.queued(extended)?;
        assert_eq!(w.deadline(), Some(Tick(90)));
        let tail = receipt(0, 2, 130);
        w.commit(tail)?;
        assert_eq!(w.next(), Some(sibling));
        w.queued(sibling)?;
        assert_eq!(w.next(), Some(tail));
        w.queued(tail)?;
        assert_eq!(w.next(), None);
        assert_eq!(w.deadline(), None);
        Ok(())
    }
}
