//! Receive custody for whole authenticated transport records.
//! Dependencies order publication to the single reader. The cumulative
//! receipt advances only after that reader has consumed each complete record.
use super::{BYTES, CHUNK, Delivery, Dependency, WINDOW, closed, invalid};
use std::time::Duration;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Arc,
};
use tokio::{sync::mpsc, time::Instant};

// A long outage can release hundreds of small datagrams into a native
// socket in one scheduler turn. Bound that burst for the first half second
// of recovery. Ordinary service and single-slot repair use no such quota.
const RESUME_PERIOD: Duration = Duration::from_millis(500);
const RESUME_RECORDS: usize = 8; // per 4 ms maintenance tick, no accumulation

struct Resume {
    until: Instant,
    left: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Pending,
    Published,
    Consumed,
}

pub(super) struct Entry {
    bytes: Arc<[u8]>,
    order: Dependency,
    phase: Phase,
}

#[derive(Default)]
pub(super) struct Inbox {
    /// First record outside the contiguous consumption prefix.
    pub(super) next: u64,
    pub(super) dirty: bool,
    // Even a consumed record remains charged while an earlier hole exists.
    // Its payload also provides exact duplicate comparison during that time.
    pub(super) stored: BTreeMap<u64, Entry>,
    pub(super) bytes: usize,
    published: u64,
    // A mixed Common record joins every earlier User channel. Controls
    // never contribute to this count, even across large delivery gaps.
    published_users: u64,
    user_wait: BTreeMap<u64, u64>,
    // Disjoint sets. Even when the User quota is empty an independently
    // eligible control remains reachable without scanning the backlog.
    ready: BTreeSet<u64>,
    ready_control: BTreeSet<u64>,
    resume: Option<Resume>,
    successors: BTreeMap<u64, Vec<u64>>,
    selective: u64,
}

impl Inbox {
    pub(super) fn insert(
        &mut self,
        seq: u64,
        bytes: Arc<[u8]>,
        order: Dependency,
    ) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > CHUNK {
            return Err(invalid());
        }
        if seq < self.next {
            self.dirty = true;
            return Ok(());
        }
        let offset = seq - self.next;
        if seq == u64::MAX || offset >= WINDOW as u64 {
            return Err(invalid());
        }
        if let Some(prior) = self.stored.get(&seq) {
            if prior.order != order || prior.bytes != bytes {
                return Err(invalid());
            }
            self.dirty = true;
            return Ok(());
        }
        if self.bytes > BYTES - bytes.len() {
            return Err(invalid());
        }
        match order {
            Dependency::Fence => {
                if seq == self.published {
                    self.ready.insert(seq);
                }
            }
            Dependency::Users(count) => {
                if count > seq
                    || count < self.published_users
                    || self.user_wait.contains_key(&count)
                {
                    return Err(invalid());
                }
                if count == self.published_users {
                    self.ready.insert(seq);
                } else {
                    self.user_wait.insert(count, seq);
                }
            }
            Dependency::After(delta) | Dependency::Control(delta) => {
                if usize::from(delta) > WINDOW {
                    return Err(invalid());
                }
                let prev = seq.checked_sub(u64::from(delta)).ok_or_else(invalid)?;
                if delta == 0
                    || prev < self.published
                    || self
                        .stored
                        .get(&prev)
                        .is_some_and(|e| e.phase != Phase::Pending)
                {
                    self.mark_ready(seq, order);
                } else {
                    // Exactly one pending dependency per admitted sequence.
                    self.successors.entry(prev).or_default().push(seq);
                }
            }
        }
        self.bytes += bytes.len();
        self.stored.insert(
            seq,
            Entry {
                bytes,
                order,
                phase: Phase::Pending,
            },
        );
        if offset < 64 {
            self.selective |= 1 << offset;
        }
        self.dirty = true;
        Ok(())
    }

    fn mark_ready(&mut self, seq: u64, order: Dependency) {
        if matches!(order, Dependency::Control(_)) {
            self.ready_control.insert(seq);
        } else {
            self.ready.insert(seq);
        }
    }

    pub(super) fn recovery_tick(&mut self, now: Instant, prolonged: bool) {
        if prolonged {
            self.resume = Some(Resume {
                until: now + RESUME_PERIOD,
                left: RESUME_RECORDS,
            });
        } else if let Some(quota) = &mut self.resume {
            if now >= quota.until {
                self.resume = None;
            } else {
                quota.left = RESUME_RECORDS;
            }
        }
    }

    fn next_ready(&self) -> Option<u64> {
        let control = self.ready_control.first().copied();
        if self.resume.as_ref().is_some_and(|quota| quota.left == 0) {
            return control;
        }
        match (self.ready.first().copied(), control) {
            (Some(user), Some(control)) => Some(user.min(control)),
            (user, control) => user.or(control),
        }
    }

    pub(super) fn drain(&mut self, dest: &mpsc::Sender<Delivery>) -> io::Result<()> {
        while let Some(seq) = self.next_ready() {
            let permit = match dest.try_reserve() {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => return Err(closed()),
            };
            let item = self.stored.get_mut(&seq).ok_or_else(invalid)?;
            permit.send(Delivery {
                seq,
                bytes: Arc::clone(&item.bytes),
            });
            item.phase = Phase::Published;
            if matches!(item.order, Dependency::Control(_)) {
                self.ready_control.remove(&seq);
            } else {
                self.ready.remove(&seq);
                if let Some(quota) = &mut self.resume {
                    quota.left = quota.left.checked_sub(1).ok_or_else(invalid)?;
                }
                self.published_users = self.published_users.checked_add(1).ok_or_else(invalid)?;
                if let Some(barrier) = self.user_wait.remove(&self.published_users) {
                    self.ready.insert(barrier);
                }
            }
            if let Some(waiting) = self.successors.remove(&seq) {
                for child in waiting {
                    let order = self.stored.get(&child).ok_or_else(invalid)?.order;
                    self.mark_ready(child, order);
                }
            }
            // The single destination preserves publication order. A successor
            // needn't wait for a second trip through the scheduler to be queued.
            while let Some(head) = self.stored.get(&self.published) {
                if head.phase == Phase::Pending {
                    if head.order == Dependency::Fence {
                        self.ready.insert(self.published);
                    }
                    break;
                }
                self.published += 1;
            }
        }
        Ok(())
    }

    pub(super) fn consumed(&mut self, seq: u64) -> io::Result<()> {
        if seq < self.next {
            return Ok(());
        }
        let item = self.stored.get_mut(&seq).ok_or_else(invalid)?;
        if item.phase == Phase::Pending {
            return Err(invalid());
        }
        item.phase = Phase::Consumed;
        while self
            .stored
            .get(&self.next)
            .is_some_and(|e| e.phase == Phase::Consumed)
        {
            let head = self.stored.remove(&self.next).ok_or_else(invalid)?;
            self.bytes -= head.bytes.len();
            self.next += 1;
            self.selective >>= 1;
            if let Some(high) = self.next.checked_add(63)
                && self.stored.contains_key(&high)
            {
                self.selective |= 1 << 63;
            }
            self.dirty = true;
        }
        Ok(())
    }

    pub(super) fn mask(&self) -> u64 {
        self.selective
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Dependency::{After, Fence};

    fn packet(value: u8) -> Arc<[u8]> {
        Arc::from([value])
    }

    fn take(rx: &mut mpsc::Receiver<Delivery>, expected: u64) -> io::Result<()> {
        let item = rx.try_recv().map_err(|_| invalid())?;
        assert_eq!(item.seq, expected);
        assert_eq!(item.bytes.as_ref(), &[expected as u8]);
        Ok(())
    }

    #[test]
    fn recovery_preserves_control_dependencies_and_actual_consumption() -> io::Result<()> {
        let mut inbox = Inbox::default();
        let (tx, mut rx) = mpsc::channel(1);
        let now = Instant::now();
        inbox.recovery_tick(now, true);
        for seq in 0..=8 {
            inbox.insert(seq, packet(seq as u8), After(0))?;
        }
        // Two independent controls, one dependent on another control,
        // one dependent on the held user. No control may bypass its dependency.
        for (seq, delta) in [(9, 0), (10, 1), (11, 3), (12, 0)] {
            inbox.insert(seq, packet(seq as u8), Dependency::Control(delta))?;
        }
        inbox.insert(13, packet(13), Fence)?;
        for seq in (0..8).chain([9, 10, 12]) {
            inbox.drain(&tx)?;
            inbox.drain(&tx)?; // a full reader does not spend a token
            take(&mut rx, seq)?;
            inbox.consumed(seq)?;
        }
        inbox.drain(&tx)?;
        assert!(rx.try_recv().is_err());
        assert_eq!((inbox.next, inbox.bytes), (8, 6));
        inbox.recovery_tick(now + Duration::from_millis(4), false);
        for seq in [8, 11, 13] {
            inbox.drain(&tx)?;
            take(&mut rx, seq)?;
            inbox.consumed(seq)?;
        }
        assert_eq!((inbox.next, inbox.bytes), (14, 0));
        assert!(inbox.ready_control.is_empty());
        Ok(())
    }

    #[test]
    fn recovery_quota_expires_and_never_banks_credit() -> io::Result<()> {
        let mut inbox = Inbox::default();
        let (tx, mut rx) = mpsc::channel(64);
        let now = Instant::now();
        inbox.recovery_tick(now, true);
        for n in 1..10 {
            inbox.recovery_tick(now + Duration::from_millis(4 * n), false);
        }
        for seq in 0..32 {
            inbox.insert(seq, packet(seq as u8), After(0))?;
        }
        inbox.drain(&tx)?;
        assert_eq!(rx.len(), RESUME_RECORDS);
        inbox.recovery_tick(now + RESUME_PERIOD, false);
        inbox.drain(&tx)?;
        for seq in 0..32 {
            take(&mut rx, seq)?;
        }
        Ok(())
    }

    #[test]
    fn every_arrival_order_preserves_dependencies_and_fence_credit() -> io::Result<()> {
        // Two independent records, a dependent record, a barrier, then
        // two records allowed in either order after that barrier.
        let orders = [After(0), After(0), After(2), Fence, After(1), After(2)];
        let prerequisites = [0u64, 0, 1, 0b111, 0b1000, 0b1000];
        for permutation in 0..720 {
            let mut choices = [0usize, 1, 2, 3, 4, 5];
            let mut index = permutation;
            let mut arrived = 0u64;
            let mut seen = 0u64;
            let mut inbox = Inbox::default();
            let (tx, mut rx) = mpsc::channel(6);
            for left in (1..=choices.len()).rev() {
                let choice = index % left;
                index /= left;
                let id = choices[choice];
                choices.swap(choice, left - 1);
                arrived |= 1 << id;
                for _ in 0..2 {
                    inbox.insert(id as u64, packet(id as u8), orders[id])?;
                }
                inbox.drain(&tx)?;
                while let Ok(item) = rx.try_recv() {
                    let required = prerequisites[item.seq as usize];
                    assert_eq!(seen & required, required);
                    assert_eq!(seen & (1 << item.seq), 0);
                    seen |= 1 << item.seq;
                    inbox.consumed(item.seq)?;
                }
                for (n, required) in prerequisites.iter().enumerate() {
                    if arrived & (1 << n) != 0 && seen & required == *required {
                        assert_ne!(seen & (1 << n), 0);
                    }
                }
                assert_eq!(inbox.next, u64::from(seen.trailing_ones()));
                assert_eq!(inbox.mask(), arrived >> inbox.next);
            }
            assert_eq!((inbox.next, inbox.bytes), (6, 0));
            assert!(inbox.ready.is_empty() && inbox.successors.is_empty());
        }
        Ok(())
    }

    #[test]
    fn missing_predecessor_does_not_hold_an_independent_chain() -> io::Result<()> {
        let mut inbox = Inbox::default();
        let (tx, mut rx) = mpsc::channel(8);
        // 0 -> 2 is stalled. 1 -> 3 can publish without waiting for 0.
        for seq in [3, 2] {
            inbox.insert(seq, packet(seq as u8), After(2))?;
        }
        inbox.drain(&tx)?;
        assert!(rx.try_recv().is_err());
        assert!(inbox.consumed(2).is_err());
        inbox.insert(1, packet(1), After(0))?;
        inbox.drain(&tx)?;
        take(&mut rx, 1)?;
        take(&mut rx, 3)?;
        assert!(rx.try_recv().is_err());
        inbox.consumed(1)?;
        inbox.consumed(3)?;
        inbox.consumed(3)?;
        assert_eq!((inbox.next, inbox.bytes, inbox.mask()), (0, 3, 0b1110));
        // A repair arriving after early consumption cannot re-deliver or
        // rewrite the bytes or their original ordering constraint.
        inbox.insert(3, packet(3), After(2))?;
        assert!(inbox.insert(3, packet(9), After(2)).is_err());
        assert!(inbox.insert(3, packet(3), After(0)).is_err());
        inbox.insert(0, packet(0), After(0))?;
        inbox.drain(&tx)?;
        take(&mut rx, 0)?;
        take(&mut rx, 2)?;
        assert!(rx.try_recv().is_err());
        assert_eq!((inbox.next, inbox.published, inbox.mask()), (0, 4, 15));
        inbox.consumed(0)?;
        assert_eq!((inbox.next, inbox.mask()), (2, 3));
        inbox.consumed(2)?;
        assert_eq!((inbox.next, inbox.bytes, inbox.mask()), (4, 0, 0));
        assert!(inbox.stored.is_empty() && inbox.successors.is_empty());
        inbox.insert(1, packet(1), After(0))?;
        inbox.drain(&tx)?;
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn fence_orders_publication_even_when_dest_is_full() -> io::Result<()> {
        let mut inbox = Inbox::default();
        let (tx, mut rx) = mpsc::channel(1);
        for (seq, order) in [(4, After(2)), (3, After(1)), (2, Fence), (1, After(0))] {
            inbox.insert(seq, packet(seq as u8), order)?;
        }
        inbox.drain(&tx)?;
        inbox.insert(0, packet(0), Fence)?;
        inbox.drain(&tx)?;
        assert!(inbox.consumed(0).is_err());
        assert!(inbox.consumed(2).is_err());
        take(&mut rx, 1)?;
        for seq in [0, 2, 3, 4] {
            inbox.drain(&tx)?;
            take(&mut rx, seq)?;
        }
        assert_eq!((inbox.next, inbox.published), (0, 5));
        for seq in [1, 0, 2, 3, 4] {
            inbox.consumed(seq)?;
        }
        assert_eq!(inbox.next, 5);
        assert!(inbox.consumed(5).is_err());
        // Dependencies may also name a record already removed from storage.
        inbox.insert(5, packet(5), After(3))?;
        inbox.drain(&tx)?;
        take(&mut rx, 5)?;
        Ok(())
    }

    #[test]
    fn selective_receipt_rolls_in_the_next_bit_only_at_consumption() -> io::Result<()> {
        let mut inbox = Inbox::default();
        let (tx, mut rx) = mpsc::channel(4);
        inbox.insert(64, packet(64), After(0))?;
        inbox.insert(0, packet(0), Fence)?;
        inbox.drain(&tx)?;
        take(&mut rx, 0)?;
        take(&mut rx, 64)?;
        assert_eq!(inbox.mask(), 1);
        inbox.dirty = false;
        inbox.consumed(64)?;
        assert!(!inbox.dirty);
        inbox.consumed(0)?;
        assert!(inbox.dirty);
        assert_eq!((inbox.next, inbox.mask()), (1, 1 << 63));
        Ok(())
    }

    #[test]
    fn early_consumption_does_not_mint_window_credit() -> io::Result<()> {
        let mut inbox = Inbox::default();
        let (tx, mut rx) = mpsc::channel(1);
        let payload: Arc<[u8]> = Arc::from(vec![0; CHUNK]);
        let count = (BYTES / CHUNK) as u64;
        for seq in 1..=count {
            inbox.insert(seq, payload.clone(), After(0))?;
            inbox.drain(&tx)?;
            assert_eq!(rx.try_recv().map_err(|_| invalid())?.seq, seq);
            inbox.consumed(seq)?;
        }
        assert_eq!((inbox.next, inbox.bytes), (0, BYTES));
        assert!(inbox.insert(0, packet(0), Fence).is_err());
        assert!(inbox.insert(WINDOW as u64, packet(0), After(0)).is_err());
        inbox.insert(1, payload, After(0))?;
        assert_eq!(inbox.bytes, BYTES);
        Ok(())
    }

    #[test]
    fn invalid_dependencies_and_exhaustion_never_wrap() -> io::Result<()> {
        let mut inbox = Inbox::default();
        assert!(inbox.insert(0, packet(0), After(1)).is_err());
        assert!(inbox.insert(WINDOW as u64, packet(0), After(0)).is_err());
        assert!(inbox.insert(0, Arc::from([]), Fence).is_err());
        assert!(
            inbox
                .insert(0, Arc::from(vec![0; CHUNK + 1]), Fence)
                .is_err()
        );
        assert!(inbox.stored.is_empty() && inbox.ready.is_empty() && !inbox.dirty);
        let last = u64::MAX - 1;
        let mut end = Inbox {
            next: last,
            published: last,
            ..Inbox::default()
        };
        assert!(
            end.insert(last, packet(0), After(WINDOW as u16 + 1))
                .is_err()
        );
        end.insert(last, packet(last as u8), Fence)?;
        let (tx, mut rx) = mpsc::channel(1);
        end.drain(&tx)?;
        take(&mut rx, last)?;
        end.consumed(last)?;
        assert_eq!(
            (end.next, end.published, end.mask()),
            (u64::MAX, u64::MAX, 0)
        );
        assert!(end.insert(u64::MAX, packet(0), After(0)).is_err());
        Ok(())
    }
}
