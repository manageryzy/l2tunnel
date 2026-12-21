//! Sender-local RawPacket flight. This limits new symbols only. The peer's
//! advertised byte credit, source storage and retry queues stay independent.

pub(super) const WARM_SOURCES: usize = 512;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) struct Flight {
    pub limit: usize,
    /// Distinct sources whose first retransmission reached the carrier.
    pub retried_sources: u64,
    /// At least one accepted report enqueued a gap previous repairs can no
    /// longer cover. Consumed once per eligible adaptation interval.
    pub past_window_request: bool,
    peak: usize,
    base_us: u64,
    floor_since: u64,
    round_min: u64,
    round_end: u64,
    light: u8,
    inflated: u8,
    recent_gap_until: u64,
    next_probe: u64,
    pub early_due: Option<u64>,
}

impl Flight {
    pub fn new(capacity: usize) -> Self {
        Self {
            // Give explicitly enlarged paths one extra startup round's
            // worth of source space. Keep compact allocations unchanged.
            limit: capacity.min((capacity / 2).clamp(WARM_SOURCES, 1024)),
            retried_sources: 0,
            past_window_request: false,
            peak: 0,
            base_us: u64::MAX,
            floor_since: 0,
            round_min: u64::MAX,
            round_end: 0,
            light: 0,
            inflated: 0,
            recent_gap_until: 0,
            next_probe: 0,
            early_due: None,
        }
    }

    pub fn gap(&mut self, now: u64, rtt: u64) {
        self.recent_gap_until = now.saturating_add(rtt.saturating_mul(8).min(2_000_000));
    }

    /// A lost tail has no later packet to trigger a gap report. Allow one
    /// normal tail equation per RTT shortly after an actual requested loss.
    /// The ordinary RTO still governs silence after that first attempt.
    pub fn arm_tail(&mut self, now: u64, rtt: u64, quiet: u64) -> Option<u64> {
        self.early_due = (rtt != 0 && now < self.recent_gap_until)
            .then(|| now.saturating_add(quiet.max(rtt / 16)).max(self.next_probe));
        self.early_due
    }

    pub fn tail_sent(&mut self, at: u64, rtt: u64) {
        self.early_due = None;
        self.next_probe = at.saturating_add(rtt);
    }

    // Sample at most once per newly observed source, after validation and
    // physical custody. A single late ACK or a run of erasures is not a
    // congestion signal. Require a raised minimum over three entire rounds.
    pub fn sample(&mut self, now: u64, rtt: u64, outstanding: usize, capacity: usize) {
        if rtt < self.base_us || now.saturating_sub(self.floor_since) >= 10_000_000 {
            self.base_us = rtt;
            self.floor_since = now;
        }
        self.peak = self.peak.max(outstanding);
        self.round_min = self.round_min.min(rtt);
        if now < self.round_end {
            return;
        }
        let excess = self.round_min.saturating_sub(self.base_us);
        self.round_end = now.saturating_add(self.base_us.clamp(2_000, 1_000_000));
        self.round_min = u64::MAX;
        let peak = std::mem::take(&mut self.peak);
        let minimum = capacity.min(128);
        let loaded = peak >= self.limit.div_ceil(2);
        if peak < self.limit / 4 {
            self.light = self.light.saturating_add(1);
        } else {
            self.light = 0;
        }
        if loaded && excess > (self.base_us / 2).max(10_000) {
            self.inflated = self.inflated.saturating_add(1);
        } else {
            self.inflated = 0;
        }
        if self.light >= 4 {
            // Sparse reverse TCP ACKs do not justify throttling a later
            // direction change. Only persistent queue growth may cut the
            // flight below the original 512-source working set.
            let warm = self.limit.min(WARM_SOURCES);
            self.limit = (self.limit / 2).max(warm);
            self.light = 0;
        } else if self.inflated >= 3 {
            self.limit = (self.limit - self.limit / 8).max(minimum);
            self.inflated = 0;
        } else if loaded && self.inflated == 0 {
            self.limit = self.limit.saturating_mul(2).min(capacity);
        }
    }
}
