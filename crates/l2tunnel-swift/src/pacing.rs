//! Sender-local congestion response for a budgeted Swift wire direction.
//! Callers own time and the existing wire pacer. No peer policy is changed.

const INTERVAL: u64 = 250_000;
const BASELINE_LIFETIME: u64 = 30_000_000;

/// One path's cumulative work and most recent valid timing observation.
/// Sequence numbers, ACK positions and FEC ratios are channel-local.
#[derive(Clone, Copy, Default)]
pub struct Sample {
    sources: u64,
    retries: u64,
    at: u64,
    rtt: u64,
}

impl Sample {
    /// Include each sending channel exactly once. Exclude idle channels from timing
    /// by selecting the most recent unambiguous RTT on the shared path.
    pub fn add(&mut self, sender: &crate::SenderObservation) {
        self.sources = self.sources.saturating_add(sender.stats.sources);
        self.retries = self.retries.saturating_add(sender.stats.retransmits);
        if sender.last_rtt_at_micros > self.at && sender.stats.smoothed_rtt_micros > 0 {
            self.at = sender.last_rtt_at_micros;
            self.rtt = sender.stats.smoothed_rtt_micros;
        }
    }
}

/// Numeric values are also local meter values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum Decision {
    /// No recent timing or insufficient traffic.
    #[default]
    Waiting = 0,
    /// No adjustment, including retries without sustained delay.
    Hold = 1,
    /// Two high-delay samples or reversal of a recent accelerated increase.
    Backoff = 2,
    /// Two consecutive low-delay samples.
    Recover = 3,
}

/// Latest local pacing gauges, in bits per second and microseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Observation {
    /// Hard local budget after any receiver drain limit.
    pub ceiling_bps: u64,
    /// Refill rate for the path, shared across its channels.
    pub effective_bps: u64,
    /// Recent low-water RTT.
    pub base_us: u64,
    /// Excess over the low-water RTT. This includes changes in reverse delay.
    pub excess_us: u64,
    /// Outcome of the latest window.
    pub decision: Decision,
}

/// One controller per wire direction. Zero means no finite pacing budget.
pub struct Controller {
    view: Observation,
    checked: u64,
    base_since: u64,
    previous: Sample,
    high: bool,
    low: bool,
    // Consecutive low-delay samples suitable for larger upward steps.
    clear: u8,
    // Rate before the first accelerated step, and time of the most recent
    // accelerated step. Ordinary additive recovery never installs a guard.
    rollback: Option<(u64, u64)>,
}

impl Controller {
    /// Start a new epoch with no history.
    pub fn new(now: u64, ceiling_bps: u64) -> Self {
        Self {
            view: Observation {
                ceiling_bps,
                effective_bps: ceiling_bps,
                ..Observation::default()
            },
            checked: now,
            base_since: now,
            previous: Sample::default(),
            high: false,
            low: false,
            clear: 0,
            rollback: None,
        }
    }

    /// Retain backoff across live budget changes. A new limit always applies immediately.
    pub fn set_ceiling(&mut self, now: u64, ceiling_bps: u64) {
        if self.view.ceiling_bps == ceiling_bps {
            return;
        }
        if ceiling_bps == 0 || self.view.ceiling_bps == 0 {
            *self = Self::new(now, ceiling_bps);
            return;
        }
        self.view.effective_bps = if self.view.effective_bps == self.view.ceiling_bps {
            ceiling_bps
        } else {
            self.view.effective_bps.min(ceiling_bps)
        };
        self.view.ceiling_bps = ceiling_bps;
        self.high = false;
        self.low = false;
        self.clear = 0;
        self.rollback = None;
        self.view.decision = Decision::Waiting;
    }

    /// Do no channel scans between samples.
    pub fn due(&self, now: u64) -> bool {
        self.view.ceiling_bps != 0 && now.saturating_sub(self.checked) >= INTERVAL
    }

    /// Read without advancing time.
    pub fn observation(&self) -> Observation {
        self.view
    }

    /// Return a new refill rate only when the target changed.
    pub fn update(&mut self, now: u64, sample: Sample) -> Option<u64> {
        if !self.due(now) || sample.at > now {
            return None;
        }
        let last = self.checked;
        self.checked = now;
        let sources = sample.sources.saturating_sub(self.previous.sources);
        let retries = sample.retries.saturating_sub(self.previous.retries);
        self.previous = sample;
        let v = &mut self.view;
        v.excess_us = 0;
        if sample.at <= last || now - sample.at > INTERVAL || sources < 8 {
            self.high = false;
            self.low = false;
            self.clear = 0;
            v.decision = Decision::Waiting;
            return None;
        }
        if now - last > 2 * INTERVAL {
            self.high = false;
            self.low = false;
            self.clear = 0;
        }
        // Age out an obsolete propagation delay after a route change.
        if v.base_us == 0
            || sample.rtt < v.base_us
            || now.saturating_sub(self.base_since) >= BASELINE_LIFETIME
        {
            v.base_us = sample.rtt;
            self.base_since = now;
            self.high = false;
            self.low = false;
            self.clear = 0;
        }
        v.excess_us = sample.rtt.saturating_sub(v.base_us);
        let threshold = (v.base_us / 3).max(15_000);
        let high = v.excess_us >= threshold;
        let low = v.excess_us <= threshold / 2;
        let old = v.effective_bps;
        v.decision = Decision::Hold;
        // The link may only have cleared between bursts. Undo speculative
        // increases on the first fresh high RTT for two seconds. The normal
        // two-sample rule applies again after rollback or expiry.
        if self
            .rollback
            .is_some_and(|(_, at)| now.saturating_sub(at) >= 2_000_000)
        {
            self.rollback = None;
        }
        if high && let Some((prior, _)) = self.rollback.take() {
            v.effective_bps = prior;
            v.decision = Decision::Backoff;
            self.high = false;
            self.low = false;
            self.clear = 0;
            return Some(prior);
        }
        if high && self.high {
            // A retry is only supporting evidence. Isolated loss is left to Swift.
            let severe = v.excess_us >= threshold.saturating_mul(2)
                || u128::from(retries) * 20 >= u128::from(sources);
            let floor = (v.ceiling_bps / 16).max(1_000_000).min(v.ceiling_bps);
            v.effective_bps = old
                .saturating_sub(old / if severe { 4 } else { 8 })
                .max(floor)
                .min(old);
            if v.effective_bps < old {
                v.decision = Decision::Backoff;
            }
            self.high = false;
        } else {
            self.high = high;
        }
        // Keep the initial probes small. A shallow queue can briefly drain
        // while the bottleneck is still present. Only accelerate after three
        // ordinary probes with continuous, retry-free timing under load.
        if low && old < v.ceiling_bps && retries == 0 && sources >= 32 && sample.rtt <= INTERVAL {
            self.clear = self.clear.saturating_add(1);
        } else {
            self.clear = 0;
        }
        if low && self.low {
            let divisor = match self.clear {
                0..=7 => 16,
                8..=9 => 8,
                _ => 4,
            };
            v.effective_bps = old
                .saturating_add((v.ceiling_bps / divisor).max(1))
                .min(v.ceiling_bps);
            if v.effective_bps > old {
                if divisor < 16 {
                    let prior = self.rollback.map_or(old, |(rate, _)| rate);
                    self.rollback = Some((prior, now));
                }
                v.decision = Decision::Recover;
            }
            self.low = false;
        } else {
            self.low = low;
        }
        (v.effective_bps != old).then_some(v.effective_bps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LIMIT: u64 = 80_000_000;
    fn tick(c: &mut Controller, i: u64, rtt: u64, retries: u64) -> Option<u64> {
        let at = i * INTERVAL;
        c.update(
            at,
            Sample {
                at,
                rtt,
                sources: i * 100,
                retries,
            },
        )
    }

    #[test]
    fn retries_without_queue_growth_and_isolated_spikes_hold_the_budget() {
        let mut c = Controller::new(0, LIMIT);
        for i in 1..=20 {
            let rtt = if i % 3 == 0 { 110_000 } else { 40_000 };
            assert_eq!(tick(&mut c, i, rtt, i * 35), None);
            assert_eq!(c.observation().effective_bps, LIMIT);
        }
    }

    #[test]
    fn sustained_delay_reduces_then_recovers_gradually() {
        let mut c = Controller::new(0, LIMIT);
        assert_eq!(tick(&mut c, 1, 40_000, 0), None);
        assert_eq!(tick(&mut c, 2, 60_000, 0), None);
        assert_eq!(tick(&mut c, 3, 60_000, 0), Some(70_000_000));
        assert_eq!(tick(&mut c, 4, 60_000, 5), None);
        assert_eq!(tick(&mut c, 5, 60_000, 10), Some(52_500_000));
        assert_eq!(c.observation().decision, Decision::Backoff);
        assert_eq!(tick(&mut c, 6, 40_000, 10), None);
        assert_eq!(tick(&mut c, 7, 40_000, 10), Some(57_500_000));
        assert_eq!(c.observation().decision, Decision::Recover);
        for i in 8..=24 {
            tick(&mut c, i, 40_000, 10);
        }
        assert_eq!(c.observation().effective_bps, LIMIT);
    }

    fn backed_off() -> Controller {
        let mut c = Controller::new(0, LIMIT);
        tick(&mut c, 1, 40_000, 0);
        for i in 2..=9 {
            tick(&mut c, i, 100_000, 0);
        }
        assert_eq!(c.observation().effective_bps, 25_312_500);
        c
    }

    #[test]
    fn sustained_clear_path_accelerates_after_three_small_steps_and_stops_at_budget() {
        let mut c = backed_off();
        for (step, target) in [
            30_312_500, 35_312_500, 40_312_500, 50_312_500, 70_312_500, LIMIT,
        ]
        .into_iter()
        .enumerate()
        {
            let i = 10 + 2 * step as u64;
            assert_eq!(tick(&mut c, i, 40_000, 0), None);
            assert_eq!(tick(&mut c, i + 1, 40_000, 0), Some(target));
        }
        assert_eq!(tick(&mut c, 22, 40_000, 0), None);
        assert_eq!(tick(&mut c, 23, 40_000, 0), None);
    }

    #[test]
    fn accelerated_recovery_loses_credit_on_retries_delay_idle_or_new_limits() {
        for event in 0..5 {
            let mut c = backed_off();
            for i in 10..=15 {
                tick(&mut c, i, 40_000, 0);
            }
            let old = c.observation().effective_bps;
            match event {
                0 => {
                    tick(&mut c, 16, 40_000, 1);
                }
                1 => {
                    tick(&mut c, 16, 90_000, 0);
                }
                2 => {
                    c.update(16 * INTERVAL, c.previous);
                }
                3 => {
                    c.set_ceiling(16 * INTERVAL, 60_000_000);
                }
                _ => {
                    tick(&mut c, 16, 50_000, 0);
                }
            }
            let retries = u64::from(event == 0);
            tick(&mut c, 17, 40_000, retries);
            tick(&mut c, 18, 40_000, retries);
            assert_eq!(
                c.observation().effective_bps,
                old + c.observation().ceiling_bps / 16
            );
        }
    }

    #[test]
    fn renewed_delay_during_acceleration_immediately_ends_the_ramp() {
        let mut c = backed_off();
        for i in 10..=17 {
            tick(&mut c, i, 40_000, 0);
        }
        assert_eq!(tick(&mut c, 18, 100_000, 0), Some(40_312_500));
        assert_eq!(c.observation().decision, Decision::Backoff);
        assert_eq!(tick(&mut c, 19, 100_000, 0), None);
        assert_eq!(tick(&mut c, 20, 100_000, 0), Some(30_234_375));
        assert_eq!(tick(&mut c, 21, 40_000, 0), None);
        assert_eq!(tick(&mut c, 22, 40_000, 0), Some(35_234_375));
    }

    #[test]
    fn rollback_expires_and_cannot_override_a_live_budget_change() {
        for action in 0..3 {
            let mut c = backed_off();
            for i in 10..=21 {
                tick(&mut c, i, 40_000, 0);
            }
            assert_eq!(c.observation().effective_bps, LIMIT);
            match action {
                0 => {
                    assert_eq!(tick(&mut c, 22, 40_000, 10), None);
                    assert_eq!(tick(&mut c, 23, 90_000, 10), Some(40_312_500));
                }
                1 => {
                    for i in 22..29 {
                        tick(&mut c, i, 40_000, 0);
                    }
                    assert_eq!(tick(&mut c, 29, 90_000, 0), None);
                    assert_eq!(tick(&mut c, 30, 90_000, 0), Some(60_000_000));
                }
                _ => {
                    c.set_ceiling(21 * INTERVAL, 12_000_000);
                    assert_eq!(tick(&mut c, 22, 90_000, 0), None);
                    assert_eq!(c.observation().effective_bps, 12_000_000);
                }
            }
        }
    }

    #[test]
    fn stale_future_and_sparse_timing_cannot_move_the_rate() {
        let mut c = Controller::new(0, LIMIT);
        tick(&mut c, 1, 40_000, 0);
        tick(&mut c, 2, 100_000, 0);
        let old = c.observation();
        let mut s = Sample {
            at: 4 * INTERVAL,
            rtt: 100_000,
            sources: 300,
            retries: 60,
        };
        assert_eq!(c.update(3 * INTERVAL, s), None);
        assert_eq!(c.observation(), old);
        s.at = 2 * INTERVAL;
        assert_eq!(c.update(3 * INTERVAL, s), None);
        assert_eq!(c.observation().decision, Decision::Waiting);
        assert_eq!(tick(&mut c, 4, 100_000, 90), None);
        s.at = 5 * INTERVAL;
        s.sources = 401;
        assert_eq!(c.update(s.at, s), None);
        assert_eq!(tick(&mut c, 6, 100_000, 120), None);
        assert_eq!(tick(&mut c, 7, 100_000, 150), Some(60_000_000));
        assert_eq!(c.update(8 * INTERVAL, Sample { sources: 800, ..s }), None);
        assert_eq!(tick(&mut c, 9, 40_000, 150), None);
        assert_eq!(c.observation().effective_bps, 60_000_000);
    }

    #[test]
    fn limits_reconcile_immediately_and_zero_disables_adaptation() {
        let mut c = Controller::new(0, LIMIT);
        tick(&mut c, 1, 40_000, 0);
        for i in 2..=35 {
            tick(&mut c, i, 100_000, 0);
        }
        assert_eq!(c.observation().effective_bps, LIMIT / 16);
        c.set_ceiling(36 * INTERVAL, LIMIT * 2);
        assert_eq!(c.observation().effective_bps, LIMIT / 16);
        c.set_ceiling(37 * INTERVAL, 500_000);
        assert_eq!(c.observation().effective_bps, 500_000);
        c.set_ceiling(38 * INTERVAL, 0);
        assert!(!c.due(u64::MAX));
        c.set_ceiling(39 * INTERVAL, LIMIT);
        assert_eq!(c.observation().base_us, 0);
        assert_eq!(c.observation().effective_bps, LIMIT);
    }

    #[test]
    fn other_channels_contribute_work_but_stale_timing_is_excluded() {
        let mut current = crate::SenderObservation {
            last_rtt_at_micros: INTERVAL,
            ..Default::default()
        };
        current.stats.sources = 500;
        current.stats.smoothed_rtt_micros = 40_000;
        let mut idle = current;
        idle.last_rtt_at_micros = 1;
        idle.stats.smoothed_rtt_micros = 999_000;
        let mut s = Sample::default();
        s.add(&current);
        s.add(&idle);
        assert_eq!((s.sources, s.at, s.rtt), (1000, INTERVAL, 40_000));
    }
}
