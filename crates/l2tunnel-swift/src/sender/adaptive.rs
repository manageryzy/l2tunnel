//! Sender-local adaptive repairs. The session owner decides if the peer
//! supports adaptation. Source numbering and the negotiated floor stay fixed.

use super::Sender;
type Ratio = (u32, u32);

// Four seconds at the fastest positive-FEC sampling cadence. This is
// independent evidence for retiring stale oscillation penalties, not a timer.
const RAW_SETTLED_WINDOWS: u8 = 16;

const ADAPTIVE_FEC_TIERS: &[Ratio] = &[
    (1, 8), // 11.1% redundancy
    (1, 6), // 14.3% redundancy
    (1, 4), // 20.0% redundancy
    (1, 3), // 25.0% redundancy
    (1, 2), // 33.3% redundancy
    (2, 3), // 40.0% redundancy
    (3, 4), // 42.9% redundancy
    (1, 1), // 50.0% redundancy
    (5, 4), // 55.6% redundancy
    (3, 2), // 60.0% redundancy
];

fn fec_ratio_ge(a: Ratio, b: Ratio) -> bool {
    u64::from(a.0) * u64::from(b.1) >= u64::from(b.0) * u64::from(a.1)
}

fn fec_ratio_gt(a: Ratio, b: Ratio) -> bool {
    u64::from(a.0) * u64::from(b.1) > u64::from(b.0) * u64::from(a.1)
}

fn fec_step_up(cur: Ratio, steps: usize) -> Ratio {
    if steps == 0 {
        return cur;
    }
    match ADAPTIVE_FEC_TIERS
        .iter()
        .position(|&tier| fec_ratio_gt(tier, cur))
    {
        Some(first_higher) => {
            let target = first_higher
                .saturating_add(steps - 1)
                .min(ADAPTIVE_FEC_TIERS.len() - 1);
            ADAPTIVE_FEC_TIERS[target]
        }
        None => cur,
    }
}

fn fec_step_down(cur: Ratio, base: Ratio) -> Ratio {
    let lower = ADAPTIVE_FEC_TIERS
        .iter()
        .rev()
        .copied()
        .find(|&tier| fec_ratio_gt(cur, tier))
        .unwrap_or(base);
    if fec_ratio_ge(lower, base) {
        lower
    } else {
        base
    }
}

#[derive(Clone, Copy)]
struct Sample {
    sources: u64,
    retransmits: u64,
    retried_sources: u64,
    reports: u64,
    missing: u64,
    acked: u64,
}

impl Sample {
    fn read(sender: &Sender) -> Self {
        let (reports, missing) = sender.feedback_missing_totals();
        let stats = sender.stats();
        Self {
            sources: stats.sources,
            retransmits: stats.retransmits,
            retried_sources: sender.flight.map_or(0, |flight| flight.retried_sources),
            acked: sender.acked,
            reports,
            missing,
        }
    }
}

/// Explanation of the most recent eligible sender window. Numeric values are
/// also exported as local meter gauges.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum FecDecision {
    /// No eligible sample since installation.
    #[default]
    Waiting = 0,
    /// No change warranted by the latest measurements.
    Hold = 1,
    /// Residual retries required a higher repair tier.
    Increase = 2,
    /// Peer reports still show substantial gaps.
    Gaps = 3,
    /// Ordinary cooldown completed.
    Decrease = 4,
    /// Fresh clean acknowledgments justified a reversible reduction.
    Probe = 5,
    /// New distress reversed the preceding probe.
    Rollback = 6,
    /// Feedback did not advance the cumulative ACK.
    NoProgress = 7,
}

/// Local, directional evidence for one decision. Retries include extra copies
/// and missing symbols can recur across reports. Neither is a wire loss rate.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FecObservation {
    /// Last eligible window's decision.
    pub decision: FecDecision,
    /// Newly emitted sources.
    pub sources: u64,
    /// Retransmissions per thousand sources.
    pub retry_permille: u64,
    /// RawPacket only. First accepted retries per thousand new sources.
    /// Retries and sources may fall in different measurement windows.
    pub source_retry_permille: Option<u64>,
    /// Accepted feedback blocks.
    pub reports: u64,
    /// Sum of missing counts across those blocks.
    pub missing: u64,
    /// Cumulative ACK advance in sources.
    pub acknowledged: u64,
    /// Wall time covered by this sample in the injected clock.
    pub interval_us: u64,
    /// Number of eligible windows since this controller was installed.
    pub windows: u64,
    /// Eligible low-pressure windows credited toward the next reduction.
    pub clean_windows: u8,
    /// Strong RawPacket recovery evidence after subtracting minor retry noise.
    pub settled_windows: u8,
    /// Required credit for the next reduction.
    pub downstep_threshold: u8,
    /// Peer requested at least one symbol beyond the active coding window.
    pub past_window: bool,
    /// Feedback indicated substantial outstanding gaps in this window.
    pub gaps: bool,
}

/// Loss controller for one sender. Construct a fresh controller after replacing
/// the sender or installing a new negotiated repair floor.
pub struct AdaptiveFec {
    base: Ratio,
    last: Sample,
    checked_at: u64,
    clean_windows: u8,
    settled_windows: u8,
    lossy_windows: u8,
    downstep_threshold: u8,
    stepped_down_recently: bool,
    sampled_at: u64,
    pristine: u8,
    clear_micros: u64,
    recovery_probes: bool,
    probe_from: Option<Ratio>,
    observation: FecObservation,
}

impl AdaptiveFec {
    /// Start at the sender's current validated ratio. Exclude earlier traffic.
    pub fn new(now_micros: u64, sender: &Sender) -> Self {
        Self {
            base: sender.repair_ratio(),
            last: Sample::read(sender),
            checked_at: now_micros,
            clean_windows: 0,
            settled_windows: 0,
            lossy_windows: 0,
            downstep_threshold: 8,
            stepped_down_recently: false,
            sampled_at: now_micros,
            pristine: 0,
            clear_micros: 0,
            recovery_probes: false,
            probe_from: None,
            observation: FecObservation {
                downstep_threshold: 8,
                ..FecObservation::default()
            },
        }
    }

    /// Experimental early reductions for controlled comparisons. Later bursts
    /// can incur longer delivery stalls. Neither runtime enables this by default.
    #[must_use]
    pub fn with_recovery_probes(mut self) -> Self {
        self.recovery_probes = true;
        self
    }

    /// Inspect the latest decision without advancing the controller.
    pub const fn observation(&self) -> FecObservation {
        self.observation
    }

    /// Sample cumulative statistics at most once per interval. A short window
    /// accumulates more sources before it can influence the repair budget.
    pub fn update(&mut self, now_micros: u64, sender: &mut Sender) {
        let cur = sender.repair_ratio();
        let interval = if cur.0 == 0 { 50_000 } else { 250_000 };
        if now_micros.saturating_sub(self.checked_at) < interval {
            return;
        }
        self.checked_at = now_micros;
        let sample = Sample::read(sender);
        let sources = sample.sources.saturating_sub(self.last.sources);
        let retries = sample.retransmits.saturating_sub(self.last.retransmits);
        let first_retries = sender.flight.as_ref().map(|_| {
            sample
                .retried_sources
                .saturating_sub(self.last.retried_sources)
        });
        let pressure = first_retries.unwrap_or(retries);
        let minimum = if cur.0 == 0 {
            48
        } else if pressure >= 6 {
            24
        } else {
            256
        };
        if sources < minimum {
            return;
        }
        let reports = sample.reports.saturating_sub(self.last.reports);
        let missing = sample.missing.saturating_sub(self.last.missing);
        let acknowledged = sample.acked.saturating_sub(self.last.acked);
        let interval_us = now_micros.saturating_sub(self.sampled_at);
        self.sampled_at = now_micros;
        self.last = sample;
        let gaps = reports >= 4 && u128::from(missing) * 2 >= u128::from(reports) * 5;
        let past_window = sender
            .flight
            .as_mut()
            .is_some_and(|flight| std::mem::take(&mut flight.past_window_request));
        let residual = retries.saturating_mul(1000) / sources;
        let mut window = FecObservation {
            sources,
            reports,
            missing,
            acknowledged,
            interval_us,
            retry_permille: residual,
            source_retry_permille: first_retries.map(|n| n.saturating_mul(1000) / sources),
            decision: FecDecision::Hold,
            windows: self.observation.windows.saturating_add(1),
            clean_windows: 0,
            settled_windows: 0,
            downstep_threshold: 0,
            past_window,
            gaps,
        };
        let next = self.decide(
            cur,
            pressure,
            gaps,
            past_window,
            sender.stats().smoothed_rtt_micros,
            &mut window,
        );
        if next != cur {
            self.settled_windows = 0;
        }
        window.clean_windows = self.clean_windows;
        window.settled_windows = self.settled_windows;
        window.downstep_threshold = self.downstep_threshold;
        self.observation = window;
        if next != cur {
            // Only the validated floor and the fixed tiers can be installed.
            sender.install_repair_ratio(next.0, next.1);
        }
    }

    // Normal eight-window recovery and all upward rules remain available.
    // During extended backoff one residual retry can otherwise erase up to
    // 63 good windows. Only accept sustained, substantial *fresh* progress
    // on an active RawPacket flight, without old holes or repeat pressure.
    fn observe_raw_recovery(&mut self, cur: Ratio, w: &FecObservation) {
        let Some(first) = w.source_retry_permille else {
            return;
        };
        let at_floor = cur == self.base;
        let credible = self.base.0 > 0
            && !self.recovery_probes
            && (at_floor || fec_ratio_ge(cur, (1, 2)))
            && w.sources >= 256
            && w.interval_us <= 1_000_000
            && w.reports >= 4
            && w.acknowledged >= w.sources.div_ceil(2)
            && !w.past_window
            && w.missing <= w.reports;
        self.settled_windows = if !credible || first >= 15 || w.retry_permille >= 30 {
            0
        } else if first < 5 && w.retry_permille < 15 {
            self.settled_windows
                .saturating_add(1)
                .min(RAW_SETTLED_WINDOWS)
        } else {
            // A little recent noise cannot complete a reduction. Charge
            // two extra clean samples instead of erasing all evidence.
            self.settled_windows.saturating_sub(2)
        };
        if self.settled_windows == RAW_SETTLED_WINDOWS {
            self.downstep_threshold = 8;
            if at_floor {
                // A new loss episode after a settled floor is not a failed probe.
                self.stepped_down_recently = false;
            }
        }
    }

    fn decide(
        &mut self,
        cur: Ratio,
        retries: u64,
        gaps: bool,
        past_window: bool,
        rtt: u64,
        w: &mut FecObservation,
    ) -> Ratio {
        self.observe_raw_recovery(cur, w);
        let progressing = w.reports > 0 && w.acknowledged > 0;
        let residual = w.source_retry_permille.unwrap_or(w.retry_permille);
        // Do not interpret an idle interval, repeated ACKs or a lost feedback
        // direction as recovery. Upward retry pressure remains actionable.
        let pristine = self.recovery_probes
            && progressing
            && w.reports >= 4
            && w.acknowledged >= 64
            && w.missing == 0
            && retries == 0
            && w.retry_permille == 0
            && w.interval_us <= 1_000_000;
        // Keep the ordinary cooldown through an initial quiet period. Short
        // respites between bursts can have perfect ACKs. Only continuous
        // evidence counts, including across ordinary one-tier reductions.
        const CLEAR_GUARD_US: u64 = 10_000_000;
        if pristine && fec_ratio_gt(cur, self.base) {
            self.clear_micros = self.clear_micros.saturating_add(w.interval_us);
        } else {
            self.clear_micros = 0;
            self.pristine = 0;
        }
        if let Some(previous) = self.probe_from {
            if retries > 0 || gaps {
                self.probe_from = None;
                self.clean_windows = 0;
                self.lossy_windows = 0;
                self.stepped_down_recently = false;
                self.downstep_threshold = 16;
                w.decision = FecDecision::Rollback;
                // Severe renewed loss must still be able to jump two tiers.
                return if residual >= 120 {
                    fec_step_up(cur, 2)
                } else {
                    previous
                };
            }
            if progressing {
                self.probe_from = None;
            }
        }
        if !progressing && residual < 5 {
            self.clean_windows = 0;
            self.lossy_windows = 0;
            w.decision = FecDecision::NoProgress;
            return cur;
        }
        // Only accelerate a clean return to an existing positive floor.
        // Respect the ordinary longer cooldown after an oscillation.
        if pristine
            && self.base.0 > 0
            && fec_ratio_gt(cur, self.base)
            && self.downstep_threshold == 8
        {
            self.pristine = self.pristine.saturating_add(1);
            if self.pristine >= 3 && self.clear_micros >= CLEAR_GUARD_US {
                self.pristine = 0;
                self.clean_windows = 0;
                self.lossy_windows = 0;
                self.probe_from = Some(cur);
                self.stepped_down_recently = true;
                w.decision = FecDecision::Probe;
                return fec_step_down(cur, self.base);
            }
        }
        // Raw traffic changing direction can finish a flight of retransmits
        // in a window with very few new sources. Once at 1/3, ask for a
        // second pressured sample before adding more repair traffic. A
        // stalled receiver or severe loss still warrants an immediate jump.
        let confirm = w.source_retry_permille.is_some() && progressing && fec_ratio_ge(cur, (1, 3));
        // Recent requests can race a repair already in flight. Hold the
        // bulk rate in that case. At less than half a warm flight per
        // measured RTT, a repair may take longer to form than to return a
        // NACK. Let two consecutive such samples buy one tier up to 1/2.
        // This uses only the local send rate, never inner packet contents.
        let sparse = rtt >= 15_000
            && w.interval_us <= 1_000_000
            && w.reports >= 4
            && !fec_ratio_ge(cur, (1, 2))
            && u128::from(w.sources) * u128::from(rtt)
                < u128::from(w.interval_us) * (super::flight::WARM_SOURCES / 2) as u128;
        if confirm && !past_window && !gaps && !sparse && (15..120).contains(&residual) {
            self.clean_windows = 0;
            self.lossy_windows = 0;
            return cur;
        }
        if confirm && w.interval_us > 1_000_000 {
            self.lossy_windows = 0;
        }
        let next = self.select(cur, retries, residual, gaps, rtt, confirm);
        if next != cur {
            self.pristine = 0;
            w.decision = if fec_ratio_gt(next, cur) {
                FecDecision::Increase
            } else {
                FecDecision::Decrease
            };
        } else if gaps {
            w.decision = FecDecision::Gaps;
        }
        next
    }

    fn select(
        &mut self,
        cur: Ratio,
        d_retx: u64,
        residual_permille: u64,
        gaps: bool,
        rtt: u64,
        confirm: bool,
    ) -> Ratio {
        let base = self.base;
        // Require at least 3 retransmits before leaving 0/8 so an isolated stray drop
        // on a clean policed LAN does not engage persistent FEC overhead. On low-RTT
        // LANs (<15 ms), also require two consecutive lossy windows so a brief Startup
        // burst against a hard policer never locks in repair overhead, and cap the
        // initial jump from 0/8 at 1/4 until sustained loss is confirmed over 250 ms.
        let low_rtt_lan = rtt > 0 && rtt < 15_000;
        let from_zero_noise = cur.0 == 0 && (d_retx < 3 || residual_permille < 20);
        let (new_num, new_den): Ratio = if from_zero_noise {
            self.lossy_windows = 0;
            self.clean_windows = self.clean_windows.saturating_add(1);
            (0, base.1)
        } else if cur.0 == 0 {
            self.clean_windows = 0;
            self.lossy_windows = self.lossy_windows.saturating_add(1);
            if low_rtt_lan && self.lossy_windows < 2 {
                (0, base.1)
            } else if !low_rtt_lan && residual_permille >= 250 {
                (1, 2)
            } else if residual_permille >= 35 {
                (1, 4)
            } else {
                (1, 6)
            }
        } else if residual_permille >= 120 {
            // Persistent retries despite active repair warrant a two-tier increase.
            self.clean_windows = 0;
            self.lossy_windows = 0;
            fec_step_up(cur, 2)
        } else if residual_permille >= 35 && !confirm {
            // Sustained residual ARQ despite active FEC: step up monotonically
            // (never slash FEC downward while ARQ loss persists).
            self.clean_windows = 0;
            self.lossy_windows = 0;
            fec_step_up(cur, 1)
        } else if residual_permille >= 15 {
            // Persistent moderate ARQ leakage: hold on first window, then step up
            // one tier if leakage continues across two consecutive windows.
            self.clean_windows = 0;
            self.lossy_windows = self.lossy_windows.saturating_add(1);
            if self.lossy_windows >= 2 {
                self.lossy_windows = 0;
                fec_step_up(cur, 1)
            } else if fec_ratio_ge(cur, (1, 6)) {
                cur
            } else {
                (1, 6)
            }
        } else if residual_permille >= 5 {
            self.clean_windows = 0;
            self.lossy_windows = 0;
            if fec_ratio_ge(cur, (1, 8)) {
                cur
            } else {
                (1, 8)
            }
        } else {
            self.lossy_windows = 0;
            if gaps {
                // Active FEC is currently absorbing substantial in-window erasures
                // (>= 2.5 unsolved symbols on average): hold steady instead of
                // probing down into a multi-RTT HoL stall.
                self.clean_windows = 0;
                cur
            } else {
                self.clean_windows = self.clean_windows.saturating_add(1);
                if self.clean_windows >= self.downstep_threshold
                    || (self.settled_windows == RAW_SETTLED_WINDOWS && cur != base)
                {
                    self.clean_windows = 0;
                    // Step down one tier at a time so lossy links where FEC absorbed loss
                    // do not oscillate sharply to baseline.
                    let down = fec_step_down(cur, base);
                    if fec_ratio_gt(cur, down) {
                        // A clean full cooldown after a prior downstep confirms the path
                        // is genuinely recovering; relax the cooldown back toward baseline.
                        if self.stepped_down_recently {
                            self.downstep_threshold = (self.downstep_threshold / 2).max(8);
                        }
                        self.stepped_down_recently = true;
                    }
                    down
                } else {
                    cur
                }
            }
        };
        // Only lengthen cooldown when stepping down caused loss to reappear (oscillation
        // dampening), not during the initial monotonic climb to match high path loss.
        let stepping_up = fec_ratio_gt((new_num, new_den), cur);
        if stepping_up {
            if cur.0 > 0 && self.stepped_down_recently {
                self.downstep_threshold = self.downstep_threshold.saturating_mul(2).clamp(8, 64);
            }
            self.stepped_down_recently = false;
        }
        // Never go below the negotiated baseline ratio (cross-multiply to compare).
        if fec_ratio_ge((new_num, new_den), base) {
            (new_num, new_den)
        } else {
            base
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Result<(AdaptiveFec, Sender), crate::Error> {
        let sender = Sender::new(crate::Config {
            datagram_bytes: 1280,
            window: 64,
            repair_numerator: 1,
            repair_denominator: 4,
            flow_sources: 4096,
            queue_bytes: 65536,
            max_packet: 1400,
            flush_micros: 250,
            feedback_micros: 1000,
            tail_micros: 2000,
            min_rto_micros: 8000,
            max_rto_micros: 1_000_000,
        })?;
        Ok((AdaptiveFec::new(0, &sender).with_recovery_probes(), sender))
    }

    fn window(
        policy: &mut AdaptiveFec,
        tx: &mut Sender,
        retries: u64,
        advance: u64,
        missing: u64,
    ) -> FecDecision {
        tx.stats.sources += 300;
        tx.stats.retransmits += retries;
        tx.feedback_samples += 8;
        tx.feedback_missing_sum += missing;
        tx.acked += advance;
        policy.update(policy.checked_at + 250_000, tx);
        policy.observation().decision
    }

    #[test]
    fn raw_repairs_confirm_transient_pressure_after_reaching_one_third() -> Result<(), crate::Error>
    {
        let (mut policy, mut tx) = fixture()?;
        tx.enable_raw_recovery();
        let mut sample = |retries, advance| {
            if let Some(flight) = tx.flight.as_mut() {
                flight.retried_sources += retries;
                flight.past_window_request = retries > 0;
            }
            let action = window(&mut policy, &mut tx, 2 * retries, advance, 0);
            (action, tx.repair_ratio())
        };
        assert_eq!(sample(12, 300), (FecDecision::Increase, (1, 3)));
        assert_eq!(sample(12, 300), (FecDecision::Hold, (1, 3)));
        assert_eq!(sample(0, 300), (FecDecision::Hold, (1, 3)));
        assert_eq!(sample(12, 300), (FecDecision::Hold, (1, 3)));
        assert_eq!(sample(12, 300), (FecDecision::Increase, (1, 2)));
        assert_eq!(sample(36, 300), (FecDecision::Increase, (3, 4)));
        assert_eq!(sample(12, 0), (FecDecision::Increase, (1, 1)));
        Ok(())
    }

    #[test]
    fn raw_active_coding_does_not_ratchet_up_on_sparse_repeats() -> Result<(), crate::Error> {
        let (mut policy, mut tx) = fixture()?;
        tx.enable_raw_recovery();
        let mut sample = |old, missing, retries| {
            if let Some(flight) = tx.flight.as_mut() {
                flight.retried_sources += retries;
                flight.past_window_request |= old;
            }
            let action = window(&mut policy, &mut tx, 2 * retries, 300, missing);
            assert!(!tx.flight.is_some_and(|flight| flight.past_window_request));
            (action, tx.repair_ratio())
        };
        assert_eq!(sample(false, 0, 12), (FecDecision::Increase, (1, 3)));
        assert_eq!(sample(true, 0, 12), (FecDecision::Hold, (1, 3)));
        for _ in 0..12 {
            assert_eq!(sample(false, 1, 12), (FecDecision::Hold, (1, 3)));
        }
        // Sustained unsolved gaps or a severe burst still warrant an increase.
        assert_eq!(sample(false, 20, 12), (FecDecision::Gaps, (1, 3)));
        assert_eq!(sample(false, 20, 12), (FecDecision::Increase, (1, 2)));
        assert_eq!(sample(false, 1, 36), (FecDecision::Increase, (3, 4)));
        Ok(())
    }

    #[test]
    fn sparse_raw_retries_need_confirmation_and_stop_at_half() -> Result<(), crate::Error> {
        let (mut policy, mut tx) = fixture()?;
        tx.enable_raw_recovery();
        tx.stats.smoothed_rtt_micros = 60_000;
        let mut sample = |sources, first| {
            tx.stats.sources += sources;
            tx.stats.retransmits += first * 2;
            tx.acked += sources;
            tx.feedback_samples += 8;
            tx.feedback_missing_sum += 1;
            if let Some(flight) = tx.flight.as_mut() {
                flight.retried_sources += first;
            }
            policy.update(policy.checked_at + 250_000, &mut tx);
            (policy.observation().decision, tx.repair_ratio())
        };
        assert_eq!(sample(300, 12), (FecDecision::Increase, (1, 3)));
        assert_eq!(sample(300, 6), (FecDecision::Hold, (1, 3)));
        // At 60 ms, 1,067 sources per 250 ms exceed half the warm flight.
        for _ in 0..3 {
            assert_eq!(sample(1067, 22), (FecDecision::Hold, (1, 3)));
        }
        assert_eq!(sample(300, 6), (FecDecision::Hold, (1, 3)));
        assert_eq!(sample(300, 6), (FecDecision::Increase, (1, 2)));
        for _ in 0..4 {
            assert_eq!(sample(300, 6), (FecDecision::Hold, (1, 2)));
        }
        Ok(())
    }

    #[test]
    fn normal_policy_preserves_cooldown_even_after_long_quiet_periods() -> Result<(), crate::Error>
    {
        let (_, mut tx) = fixture()?;
        let mut policy = AdaptiveFec::new(0, &tx);
        for _ in 0..4 {
            window(&mut policy, &mut tx, 40, 300, 0);
        }
        assert_eq!(tx.repair_ratio(), (3, 2));
        for i in 1..=56 {
            let expected = if i % 8 == 0 {
                FecDecision::Decrease
            } else {
                FecDecision::Hold
            };
            assert_eq!(window(&mut policy, &mut tx, 0, 300, 0), expected);
        }
        assert_eq!(tx.repair_ratio(), (1, 4));
        Ok(())
    }

    #[test]
    fn clean_recovery_requires_progress_and_rolls_back_on_renewed_pressure()
    -> Result<(), crate::Error> {
        for (retries, missing) in [(0, 20), (1, 0), (40, 0)] {
            let (mut policy, mut tx) = fixture()?;
            assert_eq!(
                window(&mut policy, &mut tx, 40, 300, 0),
                FecDecision::Increase
            );
            assert_eq!(tx.repair_ratio(), (1, 2));
            for _ in 0..10 {
                assert_eq!(
                    window(&mut policy, &mut tx, 0, 0, 0),
                    FecDecision::NoProgress
                );
            }
            assert_eq!(tx.repair_ratio(), (1, 2));
            // At 500 ms per eligible sample the first two reductions
            // follow the normal eight-window rule before a guarded probe.
            for _ in 0..2 {
                window(&mut policy, &mut tx, 40, 300, 0);
            }
            assert_eq!(tx.repair_ratio(), (5, 4));
            for i in 1..=19 {
                policy.update(policy.checked_at + 250_000, &mut tx);
                let expected = if i % 8 == 0 {
                    FecDecision::Decrease
                } else {
                    FecDecision::Hold
                };
                assert_eq!(window(&mut policy, &mut tx, 0, 300, 0), expected);
            }
            assert_eq!(tx.repair_ratio(), (3, 4));
            policy.update(policy.checked_at + 250_000, &mut tx);
            assert_eq!(window(&mut policy, &mut tx, 0, 300, 0), FecDecision::Probe);
            assert_eq!(tx.repair_ratio(), (2, 3));
            assert_eq!(
                window(&mut policy, &mut tx, retries, 300, missing),
                FecDecision::Rollback
            );
            let restored = tx.repair_ratio();
            assert_eq!(restored, if retries == 40 { (1, 1) } else { (3, 4) });
            for _ in 0..15 {
                assert_eq!(window(&mut policy, &mut tx, 0, 300, 0), FecDecision::Hold);
            }
            assert_eq!(
                window(&mut policy, &mut tx, 0, 300, 0),
                FecDecision::Decrease
            );
        }
        Ok(())
    }

    #[test]
    fn elapsed_time_and_weak_evidence_cannot_complete_fast_probe() -> Result<(), crate::Error> {
        let (mut policy, mut tx) = fixture()?;
        window(&mut policy, &mut tx, 40, 300, 0);
        for _ in 0..2 {
            window(&mut policy, &mut tx, 0, 300, 0);
        }
        policy.update(5_000_000, &mut tx);
        assert_eq!(window(&mut policy, &mut tx, 0, 300, 0), FecDecision::Hold);
        assert_eq!(window(&mut policy, &mut tx, 0, 300, 1), FecDecision::Hold);
        assert_eq!(window(&mut policy, &mut tx, 0, 300, 0), FecDecision::Hold);
        assert_eq!(policy.clear_micros, 250_000);
        let before = policy.observation();
        policy.update(2, &mut tx);
        assert_eq!(before, policy.observation());
        assert_eq!(tx.repair_ratio(), (1, 2));
        Ok(())
    }

    fn raw_window(
        policy: &mut AdaptiveFec,
        sender: &mut Sender,
        first: u64,
        advance: u64,
        missing: u64,
    ) -> FecDecision {
        if let Some(flight) = sender.flight.as_mut() {
            flight.retried_sources += first;
        }
        window(policy, sender, first * 2, advance, missing)
    }

    fn oscillating_raw() -> Result<(AdaptiveFec, Sender), crate::Error> {
        let (_, mut sender) = fixture()?;
        sender.enable_raw_recovery();
        sender.set_repair_ratio(1, 3)?;
        let mut policy = AdaptiveFec::new(0, &sender);
        assert_eq!(policy.observation().windows, 0);
        assert_eq!(policy.observation().downstep_threshold, 8);
        for _ in 0..3 {
            raw_window(&mut policy, &mut sender, 40, 300, 0);
        }
        assert_eq!(sender.repair_ratio(), (3, 2));
        for threshold in [8, 16, 32] {
            for _ in 0..threshold {
                // Mild, persistent in-window gaps qualify for ordinary
                // cooldown, not for early retirement of backoff.
                raw_window(&mut policy, &mut sender, 0, 300, 12);
            }
            assert_eq!(sender.repair_ratio(), (5, 4));
            raw_window(&mut policy, &mut sender, 40, 300, 0);
            assert_eq!(sender.repair_ratio(), (3, 2));
            assert_eq!(policy.downstep_threshold, threshold * 2);
        }
        Ok((policy, sender))
    }

    #[test]
    fn strong_ack_progress_retires_old_raw_backoff_one_tier_at_a_time() -> Result<(), crate::Error>
    {
        let (mut policy, mut sender) = oscillating_raw()?;
        let initial = policy.observation().windows;
        for _ in 0..15 {
            assert_eq!(
                raw_window(&mut policy, &mut sender, 0, 300, 0),
                FecDecision::Hold
            );
        }
        // 2/300 is above the usual five-per-thousand cut-off.
        assert_eq!(
            raw_window(&mut policy, &mut sender, 2, 300, 0),
            FecDecision::Hold
        );
        assert_eq!(policy.observation().settled_windows, 13);
        assert_eq!(policy.observation().clean_windows, 0);
        for _ in 0..2 {
            assert_eq!(
                raw_window(&mut policy, &mut sender, 0, 300, 0),
                FecDecision::Hold
            );
        }
        assert_eq!(
            raw_window(&mut policy, &mut sender, 0, 300, 0),
            FecDecision::Decrease
        );
        assert_eq!(sender.repair_ratio(), (5, 4));
        assert_eq!(policy.observation().windows, initial + 19);
        assert_eq!(policy.observation().downstep_threshold, 8);
        assert_eq!(
            raw_window(&mut policy, &mut sender, 40, 300, 0),
            FecDecision::Increase
        );
        assert_eq!(sender.repair_ratio(), (3, 2));
        assert_eq!(policy.downstep_threshold, 16);
        Ok(())
    }

    #[test]
    fn weak_feedback_or_an_idle_period_cannot_retire_raw_backoff() -> Result<(), crate::Error> {
        for case in 0..8 {
            let (mut policy, mut sender) = oscillating_raw()?;
            for _ in 0..15 {
                raw_window(&mut policy, &mut sender, 0, 300, 0);
            }
            let mut advance = 300;
            let mut first = 0;
            let mut missing = 0;
            match case {
                0 => advance = 0,
                1 => advance = 149,
                2 => missing = 9,
                3 => first = 5,
                4 => {
                    policy.update(policy.checked_at + 8_000_000, &mut sender);
                    assert_eq!(policy.observation().settled_windows, 15);
                }
                5 => {
                    if let Some(flight) = sender.flight.as_mut() {
                        flight.past_window_request = true;
                    }
                }
                6 => sender.stats.retransmits += 9,
                _ => {
                    sender.stats.sources += 300;
                    sender.acked += 300;
                    policy.update(policy.checked_at + 250_000, &mut sender);
                    assert_eq!(policy.observation().decision, FecDecision::NoProgress);
                    assert_eq!(policy.observation().settled_windows, 0);
                    continue;
                }
            }
            raw_window(&mut policy, &mut sender, first, advance, missing);
            assert_eq!(policy.observation().settled_windows, 0);
            assert_eq!(policy.downstep_threshold, 64);
            assert_eq!(sender.repair_ratio(), (3, 2));
        }
        Ok(())
    }

    #[test]
    fn settled_floor_does_not_pin_backoff_to_unrelated_later_loss() -> Result<(), crate::Error> {
        let (mut policy, mut sender) = oscillating_raw()?;
        for _ in 0..72 {
            raw_window(&mut policy, &mut sender, 0, 300, 0);
        }
        assert_eq!(sender.repair_ratio(), (1, 3));
        assert_eq!(
            raw_window(&mut policy, &mut sender, 40, 0, 0),
            FecDecision::Increase
        );
        assert_eq!(sender.repair_ratio(), (2, 3));
        assert_eq!(policy.downstep_threshold, 8);
        Ok(())
    }

    #[test]
    fn tiers_stop_at_ceiling_and_negotiated_floor() {
        assert_eq!(fec_step_up((1, 4), 1), (1, 3));
        assert_eq!(fec_step_up((1, 4), 2), (1, 2));
        assert_eq!(fec_step_up((1, 2), 1), (2, 3));
        assert_eq!(fec_step_up((2, 3), 1), (3, 4));
        assert_eq!(fec_step_up((3, 4), 1), (1, 1));
        assert_eq!(fec_step_up((1, 1), 1), (5, 4));
        assert_eq!(fec_step_up((5, 4), 1), (3, 2));
        assert_eq!(fec_step_up((3, 2), 1), (3, 2));
        assert_eq!(fec_step_down((3, 2), (1, 4)), (5, 4));
        assert_eq!(fec_step_down((5, 4), (1, 4)), (1, 1));
        assert_eq!(fec_step_down((1, 1), (1, 4)), (3, 4));
        assert_eq!(fec_step_down((1, 3), (1, 4)), (1, 4));
        assert_eq!(fec_step_down((1, 4), (1, 4)), (1, 4));
        assert_eq!(fec_step_down((1, 6), (0, 8)), (1, 8));
        assert_eq!(fec_step_down((1, 8), (0, 8)), (0, 8));

        assert_eq!(fec_step_down((1, 3), (2, 7)), (2, 7));
        assert_eq!(fec_step_up((2, 1), 2), (2, 1));
    }
}
