//! Sender-local adaptive repairs. The session owner decides if the peer
//! supports adaptation. Source numbering and the negotiated floor stay fixed.

use super::Sender;
type Ratio = (u32, u32);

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
    reports: u64,
    missing: u64,
}

impl Sample {
    fn read(sender: &Sender) -> Self {
        let (reports, missing) = sender.feedback_missing_totals();
        let stats = sender.stats();
        Self {
            sources: stats.sources,
            retransmits: stats.retransmits,
            reports,
            missing,
        }
    }
}

/// Loss controller for one sender. Construct a fresh controller after replacing
/// the sender or installing a new negotiated repair floor.
pub struct AdaptiveFec {
    base: Ratio,
    last: Sample,
    checked_at: u64,
    clean_windows: u8,
    lossy_windows: u8,
    downstep_threshold: u8,
    stepped_down_recently: bool,
}

impl AdaptiveFec {
    /// Start at the sender's current validated ratio. Exclude earlier traffic.
    pub fn new(now_micros: u64, sender: &Sender) -> Self {
        Self {
            base: sender.repair_ratio(),
            last: Sample::read(sender),
            checked_at: now_micros,
            clean_windows: 0,
            lossy_windows: 0,
            downstep_threshold: 8,
            stepped_down_recently: false,
        }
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
        let minimum = if cur.0 == 0 {
            48
        } else if retries >= 6 {
            24
        } else {
            256
        };
        if sources < minimum {
            return;
        }
        let reports = sample.reports.saturating_sub(self.last.reports);
        let missing = sample.missing.saturating_sub(self.last.missing);
        self.last = sample;
        let gaps = reports >= 4 && u128::from(missing) * 2 >= u128::from(reports) * 5;
        let residual = retries.saturating_mul(1000) / sources;
        let next = self.select(
            cur,
            retries,
            residual,
            gaps,
            sender.stats().smoothed_rtt_micros,
        );
        if next != cur {
            // Only the validated floor and the fixed tiers can be installed.
            sender.install_repair_ratio(next.0, next.1);
        }
    }

    fn select(
        &mut self,
        cur: Ratio,
        d_retx: u64,
        residual_permille: u64,
        gaps: bool,
        rtt: u64,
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
        } else if residual_permille >= 35 {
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
                if self.clean_windows >= self.downstep_threshold {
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
