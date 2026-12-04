//! Loss-tolerant BDP/delay-based QUIC congestion controller for encrypted VPN tunnels.
//!
//! Quinn's built-in `quinn::congestion::BbrConfig` exits Startup on the first random
//! packet loss and remains trapped in `RecoveryState::Conservation` whenever continuous
//! non-congestion UDP loss (e.g. 10% Bernoulli loss) occurs, throttling a 100 Mbps / 70 ms
//! link to ~19 Mbps.
//!
//! `TunnelBbr` instead estimates per-round bottleneck delivery rate (with bounded
//! random-loss compensation up to 25% loss), maintains a 10-second `min_rtt` floor,
//! never cuts `cwnd` on isolated random packet loss, and uses RTT inflation
//! (`latest_rtt > min_rtt + max(min_rtt/2, 25 ms)`) to drain genuine router queues
//! cleanly without bufferbloat.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};

const INITIAL_WINDOW_BYTES: u64 = 256 * 1024;
const MIN_WINDOW_BYTES: u64 = 16 * 1024;
const WAN_MIN_WINDOW_BYTES: u64 = 64 * 1024;
const MAX_WINDOW_BYTES: u64 = 8 * 1024 * 1024;
const BW_WINDOW_ROUNDS: usize = 10;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const MIN_BDP_RTT_MICROS: u64 = 500;
const LOW_RTT_THRESHOLD: Duration = Duration::from_millis(15);
/// 6-round ProbeBW cwnd gain cycle (permille) on clean links (<1.5% baseline loss).
/// Rides cleanly at the bottleneck rate without overflowing hard token-bucket policers.
const PROBE_BW_CLEAN_GAINS_PERMILLE: [u64; 6] = [1250, 750, 1000, 1000, 1000, 1000];
/// 6-round ProbeBW cwnd gain cycle (permille) on low-RTT (<15 ms) links with random loss,
/// providing flight headroom without bursting past shallow token-bucket policers.
const PROBE_BW_LOSSY_LAN_GAINS_PERMILLE: [u64; 6] = [1750, 1100, 1450, 1450, 1450, 1450];
/// 6-round ProbeBW cwnd gain cycle (permille) on higher-RTT (>=15 ms) links with random loss,
/// keeping >=2.2x BDP headroom so lost datagrams and ACKs never stall cwnd.
const PROBE_BW_LOSSY_WAN_GAINS_PERMILLE: [u64; 6] = [2600, 1800, 2200, 2200, 2200, 2200];
/// Excess loss above baseline (permille) treated as a hard policer / congestion wall
/// rather than random link loss, suppressing `1/(1-p)` bandwidth inflation and trimming cwnd.
const POLICER_EXCESS_LOSS_PERMILLE: u64 = 180;

/// Factory constructing [`TunnelBbr`] controllers for Quinn QUIC endpoints.
#[derive(Clone, Copy, Debug, Default)]
pub struct TunnelBbrConfig {
    /// Initial congestion window in bytes (default `256 KiB`).
    pub initial_window: u64,
    /// Maximum congestion window in bytes (default `8 MiB`).
    pub max_window: u64,
}

impl TunnelBbrConfig {
    /// Default tunnel-optimized BBR configuration.
    pub const fn new() -> Self {
        Self {
            initial_window: INITIAL_WINDOW_BYTES,
            max_window: MAX_WINDOW_BYTES,
        }
    }
}

impl ControllerFactory for TunnelBbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(TunnelBbr::new(*self, now, current_mtu))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Startup,
    ProbeBw,
}

#[derive(Clone, Debug)]
struct TunnelBbr {
    config: TunnelBbrConfig,
    current_mtu: u64,
    mode: Mode,
    cwnd: u64,
    min_cwnd: u64,
    max_cwnd: u64,
    min_rtt: Duration,
    min_rtt_at: Instant,
    latest_rtt: Duration,
    /// Sliding 8-round delivery-rate history in bytes/sec.
    bw_samples: [u64; BW_WINDOW_ROUNDS],
    bw_idx: usize,
    max_bw_bps: u64,
    /// Current round tracking.
    round_count: u64,
    round_start: Instant,
    round_end_pkt: u64,
    max_sent_pkt: u64,
    round_acked_bytes: u64,
    round_lost_bytes: u64,
    round_had_app_limited: bool,
    /// Startup plateau tracking.
    startup_ref_bw: u64,
    startup_no_gain_rounds: u8,
    /// Consecutive rounds with sustained RTT inflation above min_rtt.
    inflated_rounds: u8,
    /// Estimated baseline non-congestion path loss ratio (permille, 0..=250), updated
    /// only on non-probe-up rounds so hard policer drops during ProbeUp do not inflate it.
    baseline_loss_permille: u64,
    /// Last applied cwnd gain (permille) for classifying the completed round.
    last_round_gain_permille: u64,
    /// Consecutive rounds exceeding the policer/congestion excess-loss threshold.
    high_loss_rounds: u8,
    /// ProbeBW cycle index.
    cycle_idx: usize,
}

impl TunnelBbr {
    fn new(config: TunnelBbrConfig, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu.max(1200));
        let min_cwnd = MIN_WINDOW_BYTES.max(mtu.saturating_mul(12));
        let max_cwnd = config.max_window.max(min_cwnd);
        let init_cwnd = config.initial_window.clamp(min_cwnd, max_cwnd);
        Self {
            config,
            current_mtu: mtu,
            mode: Mode::Startup,
            cwnd: init_cwnd,
            min_cwnd,
            max_cwnd,
            min_rtt: Duration::ZERO,
            min_rtt_at: now,
            latest_rtt: Duration::ZERO,
            bw_samples: [0; BW_WINDOW_ROUNDS],
            bw_idx: 0,
            max_bw_bps: 0,
            round_count: 0,
            round_start: now,
            round_end_pkt: 0,
            max_sent_pkt: 0,
            round_acked_bytes: 0,
            round_lost_bytes: 0,
            round_had_app_limited: false,
            startup_ref_bw: 0,
            startup_no_gain_rounds: 0,
            inflated_rounds: 0,
            baseline_loss_permille: 0,
            last_round_gain_permille: 1_000,
            high_loss_rounds: 0,
            cycle_idx: 0,
        }
    }

    fn record_bw(&mut self, sample_bps: u64, app_limited: bool) {
        if sample_bps == 0 {
            return;
        }
        // Only record app-limited samples when they exceed our current max, so quiet
        // intervals never collapse the bottleneck estimate.
        if app_limited && sample_bps <= self.max_bw_bps {
            return;
        }
        self.bw_samples[self.bw_idx] = sample_bps;
        self.bw_idx = (self.bw_idx + 1) % BW_WINDOW_ROUNDS;
        self.max_bw_bps = self.bw_samples.iter().copied().max().unwrap_or(sample_bps);
    }

    fn effective_min_rtt_micros(&self) -> u64 {
        let raw = u64::try_from(self.min_rtt.as_micros()).unwrap_or(50_000);
        raw.max(MIN_BDP_RTT_MICROS)
    }

    fn is_queue_inflated(&self) -> bool {
        if self.min_rtt.is_zero() || self.latest_rtt.is_zero() {
            return false;
        }
        // Only treat sustained smoothed-RTT inflation (> min_rtt + max(min_rtt, 80 ms))
        // as genuine router queuing, avoiding false triggers from lost QUIC ACKs.
        let margin = self.min_rtt.max(Duration::from_millis(80));
        self.latest_rtt > self.min_rtt.saturating_add(margin)
    }

    fn effective_min_cwnd(&self) -> u64 {
        if !self.min_rtt.is_zero() && self.min_rtt < LOW_RTT_THRESHOLD {
            self.min_cwnd
        } else {
            WAN_MIN_WINDOW_BYTES
                .max(self.current_mtu.saturating_mul(16))
                .clamp(self.min_cwnd, self.max_cwnd)
        }
    }

    fn target_cwnd_for_gain(&self, gain_permille: u64) -> u64 {
        if self.max_bw_bps == 0 {
            return self.cwnd;
        }
        let rtt_us = self.effective_min_rtt_micros();
        let bdp_bytes =
            u128::from(self.max_bw_bps).saturating_mul(u128::from(rtt_us)) / 1_000_000u128;
        let scaled = bdp_bytes.saturating_mul(u128::from(gain_permille)) / 1_000u128;
        let target = u64::try_from(scaled).unwrap_or(self.max_cwnd);
        target.clamp(self.effective_min_cwnd(), self.max_cwnd)
    }

    fn finish_round(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.round_start);
        let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(1).max(1_000);
        let acked = self.round_acked_bytes;
        let lost = self.round_lost_bytes;
        let app_limited = self.round_had_app_limited;

        self.round_count = self.round_count.saturating_add(1);
        self.round_start = now;
        self.round_end_pkt = self.max_sent_pkt;
        self.round_acked_bytes = 0;
        self.round_lost_bytes = 0;
        self.round_had_app_limited = false;

        let total = acked.saturating_add(lost);
        let round_loss_permille = if total > 0 {
            lost.saturating_mul(1000) / total
        } else {
            0
        };
        let is_low_rtt = !self.min_rtt.is_zero() && self.min_rtt < LOW_RTT_THRESHOLD;
        let min_cwnd = self.effective_min_cwnd();
        let prev_max_bw = self.max_bw_bps;

        // Update baseline non-congestion path loss only on rounds that are NOT overshooting
        // a clean link's bottleneck (Startup with moderate loss, or ProbeBw drain/cruise rounds).
        // On a clean policed LAN, drain/cruise rounds see ~0% loss while ProbeUp sees policer
        // drops; isolating baseline loss prevents ProbeUp policer drops from engaging lossy gains.
        if total > 0 {
            let update_baseline = match self.mode {
                Mode::Startup => round_loss_permille <= 220,
                Mode::ProbeBw => {
                    self.last_round_gain_permille <= 1_000
                        || (self.baseline_loss_permille >= 15
                            && self.cycle_idx != 0
                            && round_loss_permille <= 250)
                }
            };
            if update_baseline {
                let clamped = round_loss_permille.min(250);
                // Ignore tiny ACK/ping-only rounds (<16 MTU) when decaying loss downward so
                // quiet intervals never erase measured path loss on a lossy WAN.
                if clamped < 15 && total < self.current_mtu.saturating_mul(16) {
                    // Keep existing baseline_loss_permille unchanged.
                } else {
                    self.baseline_loss_permille = if self.round_count <= 1 {
                        clamped
                    } else if clamped < 15 {
                        (self.baseline_loss_permille + clamped) / 2
                    } else {
                        (self.baseline_loss_permille.saturating_mul(3) + clamped) / 4
                    };
                }
            }
        }

        let excess_margin = if is_low_rtt {
            POLICER_EXCESS_LOSS_PERMILLE
        } else {
            250
        };
        let excess_loss = round_loss_permille
            > self.baseline_loss_permille.saturating_add(excess_margin)
            && total >= self.current_mtu.saturating_mul(24);
        if excess_loss {
            self.high_loss_rounds = self.high_loss_rounds.saturating_add(1);
        } else {
            self.high_loss_rounds = 0;
        }
        // On low-RTT LANs a hard policer wall must be trimmed immediately; on higher-RTT WANs
        // require three consecutive excess-loss rounds without router queuing so normal shaper
        // plus random-loss variance never collapses cwnd.
        let policer_wall = if is_low_rtt {
            excess_loss
        } else {
            self.high_loss_rounds >= 3 && !self.is_queue_inflated()
        };

        let wan_round_loss =
            !is_low_rtt && round_loss_permille >= 15 && total >= self.current_mtu.saturating_mul(4);
        let lossy_path = !policer_wall && (self.baseline_loss_permille >= 15 || wan_round_loss);

        let mut wire_bps = 0u64;
        if acked > 0 {
            // Delivered bytes/sec = acked * 1e6 / elapsed_us.
            let delivered_bps = u64::try_from(
                u128::from(acked).saturating_mul(1_000_000u128) / u128::from(elapsed_us),
            )
            .unwrap_or(u64::MAX);
            // Compensate only for measured non-congestion random loss (>=1.5%).
            // Clean policed LANs keep baseline_loss_permille ~ 0, avoiding 1/(1-p) rate runaway;
            // higher-RTT WANs use the observed loss up to 25% so wire delivery converges to full rate.
            wire_bps = if lossy_path {
                let comp = if is_low_rtt {
                    self.baseline_loss_permille.min(220)
                } else {
                    round_loss_permille
                        .max(self.baseline_loss_permille)
                        .min(250)
                };
                u64::try_from(
                    u128::from(delivered_bps).saturating_mul(1000u128)
                        / u128::from(1000u64.saturating_sub(comp).max(750)),
                )
                .unwrap_or(delivered_bps)
            } else {
                delivered_bps
            };
            self.record_bw(wire_bps, app_limited);
        }

        if self.is_queue_inflated() {
            self.inflated_rounds = self.inflated_rounds.saturating_add(1);
        } else {
            self.inflated_rounds = 0;
        }
        let sustained_inflation = self.inflated_rounds >= 2;

        match self.mode {
            Mode::Startup => {
                // Only evaluate Startup plateau when the pipe actually carried meaningful load
                // (>= half of cwnd), so small reverse-path ACK rounds never falsely exit Startup.
                let meaningful_load = !app_limited && total >= self.cwnd / 2;
                if meaningful_load {
                    let threshold = self.startup_ref_bw.saturating_mul(115) / 100;
                    if self.max_bw_bps > threshold && self.max_bw_bps > 0 {
                        self.startup_ref_bw = self.max_bw_bps;
                        self.startup_no_gain_rounds = 0;
                    } else if self.max_bw_bps > 0 {
                        self.startup_no_gain_rounds = self.startup_no_gain_rounds.saturating_add(1);
                    }
                    if self.startup_no_gain_rounds >= 3 || sustained_inflation || policer_wall {
                        self.mode = Mode::ProbeBw;
                        self.cycle_idx = 0; // Next ProbeBw round enters index 1 (drain).
                    }
                } else if sustained_inflation || policer_wall {
                    self.mode = Mode::ProbeBw;
                    self.cycle_idx = 0;
                }
                if self.mode == Mode::Startup && self.max_bw_bps > 0 {
                    let gain = if lossy_path { 2_600 } else { 1_500 };
                    self.last_round_gain_permille = gain;
                    let target = self.target_cwnd_for_gain(gain);
                    self.cwnd = self.cwnd.max(target).clamp(min_cwnd, self.max_cwnd);
                } else if policer_wall {
                    self.last_round_gain_permille = 850;
                    let target = self.target_cwnd_for_gain(850);
                    self.cwnd = self.cwnd.min(target).clamp(min_cwnd, self.max_cwnd);
                }
            }
            Mode::ProbeBw => {
                // If bandwidth jumped >15% on a WAN after a quiet/ACK-only phase, re-enter
                // Startup immediately so bulk transfers reach full BDP within a few RTTs.
                if !is_low_rtt
                    && !policer_wall
                    && !sustained_inflation
                    && prev_max_bw > 0
                    && wire_bps > prev_max_bw.saturating_mul(115) / 100
                {
                    self.mode = Mode::Startup;
                    self.startup_ref_bw = self.max_bw_bps;
                    self.startup_no_gain_rounds = 0;
                    let gain = if lossy_path { 2_600 } else { 1_500 };
                    self.last_round_gain_permille = gain;
                    let target = self.target_cwnd_for_gain(gain);
                    self.cwnd = self.cwnd.max(target).clamp(min_cwnd, self.max_cwnd);
                    return;
                }
                self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_CLEAN_GAINS_PERMILLE.len();
                let mut gain = if lossy_path {
                    if is_low_rtt {
                        PROBE_BW_LOSSY_LAN_GAINS_PERMILLE[self.cycle_idx]
                    } else {
                        PROBE_BW_LOSSY_WAN_GAINS_PERMILLE[self.cycle_idx]
                    }
                } else {
                    PROBE_BW_CLEAN_GAINS_PERMILLE[self.cycle_idx]
                };
                if sustained_inflation {
                    gain = gain.min(1_500);
                }
                if policer_wall {
                    gain = 850;
                }
                self.last_round_gain_permille = gain;
                let target = self.target_cwnd_for_gain(gain);
                if policer_wall {
                    self.cwnd = self.cwnd.min(target).max(min_cwnd);
                } else if target >= self.cwnd {
                    self.cwnd = target;
                } else {
                    self.cwnd = ((self.cwnd * 3) + target) / 4;
                }
                self.cwnd = self.cwnd.clamp(min_cwnd, self.max_cwnd);
            }
        }
    }
    fn on_ack_sample(
        &mut self,
        now: Instant,
        bytes: u64,
        app_limited: bool,
        sample_min: Duration,
        sample_latest: Duration,
    ) {
        self.round_acked_bytes = self.round_acked_bytes.saturating_add(bytes);
        if app_limited {
            self.round_had_app_limited = true;
        }
        self.latest_rtt = sample_latest;
        if !sample_min.is_zero()
            && (self.min_rtt.is_zero()
                || sample_min < self.min_rtt
                || now.saturating_duration_since(self.min_rtt_at) > MIN_RTT_EXPIRY)
        {
            self.min_rtt = sample_min;
            self.min_rtt_at = now;
        }
        if self.mode == Mode::Startup && !self.is_queue_inflated() {
            let is_low_rtt = !self.min_rtt.is_zero() && self.min_rtt < LOW_RTT_THRESHOLD;
            if is_low_rtt && self.max_bw_bps > 0 {
                let startup_gain = if self.baseline_loss_permille >= 15 {
                    1_750
                } else {
                    1_500
                };
                let cap = self.target_cwnd_for_gain(startup_gain).max(self.cwnd);
                self.cwnd = self.cwnd.saturating_add(bytes).min(cap).min(self.max_cwnd);
            } else {
                self.cwnd = self.cwnd.saturating_add(bytes).min(self.max_cwnd);
            }
        }
    }
}

impl Controller for TunnelBbr {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, last_packet_number: u64) {
        self.max_sent_pkt = self.max_sent_pkt.max(last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        // Use Quinn's RFC 9002 smoothed RTT (which strips peer ack_delay) rather than raw
        // `now - sent`, so isolated ACK-loss / reordering never triggers false queue drain.
        self.on_ack_sample(now, bytes, app_limited, rtt.min(), rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if app_limited {
            self.round_had_app_limited = true;
        }
        let min_round = if self.min_rtt.is_zero() {
            Duration::from_millis(10)
        } else {
            (self.min_rtt / 2).max(Duration::from_millis(2))
        };
        let elapsed = now.saturating_duration_since(self.round_start);
        let pkt_crossed = largest_packet_num_acked.is_some_and(|p| p >= self.round_end_pkt);
        if elapsed >= min_round
            && (pkt_crossed || elapsed >= self.min_rtt.max(Duration::from_millis(25)))
        {
            self.finish_round(now);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.round_lost_bytes = self.round_lost_bytes.saturating_add(lost_bytes);
        if is_persistent_congestion {
            // Total path blackout: reset to safe minimum and re-enter Startup cleanly.
            self.cwnd = self.min_cwnd;
            self.mode = Mode::Startup;
            self.bw_samples = [0; BW_WINDOW_ROUNDS];
            self.max_bw_bps = 0;
            self.startup_ref_bw = 0;
            self.startup_no_gain_rounds = 0;
            self.inflated_rounds = 0;
            self.high_loss_rounds = 0;
            self.last_round_gain_permille = 1_000;
            self.round_start = now;
            self.round_acked_bytes = 0;
            self.round_lost_bytes = 0;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu.max(1200));
        self.min_cwnd = MIN_WINDOW_BYTES.max(self.current_mtu.saturating_mul(12));
        self.cwnd = self.cwnd.clamp(self.min_cwnd, self.max_cwnd);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        if self.max_bw_bps > 0 {
            m.pacing_rate = Some(self.max_bw_bps.saturating_mul(8));
        }
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config
            .initial_window
            .clamp(self.min_cwnd, self.max_cwnd)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_bbr_sustains_full_bdp_under_10_percent_random_loss() {
        let start = Instant::now();
        let mut ctl = TunnelBbr::new(TunnelBbrConfig::new(), start, 1350);
        let base_rtt = Duration::from_millis(70);

        // Simulate 15 rounds of 100 Mbps (12.5 MB/s) delivery with 10% random loss at 70 ms RTT.
        let mut now = start;
        let mut pkt = 1u64;
        for _ in 0..15 {
            let sent_bytes = 875_000u64; // 100 Mbps * 70 ms
            let acked = sent_bytes * 9 / 10;
            let lost = sent_bytes - acked;
            pkt += 650;
            ctl.on_sent(now, sent_bytes, pkt);
            now += base_rtt;
            ctl.on_congestion_event(now, now - base_rtt, false, lost);
            ctl.on_ack_sample(now, acked, false, base_rtt, base_rtt);
            ctl.on_end_acks(now, 0, false, Some(pkt));
        }
        // Must sustain >= 1.0x BDP (~875 KiB) rather than collapsing to < 200 KiB.
        assert!(
            ctl.window() >= 700_000,
            "expected TunnelBbr cwnd >= 700 KB under 10% random loss, got {}",
            ctl.window()
        );
    }

    #[test]
    fn tunnel_bbr_drains_on_rtt_inflation_and_resets_on_persistent_congestion() {
        let start = Instant::now();
        let mut ctl = TunnelBbr::new(TunnelBbrConfig::new(), start, 1350);
        let base_rtt = Duration::from_millis(70);
        let mut now = start;
        let mut pkt = 1u64;
        for _ in 0..6 {
            pkt += 100;
            ctl.on_sent(now, 100_000, pkt);
            now += base_rtt;
            ctl.on_ack_sample(now, 90_000, false, base_rtt, base_rtt);
            ctl.on_end_acks(now, 0, false, Some(pkt));
        }
        // Inflate RTT to 160 ms (> 70 + 35 ms margin) -> must drain cleanly.
        ctl.on_ack_sample(now, 1200, false, base_rtt, Duration::from_millis(160));
        assert!(ctl.is_queue_inflated());
        ctl.on_congestion_event(now, now, true, 50_000);
        assert_eq!(ctl.window(), ctl.min_cwnd);
        assert_eq!(ctl.mode, Mode::Startup);
    }

    #[test]
    fn tunnel_bbr_controls_bursts_on_low_rtt_100m_policer() {
        let start = Instant::now();
        let mut ctl = TunnelBbr::new(TunnelBbrConfig::new(), start, 1350);
        let lan_rtt = Duration::from_micros(500);
        let round_dur = Duration::from_millis(2);
        let mut now = start;
        let mut pkt = 1u64;
        // 100 Mbps policer delivers at most 25_000 bytes per 2 ms round; any excess is dropped.
        let policer_cap = 25_000u64;
        for _ in 0..30 {
            let send = ctl.window();
            let acked = send.min(policer_cap);
            let lost = send.saturating_sub(acked);
            pkt += (send / 1350).max(1);
            ctl.on_sent(now, send, pkt);
            now += round_dur;
            if lost > 0 {
                ctl.on_congestion_event(now, now - lan_rtt, false, lost);
            }
            ctl.on_ack_sample(now, acked, false, lan_rtt, lan_rtt);
            ctl.on_end_acks(now, 0, false, Some(pkt));
        }
        assert!(
            ctl.baseline_loss_permille < 15,
            "clean policed LAN must keep baseline loss < 15 permille, got {}",
            ctl.baseline_loss_permille
        );
        assert!(
            ctl.max_bw_bps <= 16_000_000,
            "policer drops must not trigger 1/(1-p) rate runaway, got {} B/s",
            ctl.max_bw_bps
        );
        assert!(
            ctl.window() <= 64 * 1024,
            "low-RTT 100 Mbps policed LAN cwnd must stay bounded <= 64 KiB, got {}",
            ctl.window()
        );
    }

    #[test]
    fn tunnel_bbr_recovers_full_wan_bdp_after_small_ack_only_rounds() {
        let start = Instant::now();
        let mut ctl = TunnelBbr::new(TunnelBbrConfig::new(), start, 1350);
        let base_rtt = Duration::from_millis(70);
        let mut now = start;
        let mut pkt = 1u64;
        // Simulate 10 reverse-direction ACK-only rounds (small traffic) before bulk download starts.
        for _ in 0..10 {
            pkt += 5;
            ctl.on_sent(now, 4_000, pkt);
            now += base_rtt;
            ctl.on_ack_sample(now, 4_000, false, base_rtt, base_rtt);
            ctl.on_end_acks(now, 0, false, Some(pkt));
        }
        // Now start a 100 Mbps / 70 ms / 10%-loss bulk download.
        for _ in 0..15 {
            let sent = ctl.window().min(875_000);
            let acked = sent * 9 / 10;
            let lost = sent - acked;
            pkt += (sent / 1350).max(1);
            ctl.on_sent(now, sent, pkt);
            now += base_rtt;
            ctl.on_congestion_event(now, now - base_rtt, false, lost);
            ctl.on_ack_sample(now, acked, false, base_rtt, base_rtt);
            ctl.on_end_acks(now, 0, false, Some(pkt));
        }
        assert!(
            ctl.window() >= 700_000,
            "expected WAN cwnd >= 700 KB after ACK-only phase, got {}",
            ctl.window()
        );
    }
}
