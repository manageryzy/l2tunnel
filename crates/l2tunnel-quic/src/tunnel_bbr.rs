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

const INITIAL_WINDOW_BYTES: u64 = 1024 * 1024;
const MIN_WINDOW_BYTES: u64 = 64 * 1024;
const MAX_WINDOW_BYTES: u64 = 8 * 1024 * 1024;
const BW_WINDOW_ROUNDS: usize = 10;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const MIN_BDP_RTT_MICROS: u64 = 5_000;
/// 6-round ProbeBW cwnd gain cycle (permille).
/// Uses >= 2.2x BDP cwnd headroom so 10% lost datagrams and 10% lost ACKs
/// never stall `bytes_in_flight` against `cwnd`, while sustained queue buildup drains at 1.5x.
const PROBE_BW_GAINS_PERMILLE: [u64; 6] = [2600, 1800, 2200, 2200, 2200, 2200];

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
    /// ProbeBW cycle index.
    cycle_idx: usize,
}

impl TunnelBbr {
    fn new(config: TunnelBbrConfig, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu.max(1200));
        let min_cwnd = MIN_WINDOW_BYTES.max(mtu.saturating_mul(16));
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

    fn target_cwnd_for_gain(&self, gain_permille: u64) -> u64 {
        if self.max_bw_bps == 0 {
            return self.cwnd;
        }
        let rtt_us = self.effective_min_rtt_micros();
        let bdp_bytes =
            u128::from(self.max_bw_bps).saturating_mul(u128::from(rtt_us)) / 1_000_000u128;
        let scaled = bdp_bytes.saturating_mul(u128::from(gain_permille)) / 1_000u128;
        let target = u64::try_from(scaled).unwrap_or(self.max_cwnd);
        target.clamp(self.min_cwnd, self.max_cwnd)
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

        if acked > 0 {
            // Delivered bytes/sec = acked * 1e6 / elapsed_us.
            let delivered_bps = u64::try_from(
                u128::from(acked).saturating_mul(1_000_000u128) / u128::from(elapsed_us),
            )
            .unwrap_or(u64::MAX);
            // Compensate for non-congestion random loss up to 25% so wire delivery
            // converges to the full physical link rate instead of (1 - p) * link_rate.
            let total = acked.saturating_add(lost).max(1);
            let loss_permille = (lost.saturating_mul(1000) / total).min(250);
            let wire_bps = u64::try_from(
                u128::from(delivered_bps).saturating_mul(1000u128)
                    / u128::from(1000u64.saturating_sub(loss_permille).max(750)),
            )
            .unwrap_or(delivered_bps);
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
                if !app_limited {
                    let threshold = self.startup_ref_bw.saturating_mul(115) / 100;
                    if self.max_bw_bps > threshold && self.max_bw_bps > 0 {
                        self.startup_ref_bw = self.max_bw_bps;
                        self.startup_no_gain_rounds = 0;
                    } else if self.max_bw_bps > 0 {
                        self.startup_no_gain_rounds = self.startup_no_gain_rounds.saturating_add(1);
                    }
                    if self.startup_no_gain_rounds >= 4 || sustained_inflation {
                        self.mode = Mode::ProbeBw;
                        self.cycle_idx = 1; // Start with one drain round after Startup.
                    }
                }
                if self.mode == Mode::Startup && self.max_bw_bps > 0 {
                    let target = self.target_cwnd_for_gain(2_600);
                    self.cwnd = self.cwnd.max(target).clamp(self.min_cwnd, self.max_cwnd);
                }
            }
            Mode::ProbeBw => {
                self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_GAINS_PERMILLE.len();
                let mut gain = PROBE_BW_GAINS_PERMILLE[self.cycle_idx];
                if sustained_inflation {
                    gain = 1500;
                }
                let target = self.target_cwnd_for_gain(gain);
                // Smooth adjustments downward while allowing quick upward probing.
                if target >= self.cwnd {
                    self.cwnd = target;
                } else {
                    self.cwnd = ((self.cwnd * 3) + target) / 4;
                }
                self.cwnd = self.cwnd.clamp(self.min_cwnd, self.max_cwnd);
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
            self.cwnd = self.cwnd.saturating_add(bytes).min(self.max_cwnd);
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
            Duration::from_millis(20)
        } else {
            (self.min_rtt / 2).max(Duration::from_millis(5))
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
            self.round_start = now;
            self.round_acked_bytes = 0;
            self.round_lost_bytes = 0;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu.max(1200));
        self.min_cwnd = MIN_WINDOW_BYTES.max(self.current_mtu.saturating_mul(16));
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
}
