//! Deterministic Swift recovery comparison with injected time, without sockets.
//!
//! Run with `cargo run --release -p l2tunnel-swift --example adaptive_recovery`.
//! Use `-- --all` for seeds 1 through 32. Compare rows by scenario, seed and
//! floor. These are codec bytes and virtual delivery intervals, not WAN rates.

use l2tunnel_swift::{AdaptiveFec, Config, Receiver, Sender};
use std::{collections::VecDeque, error::Error};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const PACKETS: u64 = 35_000;
const ONE_WAY_MS: u64 = 35;
const INITIAL_END_MS: u64 = 7_000;
const LATE_START_MS: u64 = 13_000;

#[derive(Clone, Copy, Debug)]
enum Schedule {
    Once,
    Repeat,
    Later,
    AfterGuard,
    Flap,
    Steady,
    Medium,
    TailIndependent,
    TailBurst20,
}

impl Schedule {
    // Tail cases differ only in the forward loss schedule after 30 seconds.
    // A burst shares a single drop decision across all slots in a 20 ms span.
    fn drop_forward(self, seed: u64, ms: u64, slot: u64) -> bool {
        let draw = if matches!(self, Self::TailBurst20) && ms > 30_000 {
            percentile(seed, 30_001 + (ms - 30_001) / 20, 9)
        } else {
            percentile(seed, ms, slot)
        };
        draw < self.loss(ms)
    }

    fn loss(self, ms: u64) -> u64 {
        match self {
            Self::Medium => 10,
            Self::TailIndependent | Self::TailBurst20 => {
                if ms <= 30_000 {
                    26
                } else {
                    48
                }
            }
            Self::Steady => 26,
            _ if ms <= INITIAL_END_MS => 26,
            Self::Repeat if (13_000..20_000).contains(&ms) => 26,
            Self::AfterGuard if (19_000..26_000).contains(&ms) => 26,
            Self::Later if (16_000..23_000).contains(&ms) => 26,
            Self::Flap if ms % 10_000 < 3_000 => 26,
            _ => 0,
        }
    }
}

// SplitMix64 finalizer indexed by send time and slot. Extra repairs in one
// build must not shift the entire subsequent impairment schedule.
fn percentile(seed: u64, ms: u64, slot: u64) -> u64 {
    let mut x = seed
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(ms * 16 + slot);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (x ^ (x >> 31)) % 100
}

fn packet(index: u64) -> [u8; 1250] {
    let mut data = [(index % 241) as u8; 1250];
    data[..8].copy_from_slice(&index.to_le_bytes());
    data
}

#[derive(Default)]
struct Delivery {
    count: u64,
    last_ms: u64,
    max_gap_ms: u64,
    late_gap_ms: u64,
}

impl Delivery {
    fn record(&mut self, ms: u64, data: &[u8]) -> Result<()> {
        if data != packet(self.count) {
            return Err(format!("incorrect ordered payload at packet {}", self.count).into());
        }
        if self.count != 0 {
            let gap = ms - self.last_ms;
            self.max_gap_ms = self.max_gap_ms.max(gap);
            if ms >= LATE_START_MS {
                self.late_gap_ms = self.late_gap_ms.max(gap);
            }
        }
        self.count += 1;
        self.last_ms = ms;
        Ok(())
    }
}

fn run(seed: u64, schedule: Schedule, denominator: u32, probes: bool) -> Result<()> {
    let config = Config {
        datagram_bytes: 1280,
        window: 64,
        repair_numerator: 1,
        repair_denominator: denominator,
        flow_sources: 4096,
        queue_bytes: 2 * 1024 * 1024,
        max_packet: 1400,
        flush_micros: 250,
        feedback_micros: 1000,
        tail_micros: 2000,
        min_rto_micros: 8000,
        max_rto_micros: 1_000_000,
    };
    let mut sender = Sender::new(config)?;
    let mut receiver = Receiver::new(config)?;
    let mut policy = AdaptiveFec::new(0, &sender);
    if probes {
        policy = policy.with_recovery_probes();
    }
    let mut forward = VecDeque::<(u64, u64, Vec<u8>)>::new();
    let mut reverse = VecDeque::<(u64, Vec<u8>)>::new();
    let mut delivered = Delivery::default();
    let mut body = Vec::new();
    let mut native = Vec::new();
    let mut offered = 0;
    let mut number = 0;
    let mut bytes = 0;
    let mut sources = 0;
    let mut last_source_ms = 0;
    // One packet per millisecond when admitted. Allow bounded drain and
    // fail incomplete delivery rather than reporting a partial comparison.
    for ms in 1..50_000 {
        let now = ms * 1000;
        while reverse.front().is_some_and(|item| item.0 <= ms)
            && let Some((_, feedback)) = reverse.pop_front()
        {
            sender.on_feedback(now, &feedback)?;
        }
        policy.update(now, &mut sender);
        if offered < PACKETS && sender.has_room() && sender.push_packet(now, &packet(offered))? {
            offered += 1;
        }
        for slot in 0..8 {
            number += 1;
            if !sender.poll(now, number, &mut body)? {
                break;
            }
            bytes += body.len() as u64;
            if !schedule.drop_forward(seed, ms, slot) {
                forward.push_back((ms + ONE_WAY_MS, number, body.clone()));
            }
        }
        // Count a source when emitted even if the forward link dropped it.
        if sender.stats().sources != sources {
            sources = sender.stats().sources;
            last_source_ms = ms;
        }
        while forward.front().is_some_and(|item| item.0 <= ms)
            && let Some((_, seq, data)) = forward.pop_front()
        {
            receiver.on_datagram(seq, &data)?;
            while receiver.pop_packet(&mut native)? {
                delivered.record(ms, &native)?;
            }
        }
        if receiver.feedback(now, &mut body)
            && (schedule.loss(ms) == 0 || percentile(seed, ms, 12) >= 2)
        {
            reverse.push_back((ms + ONE_WAY_MS, body.clone()));
        }
        if delivered.count == PACKETS {
            break;
        }
    }
    if delivered.count != PACKETS {
        return Err(format!(
            "{schedule:?}, seed {seed}, 1/{denominator} delivered {} packets",
            delivered.count
        )
        .into());
    }
    let stats = sender.stats();
    println!(
        "{schedule:?},{seed},1/{denominator},{},{},{},{},{bytes},{},{},{},{last_source_ms},{}",
        delivered.count,
        delivered.last_ms,
        delivered.max_gap_ms,
        delivered.late_gap_ms,
        stats.sources,
        stats.repairs + stats.tail_repairs,
        stats.retransmits,
        delivered.last_ms - last_source_ms,
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut all = false;
    let mut probes = false;
    let mut long_gap = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--all" if !all => all = true,
            "--experimental-probes" if !probes => probes = true,
            "--long-gap" if !long_gap => long_gap = true,
            _ => {
                return Err(
                    "usage: adaptive_recovery [--all] [--experimental-probes] [--long-gap]".into(),
                );
            }
        }
    }
    let seeds = if all { 32 } else { 1 };
    println!(
        "scenario,seed,floor,packets,last_ms,max_gap_ms,gap_from_13s_ms,swift_bytes,sources,repairs,retransmits,last_source_ms,tail_ms"
    );
    for seed in 1..=seeds {
        for denominator in [4, 8] {
            if long_gap {
                run(seed, Schedule::AfterGuard, denominator, probes)?;
                continue;
            }
            for schedule in [
                Schedule::Once,
                Schedule::Repeat,
                Schedule::Later,
                Schedule::Flap,
                Schedule::Steady,
                Schedule::Medium,
                Schedule::TailIndependent,
                Schedule::TailBurst20,
            ] {
                run(seed, schedule, denominator, probes)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recurrence_and_quiet_intervals_are_distinct() {
        assert_eq!(Schedule::Once.loss(7_000), 26);
        assert_eq!(Schedule::Once.loss(7_001), 0);
        for (schedule, begin) in [(Schedule::Repeat, 13_000), (Schedule::Later, 16_000)] {
            assert_eq!(schedule.loss(begin - 1), 0);
            assert_eq!(schedule.loss(begin), 26);
            assert_eq!(schedule.loss(begin + 6_999), 26);
            assert_eq!(schedule.loss(begin + 7_000), 0);
        }
        assert_eq!(Schedule::Flap.loss(12_999), 26);
        assert_eq!(Schedule::Flap.loss(13_000), 0);
        assert_eq!(Schedule::Flap.loss(20_000), 26);
    }

    #[test]
    fn tail_profiles_share_start_and_group_only_forward_drops() {
        let burst = Schedule::TailBurst20;
        let independent = Schedule::TailIndependent;
        assert_eq!(burst.loss(30_000), 26);
        assert_eq!(burst.loss(30_001), 48);
        for slot in 0..8 {
            assert_eq!(
                burst.drop_forward(1, 30_000, slot),
                independent.drop_forward(1, 30_000, slot)
            );
            for ms in 30_001..=30_040 {
                let draw = if ms <= 30_020 { 30_001 } else { 30_002 };
                assert_eq!(burst.drop_forward(1, ms, slot), percentile(1, draw, 9) < 48);
                assert_eq!(
                    independent.drop_forward(1, ms, slot),
                    percentile(1, ms, slot) < 48
                );
            }
        }
    }

    #[test]
    fn delivery_separates_early_stalls_and_rejects_wrong_bytes() -> Result<()> {
        let mut delivery = Delivery::default();
        delivery.record(40, &packet(0))?;
        delivery.record(12_997, &packet(1))?;
        assert!(delivery.record(13_001, &packet(1)).is_err());
        delivery.record(13_003, &packet(2))?;
        assert_eq!(delivery.max_gap_ms, 12_957);
        assert_eq!(delivery.late_gap_ms, 6);
        assert_eq!(delivery.count, 3);
        Ok(())
    }
}
