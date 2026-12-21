//! Exercise the shared directional budget with explicit admission times.
use super::*;
use crate::bundle::CHUNK;
use std::io;
use tokio::time::{Duration, Instant};

const RATE: u64 = 1_000_000;
const HEAD: usize = 51;
const FULL: usize = CHUNK + HEAD;

fn missing() -> io::Error {
    io::Error::other("expected physical send reservation")
}

#[test]
fn explicit_limit_is_decimal_and_bounded() -> io::Result<()> {
    assert_eq!(parse(None)?, None);
    for rate in [RATE, RATE + 1, 10_000_000_000] {
        assert_eq!(parse(Some(&rate.to_string()))?, Some(rate));
    }
    for bad in [
        "",
        "0",
        "999999",
        "10000000001",
        "18446744073709551616",
        "+1000000",
        "-1000000",
        "1000000 ",
        " 1000000",
        "1000000\n",
        "1_000_000",
        "1e6",
        "１000000",
    ] {
        assert!(parse(Some(bad)).is_err(), "accepted {bad:?}");
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn two_and_four_lanes_spend_the_same_one_direction_budget() -> io::Result<()> {
    for width in [2, 4] {
        let limit = Limit::new(RATE);
        let now = Instant::now();
        for (slot, class) in [(0, Class::Data), (1, Class::Repair)] {
            let ticket = limit.reserve(slot, CHUNK, class, now).ok_or_else(missing)?;
            let mut batch = Batch::default();
            batch.push(ticket, FULL)?;
            batch.accepted(FULL);
            batch.finish();
        }
        let snapshot = limit.snapshot();
        assert_eq!(
            (snapshot.bps, snapshot.burst),
            (RATE, (2 * FULL + 4 * 3072) as u64)
        );
        assert_eq!((snapshot.pending, snapshot.paid), (0, 2 * FULL as u64));
        assert_eq!((snapshot.data, snapshot.repair), (FULL as u64, FULL as u64));
        for slot in 0..width {
            assert!(limit.reserve(slot, 1, Class::Data, now).is_none());
            assert!(limit.reserve(slot, 1, Class::Repair, now).is_none());
        }
        assert!(limit.snapshot().throttled > 0);
        // 1 Mbit/s refills 31,250 bytes in 250 ms and 37,500 in 300 ms.
        let later = |ms| now + Duration::from_millis(ms);
        assert!(
            limit
                .reserve(width - 1, CHUNK, Class::Data, later(250))
                .is_none()
        );
        let _next = limit
            .reserve(width - 1, CHUNK, Class::Data, later(300))
            .ok_or_else(missing)?;
    }
    Ok(())
}

#[test]
fn blocked_slots_keep_their_credit_until_the_queue_is_abandoned() -> io::Result<()> {
    let limit = Limit::new(RATE);
    let now = Instant::now();
    let stalled = limit
        .reserve(0, CHUNK, Class::Data, now)
        .ok_or_else(missing)?;
    assert!(limit.reserve(0, 1, Class::Repair, now).is_none());
    let sibling = limit
        .reserve(1, CHUNK, Class::Data, now)
        .ok_or_else(missing)?;
    let later = now + Duration::from_secs(10);
    assert!(limit.reserve(2, 1, Class::Data, later).is_none());
    let held = limit.snapshot();
    assert_eq!(
        (held.pending, held.peak),
        (2 * FULL as u64, 2 * FULL as u64)
    );
    assert_eq!((held.paid, held.uncertain), (0, 0));
    drop(stalled);
    let repair = limit
        .reserve(2, CHUNK, Class::Repair, later)
        .ok_or_else(missing)?;
    assert!(limit.reserve(3, 1, Class::Data, later).is_none());
    drop((sibling, repair));
    let done = limit.snapshot();
    assert_eq!((done.pending, done.paid, done.uncertain), (0, 0, 0));
    assert_eq!(done.released, 3 * FULL as u64);
    Ok(())
}

#[test]
fn saturated_data_and_control_cannot_consume_the_last_pulse() -> io::Result<()> {
    let limit = Limit::new(RATE);
    let now = Instant::now();
    let mut queue = Vec::new();
    for slot in 0..2 {
        queue.push(
            limit
                .reserve(slot, CHUNK, Class::Data, now)
                .ok_or_else(missing)?,
        );
    }
    for slot in 0..4 {
        queue.push(
            limit
                .reserve(slot, 2048 - HEAD, Class::Control, now)
                .ok_or_else(missing)?,
        );
    }
    for slot in 0..4 {
        assert!(limit.reserve(slot, 1, Class::Control, now).is_none());
    }
    for slot in 0..4 {
        for _ in 0..1024 / HEAD {
            queue.push(
                limit
                    .reserve(slot, 0, Class::Pulse, now)
                    .ok_or_else(missing)?,
            );
        }
    }
    for slot in 0..4 {
        assert!(limit.reserve(slot, 0, Class::Pulse, now).is_none());
    }
    let held = limit.snapshot();
    assert_eq!(held.pending, held.burst - 4 * (1024 % HEAD) as u64);
    drop(queue);
    assert_eq!(limit.snapshot().pending, 0);
    Ok(())
}

#[test]
fn invalid_lengths_and_wrong_classes_cannot_borrow_credit() -> io::Result<()> {
    let limit = Limit::new(RATE);
    let now = Instant::now();
    for class in [Class::Data, Class::Control, Class::Repair] {
        assert!(limit.reserve(0, 0, class, now).is_none());
        assert!(limit.reserve(0, CHUNK + 1, class, now).is_none());
        assert!(limit.reserve(4, 1, class, now).is_none());
    }
    assert!(limit.reserve(0, 1, Class::Pulse, now).is_none());
    let mut batch = Batch::default();
    for invalid in [0, CHUNK, FULL + 1] {
        let ticket = limit
            .reserve(0, CHUNK, Class::Data, now)
            .ok_or_else(missing)?;
        assert!(batch.push(ticket, invalid).is_err());
        assert!(batch.is_empty());
        assert_eq!(limit.snapshot().pending, 0);
    }
    let s = limit.snapshot();
    assert_eq!((s.paid, s.uncertain, s.released), (0, 0, 3 * FULL as u64));
    Ok(())
}

#[test]
fn mixed_flush_pays_encoded_bytes_and_returns_header_slack() -> io::Result<()> {
    let limit = Limit::new(RATE);
    let now = Instant::now();
    let mut batch = Batch::default();
    for (class, payload, encoded) in [
        (Class::Data, 1200, 1211),
        (Class::Control, 80, 99),
        (Class::Pulse, 0, 11),
        (Class::Repair, 1200, 1221),
    ] {
        batch.push(
            limit.reserve(0, payload, class, now).ok_or_else(missing)?,
            encoded,
        )?;
    }
    batch.accepted(1301);
    batch.accepted(1241);
    assert_eq!(limit.snapshot().paid, 0);
    batch.finish();
    drop(batch);
    let s = limit.snapshot();
    assert_eq!((s.data, s.control, s.pulse, s.repair), (1211, 99, 11, 1221));
    assert_eq!((s.pending, s.paid, s.uncertain), (0, 2542, 0));
    assert_eq!(s.released, (2480 + 4 * HEAD - 2542) as u64);
    Ok(())
}

#[test]
fn cancellation_after_partial_write_charges_only_the_accepted_prefix_as_uncertain() -> io::Result<()>
{
    for accepted in [0, 7, 111, 113, 202] {
        let limit = Limit::new(RATE);
        let now = Instant::now();
        let mut batch = Batch::default();
        for (class, payload) in [(Class::Data, 100), (Class::Control, 80)] {
            batch.push(
                limit.reserve(0, payload, class, now).ok_or_else(missing)?,
                payload + 11,
            )?;
        }
        if accepted > 0 {
            batch.accepted(accepted);
        }
        drop(batch);
        let s = limit.snapshot();
        assert_eq!((s.pending, s.paid, s.uncertain), (0, 0, accepted as u64));
        assert_eq!((s.data, s.control), (0, 0));
        assert_eq!(s.released + s.uncertain, (180 + 2 * HEAD) as u64);
    }
    Ok(())
}
