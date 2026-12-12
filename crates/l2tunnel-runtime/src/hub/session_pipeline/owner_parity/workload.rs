//! Process-isolated CPU workload for a single record adapter at a time.
//! Each turn admits one Ethernet frame, waits for the Packed flush timer,
//! completes the native write and returns the ACK before the next admission.
//! Excludes sockets, security, Hub classification, outer framing and devices.

use super::*;

enum Pair {
    Hub(HubRecordOwner, HubRecordOwner),
    Common(Box<common::Engine>, Box<common::Engine>),
}

impl Pair {
    fn round_trip(&mut self, round: u64, packet: &[u8]) -> TestResult<usize> {
        let start = round * 10_000;
        let mut wire = [0; 2048];
        match self {
            Self::Hub(tx, rx) => {
                tx.enqueue(0, packet, Duration::from_micros(start))?;
                let now = Duration::from_micros(start + 5_000);
                tx.tick(now)?;
                let n = tx.poll_data(now, &mut wire)?.ok_or("missing Hub source")?;
                let mut output = Vec::new();
                assert!(rx.receive_authenticated(&wire[..n], now, 1, &mut output));
                assert_eq!(output.len(), 1);
                assert_eq!(output[0], packet);
                let ack = Duration::from_micros(start + 9_000);
                rx.tick(ack)?;
                let m = rx.poll_feedback(ack, &mut wire)?.ok_or("missing Hub ACK")?;
                output.clear();
                assert!(tx.receive_authenticated(&wire[..m], ack, 1, &mut output));
                assert!(output.is_empty());
                Ok(n + m)
            }
            Self::Common(tx, rx) => {
                let tick = common::Tick(start);
                tx.enqueue(tick, packet.to_vec())
                    .map_err(|e| format!("enqueue {:?}", e.kind))?;
                assert!(tx.admit_one(tick)?.is_some());
                let now = common::Tick(start + 5_000);
                let n = transfer(tx, rx, now, round, false, &mut wire)?;
                let mut native = [0; 2048];
                let common::NativePreparation::Ready(pending) =
                    rx.prepare_native(now, 8, common::Tick(start + 50_000), &mut native)?
                else {
                    return Err("missing Common delivery".into());
                };
                assert_eq!(&native[..pending.bytes()], packet);
                rx.commit_native(now, pending.token())?;
                let ack = common::Tick(start + 9_000);
                let m = transfer(rx, tx, ack, round, true, &mut wire)?;
                Ok(n + m)
            }
        }
    }
}

fn transfer(
    tx: &mut common::Engine,
    rx: &mut common::Engine,
    now: common::Tick,
    number: u64,
    feedback: bool,
    wire: &mut [u8],
) -> TestResult<usize> {
    tx.tick(now)?;
    let emission = poll_common(tx, now, number, wire)?.ok_or("missing Common record")?;
    assert_eq!(emission.kind == common::EmissionKind::Feedback, feedback);
    if let Some(token) = tx.pending_carrier_output() {
        tx.confirm_carrier_output(now, token)?;
    }
    rx.accept_authenticated(
        now,
        emission.security_number,
        emission.kind,
        &mut wire[..emission.bytes],
    )?;
    Ok(emission.bytes)
}

fn run(mode: HubDataPlaneMode, common: bool) -> TestResult {
    let count: u32 = std::env::var("L2TUNNEL_PROFILE_PAIRS")
        .unwrap_or_else(|_| "2".into())
        .parse()?;
    let rounds: u64 = std::env::var("L2TUNNEL_PROFILE_ROUNDS")
        .unwrap_or_else(|_| "16".into())
        .parse()?;
    assert!((1..=32).contains(&count) && (1..=100_000).contains(&rounds));
    let profile = negotiate(mode)?;
    let mut pairs = Vec::new();
    for epoch in 1..=count {
        pairs.push(if common {
            Pair::Common(
                common_owner(&profile, Role::Client, epoch)?,
                common_owner(&profile, Role::Server, epoch)?,
            )
        } else {
            Pair::Hub(
                hub_owner(&profile, Role::Client, epoch)?,
                hub_owner(&profile, Role::Server, epoch)?,
            )
        });
    }
    let mut packet = frame(1, 1000);
    let mut wire = 0;
    let start = std::time::Instant::now();
    for round in 0..rounds {
        packet[54..62].copy_from_slice(&round.to_be_bytes());
        for pair in &mut pairs {
            wire += pair.round_trip(round, &packet)?;
        }
    }
    let elapsed = start.elapsed();
    for pair in pairs {
        match pair {
            Pair::Hub(tx, rx) => assert!(tx.drained() && rx.drained()),
            Pair::Common(tx, rx) => assert!(tx.drained()? && rx.drained()?),
        }
    }
    let frames = rounds * u64::from(count);
    eprintln!(
        "mode={mode:?} common={common} pairs={count} frames={frames} record_bytes={wire} elapsed_ns={}",
        elapsed.as_nanos()
    );
    Ok(())
}

#[test]
fn hub_aligned() -> TestResult {
    run(HubDataPlaneMode::Aligned, false)
}
#[test]
fn common_aligned() -> TestResult {
    run(HubDataPlaneMode::Aligned, true)
}
#[test]
fn hub_packed() -> TestResult {
    run(HubDataPlaneMode::Packed, false)
}
#[test]
fn common_packed() -> TestResult {
    run(HubDataPlaneMode::Packed, true)
}
