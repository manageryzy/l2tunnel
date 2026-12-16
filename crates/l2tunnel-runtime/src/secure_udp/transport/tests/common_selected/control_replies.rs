//! Exercise authenticated profile dispatch against the actual Common ports.
use super::*;
use l2tunnel_meters::wire::{Code, Refusal};
use std::task::{Context, Poll, Waker};

const SEND: u64 = 500_000;
const RECEIVE: u64 = 750_000;

fn rate_frame(kind: u8, code: u8, id: u32, send: u64, receive: u64) -> Vec<u8> {
    let mut wire = vec![1, kind, code, 0];
    wire.extend(id.to_be_bytes());
    wire.extend(send.to_be_bytes());
    wire.extend(receive.to_be_bytes());
    wire
}

fn attach(driver: &mut Driver) -> (CommonControlHandle, CommonControlRequests) {
    let (handle, requests) = common_channel();
    driver.install_rate_budget(Some(requests.services.rate_budget.clone()));
    driver.install_remote_meters(Some(requests.services.meters.clone()));
    (handle, requests)
}

fn meter_refusal(id: u32) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    Refusal {
        id,
        code: Code::Busy,
    }
    .encode(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn fill_liveness(driver: &mut Driver, now: u64) -> Result {
    for nonce in 1..=32 {
        if driver
            .submit(
                now,
                driver.records.control_scope(),
                control::Body::Pong { nonce },
                now + 1_000_000,
                true,
            )?
            .is_none()
        {
            return Ok(());
        }
    }
    Err("fixture never reached the bounded control limit".into())
}

#[tokio::test]
async fn common_rate_ack_requires_submission_and_preserves_the_original_cap() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let driver = &mut fixture.endpoints[0].driver;
    let (handle, _requests) = attach(driver);
    let now = fixture.now;
    fill_liveness(driver, now)?;
    let mut cx = Context::from_waker(Waker::noop());
    let mut update = std::pin::pin!(handle.set_rate_budget(SEND, RECEIVE));
    assert!(update.as_mut().poll(&mut cx).is_pending());
    driver.service_rate_budget(now)?;
    let original = driver.bucket.rate;
    let deadline = driver.rate_budget_wake().ok_or("no pending rate request")?;
    driver.receive_rate_budget(now + 1, &rate_frame(2, 0, 1, SEND, RECEIVE))?;
    assert!(update.as_mut().poll(&mut cx).is_pending());
    assert_eq!(driver.bucket.rate, original);
    assert_eq!(driver.rate_budget_wake(), Some(deadline));
    driver.service_rate_budget(deadline)?;
    assert_eq!(
        update.as_mut().poll(&mut cx),
        Poll::Ready(Err(RateBudgetError::Timeout))
    );
    Ok(())
}

#[tokio::test]
async fn common_meter_refusal_requires_submission_and_preserves_the_original_cap() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let driver = &mut fixture.endpoints[0].driver;
    let (handle, _requests) = attach(driver);
    let now = fixture.now;
    fill_liveness(driver, now)?;
    let mut cx = Context::from_waker(Waker::noop());
    let mut read = std::pin::pin!(handle.meters_remote_read(String::new(), None, 3));
    assert!(read.as_mut().poll(&mut cx).is_pending());
    driver.service_remote_meters(now)?;
    let deadline = driver.remote_meters_wake().ok_or("no pending read")?;
    driver.receive_remote_meters(now + 1, &meter_refusal(1)?);
    assert!(read.as_mut().poll(&mut cx).is_pending());
    assert_eq!(driver.remote_meters_wake(), Some(deadline));
    driver.service_remote_meters(deadline)?;
    assert_eq!(
        read.as_mut().poll(&mut cx),
        Poll::Ready(Err(RemoteMeterError::Timeout))
    );
    Ok(())
}

#[tokio::test]
async fn common_rate_and_meter_replies_respect_exact_expiry_before_service_turn() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    for (index, endpoint) in fixture.endpoints.iter_mut().enumerate() {
        let driver = &mut endpoint.driver;
        let (handle, _requests) = attach(driver);
        let mut cx = Context::from_waker(Waker::noop());
        let mut update = std::pin::pin!(handle.set_rate_budget(SEND, RECEIVE));
        let mut read = std::pin::pin!(handle.meters_remote_read(String::new(), None, 3));
        assert!(update.as_mut().poll(&mut cx).is_pending());
        assert!(read.as_mut().poll(&mut cx).is_pending());
        let original = driver.bucket.rate;
        driver.service_remote_meters(fixture.now)?;
        driver.service_rate_budget(fixture.now)?;
        let cap = fixture.now + 2_000_000;
        let at = if index == 0 { cap - 1 } else { cap };
        driver.receive_remote_meters(at, &meter_refusal(2)?);
        driver.receive_rate_budget(at, &rate_frame(2, 0, 2, SEND, RECEIVE))?;
        if at < cap {
            assert!(update.as_mut().poll(&mut cx).is_pending());
            assert!(read.as_mut().poll(&mut cx).is_pending());
        }
        driver.receive_remote_meters(at, &meter_refusal(1)?);
        driver.receive_rate_budget(at, &rate_frame(2, 0, 1, SEND, RECEIVE))?;
        if at == cap {
            assert_eq!(
                read.as_mut().poll(&mut cx),
                Poll::Ready(Err(RemoteMeterError::Timeout))
            );
            assert!(update.as_mut().poll(&mut cx).is_pending());
            assert_eq!(driver.bucket.rate, original);
            assert_eq!(driver.rate_budget_wake(), Some(cap + 2_000_000));
        } else {
            assert_eq!(
                read.as_mut().poll(&mut cx),
                Poll::Ready(Err(RemoteMeterError::PeerRefused(Code::Busy)))
            );
            assert_eq!(
                update.as_mut().poll(&mut cx),
                Poll::Ready(Ok((SEND, RECEIVE)))
            );
            assert_eq!(driver.bucket.rate, SEND);
        }
    }
    Ok(())
}

#[tokio::test]
async fn common_rate_rejects_bad_request_codes() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let driver = &mut fixture.endpoints[0].driver;
    let (_handle, _requests) = attach(driver);
    let now = fixture.now;
    let original = driver.bucket.rate;
    driver.receive_rate_budget(now, &rate_frame(1, 1, 1, SEND, RECEIVE))?;
    assert_eq!(driver.bucket.rate, original);
    assert_eq!(driver.rate_budget_wake(), None);
    Ok(())
}

#[tokio::test]
async fn common_rate_reserves_reply_space_before_applying() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let driver = &mut fixture.endpoints[0].driver;
    let (_handle, _requests) = attach(driver);
    let now = fixture.now;
    for id in 1..=4 {
        driver.receive_rate_budget(now, &rate_frame(1, 0, id, SEND, RECEIVE))?;
    }
    assert_eq!(driver.bucket.rate, RECEIVE);
    driver.receive_rate_budget(now, &rate_frame(1, 0, 5, RECEIVE, SEND))?;
    assert_eq!(driver.bucket.rate, RECEIVE);
    Ok(())
}

#[tokio::test]
async fn common_rate_ack_at_expiry_cannot_mutate_the_live_budget() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let driver = &mut fixture.endpoints[0].driver;
    let (handle, _requests) = attach(driver);
    let mut cx = Context::from_waker(Waker::noop());
    let mut update = std::pin::pin!(handle.set_rate_budget(SEND, RECEIVE));
    assert!(update.as_mut().poll(&mut cx).is_pending());
    let original = driver.bucket.rate;
    driver.service_rate_budget(fixture.now)?;
    let cap = driver.rate_budget_wake().ok_or("no pending rate request")?;
    driver.receive_rate_budget(cap, &rate_frame(2, 0, 1, SEND, RECEIVE))?;
    driver.receive_rate_budget(cap, &rate_frame(5, 0, 1, SEND, RECEIVE))?;
    assert!(update.as_mut().poll(&mut cx).is_pending());
    assert_eq!(driver.bucket.rate, original);
    driver.service_rate_budget(cap + 500_000)?;
    driver.receive_rate_budget(cap + 500_001, &rate_frame(2, 0, 1, SEND, RECEIVE))?;
    assert!(update.as_mut().poll(&mut cx).is_pending());
    assert_eq!(driver.rate_budget_wake(), Some(cap + 2_000_000));
    driver.receive_rate_budget(cap + 2_000_000, &rate_frame(5, 0, 1, SEND, RECEIVE))?;
    assert_eq!(driver.bucket.rate, original);
    assert_eq!(
        update.as_mut().poll(&mut cx),
        Poll::Ready(Err(RateBudgetError::OutcomeUnknown))
    );
    assert_eq!(
        handle.set_rate_budget(RECEIVE, SEND).await,
        Err(RateBudgetError::Busy)
    );
    driver.service_rate_budget(cap + 2_000_001)?;
    driver.receive_rate_budget(cap + 2_000_002, &rate_frame(5, 0, 1, SEND, RECEIVE))?;
    assert_eq!(driver.bucket.rate, SEND);
    Ok(())
}

#[tokio::test]
async fn expired_budget_reply_recovers_on_the_same_authenticated_session() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let (handle, _requests) = attach(&mut fixture.endpoints[0].driver);
    let (_peer, _peer_requests) = attach(&mut fixture.endpoints[1].driver);
    let mut update = std::pin::pin!(handle.set_rate_budget(SEND, RECEIVE));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(update.as_mut().poll(&mut cx).is_pending());
    let start = fixture.now;
    fixture.endpoints[0].driver.service_rate_budget(start)?;
    // Deliver the request through the real Liveness stream but starve the
    // responder's reply queue until its first ACK has expired.
    for _ in 0..2050 {
        fixture.turn().await?;
        fixture.endpoints[0]
            .driver
            .service_rate_budget(fixture.now)?;
    }
    assert_eq!(fixture.endpoints[1].driver.bucket.rate, RECEIVE);
    assert!(update.as_mut().poll(&mut cx).is_pending());
    for _ in 0..200 {
        for endpoint in &mut fixture.endpoints {
            endpoint.driver.service_rate_budget(fixture.now)?;
        }
        fixture.turn().await?;
        if let Poll::Ready(result) = update.as_mut().poll(&mut cx) {
            assert_eq!(result, Ok((SEND, RECEIVE)));
            assert_eq!(fixture.endpoints[0].driver.bucket.rate, SEND);
            return Ok(());
        }
    }
    Err("verification never confirmed the original budget".into())
}

#[tokio::test]
async fn common_budget_recovers_after_the_caller_timed_out_and_allows_another_change() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let (handle, _requests) = attach(&mut fixture.endpoints[0].driver);
    let (_peer, _peer_requests) = attach(&mut fixture.endpoints[1].driver);
    let mut update = std::pin::pin!(handle.set_rate_budget(SEND, RECEIVE));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(update.as_mut().poll(&mut cx).is_pending());
    let original = fixture.endpoints[0].driver.bucket.rate;
    let start = fixture.now;
    fixture.endpoints[0].driver.service_rate_budget(start)?;
    // Expire the queued ACK and the first two outcome reports. Keep the
    // authenticated control streams and ordinary transport turns running.
    for _ in 0..6050 {
        fixture.turn().await?;
        fixture.endpoints[0]
            .driver
            .service_rate_budget(fixture.now)?;
    }
    assert_eq!(fixture.endpoints[0].driver.bucket.rate, original);
    assert_eq!(fixture.endpoints[1].driver.bucket.rate, RECEIVE);
    assert_eq!(
        update.as_mut().poll(&mut cx),
        Poll::Ready(Err(RateBudgetError::OutcomeUnknown))
    );
    assert_eq!(
        handle.set_rate_budget(RECEIVE, SEND).await,
        Err(RateBudgetError::Busy)
    );
    for _ in 0..250 {
        for endpoint in &mut fixture.endpoints {
            endpoint.driver.service_rate_budget(fixture.now)?;
        }
        fixture.turn().await?;
        if fixture.endpoints[0].driver.bucket.rate == SEND {
            break;
        }
    }
    assert_eq!(fixture.endpoints[0].driver.bucket.rate, SEND);
    let mut next = std::pin::pin!(handle.set_rate_budget(RECEIVE, SEND));
    assert!(next.as_mut().poll(&mut cx).is_pending());
    for _ in 0..250 {
        for endpoint in &mut fixture.endpoints {
            endpoint.driver.service_rate_budget(fixture.now)?;
        }
        fixture.turn().await?;
        if let Poll::Ready(result) = next.as_mut().poll(&mut cx) {
            assert_eq!(result, Ok((RECEIVE, SEND)));
            assert_eq!(fixture.endpoints[1].driver.bucket.rate, SEND);
            return Ok(());
        }
    }
    Err("next budget never completed on the same session".into())
}

#[tokio::test]
async fn budget_verification_checks_identity_rates_and_cached_refusals() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    for (index, endpoint) in fixture.endpoints.iter_mut().enumerate() {
        let driver = &mut endpoint.driver;
        let (handle, _requests) = attach(driver);
        let mut cx = Context::from_waker(Waker::noop());
        let mut update = std::pin::pin!(handle.set_rate_budget(SEND, RECEIVE));
        assert!(update.as_mut().poll(&mut cx).is_pending());
        let original = driver.bucket.rate;
        driver.service_rate_budget(fixture.now)?;
        let at = fixture.now + 2_000_000;
        driver.service_rate_budget(at)?;
        driver.receive_rate_budget(at + 1, &rate_frame(5, 0, 2, SEND, RECEIVE))?;
        assert!(update.as_mut().poll(&mut cx).is_pending());
        let error = if index == 0 {
            driver.receive_rate_budget(at + 2, &rate_frame(5, 2, 1, SEND, RECEIVE))?;
            RateBudgetError::Busy
        } else {
            driver.receive_rate_budget(at + 2, &rate_frame(5, 0, 1, SEND, RECEIVE + 1))?;
            RateBudgetError::Malformed
        };
        assert_eq!(update.as_mut().poll(&mut cx), Poll::Ready(Err(error)));
        assert_eq!(driver.bucket.rate, original);
    }
    Ok(())
}

#[tokio::test]
async fn missing_budget_proof_retires_the_id_without_mutation() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let now = fixture.now;
    let [a, b] = &mut fixture.endpoints;
    let (handle, _requests) = attach(&mut a.driver);
    let (_peer, _peer_requests) = attach(&mut b.driver);
    let mut update = std::pin::pin!(handle.set_rate_budget(SEND, RECEIVE));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(update.as_mut().poll(&mut cx).is_pending());
    let initial = (a.driver.bucket.rate, b.driver.bucket.rate);
    a.driver.service_rate_budget(now)?;
    let at = now + 2_000_000;
    a.driver.service_rate_budget(at)?;
    b.driver
        .receive_rate_budget(at, &rate_frame(4, 0, 1, SEND, RECEIVE))?;
    b.driver
        .receive_rate_budget(at + 1, &rate_frame(1, 0, 1, SEND, RECEIVE))?;
    a.driver
        .receive_rate_budget(at + 2, &rate_frame(5, 3, 1, SEND, RECEIVE))?;
    assert_eq!(
        update.as_mut().poll(&mut cx),
        Poll::Ready(Err(RateBudgetError::Timeout))
    );
    assert_eq!((a.driver.bucket.rate, b.driver.bucket.rate), initial);
    b.driver
        .receive_rate_budget(at + 3, &rate_frame(1, 0, 2, SEND, RECEIVE))?;
    assert_eq!(b.driver.bucket.rate, RECEIVE);
    Ok(())
}

#[tokio::test]
async fn common_rate_ack_and_refusal_validate_echoed_fields() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    for (endpoint, frame) in fixture.endpoints.iter_mut().zip([
        rate_frame(2, 1, 1, SEND, RECEIVE),
        rate_frame(3, 1, 1, RECEIVE, SEND),
    ]) {
        let driver = &mut endpoint.driver;
        let (handle, _requests) = attach(driver);
        let mut cx = Context::from_waker(Waker::noop());
        let mut update = std::pin::pin!(handle.set_rate_budget(SEND, RECEIVE));
        assert!(update.as_mut().poll(&mut cx).is_pending());
        let original = driver.bucket.rate;
        driver.service_rate_budget(fixture.now)?;
        driver.receive_rate_budget(fixture.now + 1, &frame)?;
        assert_eq!(
            update.as_mut().poll(&mut cx),
            Poll::Ready(Err(RateBudgetError::Malformed))
        );
        assert_eq!(driver.bucket.rate, original);
    }
    Ok(())
}

#[tokio::test]
async fn crossed_budgets_refuse_both_requests_then_allow_a_fresh_one() -> Result {
    let mut fixture = Fixture::new(cover::Appearance::QuicLike)?.await?;
    let now = fixture.now;
    let [a, b] = &mut fixture.endpoints;
    let (a, b) = (&mut a.driver, &mut b.driver);
    let (ha, _ra) = attach(a);
    let (hb, _rb) = attach(b);
    let original = (a.bucket.rate, b.bucket.rate);
    let mut cx = Context::from_waker(Waker::noop());
    let mut first = std::pin::pin!(ha.set_rate_budget(SEND, SEND));
    let mut second = std::pin::pin!(hb.set_rate_budget(RECEIVE, RECEIVE));
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    a.service_rate_budget(now)?;
    b.service_rate_budget(now)?;
    a.receive_rate_budget(now + 1, &rate_frame(1, 0, 1, RECEIVE, RECEIVE))?;
    b.receive_rate_budget(now + 1, &rate_frame(1, 0, 1, SEND, SEND))?;
    assert_eq!((a.bucket.rate, b.bucket.rate), original);
    a.receive_rate_budget(now + 2, &rate_frame(3, 2, 1, SEND, SEND))?;
    b.receive_rate_budget(now + 2, &rate_frame(3, 2, 1, RECEIVE, RECEIVE))?;
    assert_eq!(first.await, Err(RateBudgetError::Busy));
    assert_eq!(second.await, Err(RateBudgetError::Busy));
    let mut retry = std::pin::pin!(ha.set_rate_budget(SEND, RECEIVE));
    assert!(retry.as_mut().poll(&mut cx).is_pending());
    a.service_rate_budget(now + 3)?;
    b.receive_rate_budget(now + 4, &rate_frame(1, 0, 2, SEND, RECEIVE))?;
    a.receive_rate_budget(now + 5, &rate_frame(2, 0, 2, SEND, RECEIVE))?;
    assert_eq!(retry.await, Ok((SEND, RECEIVE)));
    b.receive_rate_budget(now + 6, &rate_frame(1, 0, 1, SEND, SEND))?;
    b.receive_rate_budget(now + 7, &rate_frame(1, 0, 2, RECEIVE, SEND))?;
    assert_eq!((a.bucket.rate, b.bucket.rate), (SEND, RECEIVE));
    Ok(())
}

#[test]
fn live_burst_recomputes_from_plan_and_accounts_for_clipped_tokens() -> Result {
    let mut bucket = Bucket::new(1_250_000_000, 8192);
    bucket.set_burst(8192, Some(bucket.rate));
    assert_eq!(bucket.burst, 4 << 20);
    bucket.refill(10_000)?;
    let before = bucket.discarded;
    bucket.set_burst(8192, Some(125_000));
    assert_eq!(bucket.allowance(), 64 << 10);
    assert_eq!(bucket.discarded - before, ((4 << 20) - (64 << 10)) * SCALE);
    for plan in [(4 << 20) - 1, 4 << 20, (4 << 20) + 1, 5 << 20] {
        bucket.set_burst(plan, Some(125_000));
        assert_eq!(bucket.burst, plan);
        assert_eq!(bucket.allowance(), 64 << 10);
    }
    bucket.set_burst(8192, None);
    assert_eq!(bucket.allowance(), 8192);
    Ok(())
}
