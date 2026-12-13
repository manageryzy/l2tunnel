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
            assert_eq!(
                update.as_mut().poll(&mut cx),
                Poll::Ready(Err(RateBudgetError::Timeout))
            );
            assert_eq!(driver.bucket.rate, original);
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
    assert_eq!(driver.bucket.rate, original);
    assert_eq!(
        update.as_mut().poll(&mut cx),
        Poll::Ready(Err(RateBudgetError::Timeout))
    );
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
