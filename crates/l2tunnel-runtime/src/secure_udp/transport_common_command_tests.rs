//! Cancellation before the runtime installs the session control ports.
use super::*;

#[test]
fn common_requests_dropped_before_port_installation_resolve_waiters() {
    use std::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let (handle, requests) = common_channel();
    // All three slots can be queued while the first wake fills the channel.
    let mut meters = std::pin::pin!(handle.meters_remote_read(String::new(), None, 1));
    let mut rates =
        std::pin::pin!(handle.set_rate_budget(MIN_RATE_BYTES_PER_SEC, MAX_RATE_BYTES_PER_SEC));
    let mut carrier = std::pin::pin!(handle.switch_carrier(CarrierTarget::UdpMediaLike));
    assert!(meters.as_mut().poll(&mut cx).is_pending());
    assert!(rates.as_mut().poll(&mut cx).is_pending());
    assert!(carrier.as_mut().poll(&mut cx).is_pending());
    drop(requests);
    assert!(matches!(
        meters.as_mut().poll(&mut cx),
        Poll::Ready(Err(RemoteMeterError::Closed))
    ));
    assert!(matches!(
        rates.as_mut().poll(&mut cx),
        Poll::Ready(Err(RateBudgetError::Closed))
    ));
    assert!(matches!(
        carrier.as_mut().poll(&mut cx),
        Poll::Ready(Err(CarrierSwitchError::Closed))
    ));
}

#[test]
fn common_requests_after_setup_cancellation_are_immediately_closed() {
    use std::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let (handle, requests) = common_channel();
    drop(requests);
    let mut rates =
        std::pin::pin!(handle.set_rate_budget(MIN_RATE_BYTES_PER_SEC, MAX_RATE_BYTES_PER_SEC));
    let mut meters = std::pin::pin!(handle.meters_remote_read(String::new(), None, 1));
    let mut carrier = std::pin::pin!(handle.switch_carrier(CarrierTarget::UdpStunLike));
    assert!(matches!(
        rates.as_mut().poll(&mut cx),
        Poll::Ready(Err(RateBudgetError::Closed))
    ));
    assert!(matches!(
        meters.as_mut().poll(&mut cx),
        Poll::Ready(Err(RemoteMeterError::Closed))
    ));
    assert!(matches!(
        carrier.as_mut().poll(&mut cx),
        Poll::Ready(Err(CarrierSwitchError::Closed))
    ));
}

#[tokio::test]
async fn common_requests_keep_independent_ids_and_service_errors() -> Result<(), &'static str> {
    use std::task::{Context, Waker};
    let (handle, requests) = common_channel();
    let mut cx = Context::from_waker(Waker::noop());
    let rate = MIN_RATE_BYTES_PER_SEC;
    assert_eq!(
        handle.set_rate_budget(0, rate).await,
        Err(RateBudgetError::InvalidRate)
    );
    let mut rates = std::pin::pin!(handle.set_rate_budget(rate, rate + 1));
    let mut meters = std::pin::pin!(handle.meters_remote_read("rx".into(), None, 7));
    let mut carrier = std::pin::pin!(handle.switch_carrier(CarrierTarget::UdpMediaLike));
    assert!(rates.as_mut().poll(&mut cx).is_pending());
    assert!(meters.as_mut().poll(&mut cx).is_pending());
    assert!(carrier.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        handle.set_rate_budget(rate, rate).await,
        Err(RateBudgetError::Busy)
    );
    assert_eq!(
        requests.services.rate_budget.take_queued(),
        Some((1, (rate, rate + 1)))
    );
    assert_eq!(
        requests.services.meters.take_queued(),
        Some((1, ("rx".into(), None, 7)))
    );
    assert_eq!(
        requests.services.carrier_switch.take_queued(),
        Some((1, CarrierTarget::UdpMediaLike))
    );
    requests.services.rate_budget.finish(Ok((rate, rate + 1)));
    requests
        .services
        .meters
        .finish(Err(RemoteMeterError::Malformed));
    requests
        .services
        .carrier_switch
        .finish(Err(CarrierSwitchError::UnsupportedCarrier));
    assert_eq!(rates.await, Ok((rate, rate + 1)));
    assert!(matches!(meters.await, Err(RemoteMeterError::Malformed)));
    assert!(matches!(
        carrier.await,
        Err(CarrierSwitchError::UnsupportedCarrier)
    ));
    let mut next = std::pin::pin!(handle.set_rate_budget(rate, rate));
    assert!(next.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        requests.services.rate_budget.take_queued(),
        Some((2, (rate, rate)))
    );
    drop(requests);
    assert_eq!(next.await, Err(RateBudgetError::Closed));
    Ok(())
}
