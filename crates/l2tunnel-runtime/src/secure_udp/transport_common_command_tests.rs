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
