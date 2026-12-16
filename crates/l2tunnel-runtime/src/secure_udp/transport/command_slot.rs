//! A bounded local request and reply for one Common control service.
//! The service owns wire validation, deadlines and peer correlation.
use std::sync::Mutex;
use tokio::sync::oneshot;

type Reply<R, E> = oneshot::Sender<Result<R, E>>;

enum State<Q, R, E> {
    Idle(u32),
    // The port takes the request once. A detached caller releases only the reply.
    Pending {
        id: u32,
        request: Option<Q>,
        reply: Option<Reply<R, E>>,
    },
    Closed,
}

pub(super) struct Slot<Q, R, E> {
    state: Mutex<State<Q, R, E>>,
    busy: E,
    closed: E,
}

impl<Q, R, E: Copy> Slot<Q, R, E> {
    pub(super) fn new(busy: E, closed: E) -> Self {
        Self {
            state: Mutex::new(State::Idle(1)),
            busy,
            closed,
        }
    }

    pub(super) async fn submit(&self, request: Q, wake: impl FnOnce()) -> Result<R, E> {
        let receiver = self.request(request)?;
        wake();
        receiver.await.unwrap_or(Err(self.closed))
    }

    fn request(&self, request: Q) -> Result<oneshot::Receiver<Result<R, E>>, E> {
        let mut state = self.state.lock().map_err(|_| self.closed)?;
        let id = match *state {
            State::Idle(next) => next,
            State::Closed => return Err(self.closed),
            _ => return Err(self.busy),
        };
        let (reply, receiver) = oneshot::channel();
        *state = State::Pending {
            id,
            request: Some(request),
            reply: Some(reply),
        };
        Ok(receiver)
    }

    pub(super) fn take_queued(&self) -> Option<(u32, Q)> {
        let mut state = self.state.lock().ok()?;
        let State::Pending { id, request, .. } = &mut *state else {
            return None;
        };
        Some((*id, request.take()?))
    }

    // End the caller's wait while keeping this serial number and service
    // reserved. Only the owner that resolves the exchange can reopen it.
    pub(super) fn detach(&self, error: E) {
        let reply = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            let State::Pending {
                request: None,
                reply,
                ..
            } = &mut *state
            else {
                return;
            };
            reply.take()
        };
        if let Some(tx) = reply {
            let _ = tx.send(Err(error));
        }
    }

    pub(super) fn finish(&self, result: Result<R, E>) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let State::Pending {
            id, request: None, ..
        } = *state
        else {
            return;
        };
        // Each service has its own nonzero, wrapping wire request sequence.
        let next = State::Idle(id.wrapping_add(1).max(1));
        let previous = std::mem::replace(&mut *state, next);
        drop(state);
        if let State::Pending {
            reply: Some(reply), ..
        } = previous
        {
            let _ = reply.send(result);
        }
    }

    pub(super) fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let previous = std::mem::replace(&mut *state, State::Closed);
        drop(state);
        if let State::Pending {
            reply: Some(reply), ..
        } = previous
        {
            let _ = reply.send(Err(self.closed));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestSlot = Slot<u8, u16, &'static str>;

    #[test]
    fn command_slot_is_busy_until_completion_even_when_the_caller_drops() -> Result<(), &'static str>
    {
        let slot = TestSlot::new("busy", "closed");
        drop(slot.request(4)?);
        slot.finish(Ok(11));
        assert_eq!(slot.request(5).err(), Some("busy"));
        assert_eq!(slot.take_queued(), Some((1, 4)));
        assert_eq!(slot.take_queued(), None);
        assert_eq!(slot.request(5).err(), Some("busy"));
        slot.finish(Ok(12));
        let mut reply = slot.request(5)?;
        assert_eq!(slot.take_queued(), Some((2, 5)));
        slot.finish(Ok(13));
        slot.close();
        assert_eq!(reply.try_recv().ok(), Some(Ok(13)));
        Ok(())
    }

    #[test]
    fn command_slot_closes_in_flight_once_and_skips_zero_on_wrap() -> Result<(), &'static str> {
        let mut slot = TestSlot::new("busy", "closed");
        *slot.state.get_mut().map_err(|_| "lock")? = State::Idle(u32::MAX);
        let mut first = slot.request(1)?;
        assert_eq!(slot.take_queued(), Some((u32::MAX, 1)));
        slot.finish(Err("refused"));
        assert_eq!(first.try_recv().ok(), Some(Err("refused")));
        let mut second = slot.request(2)?;
        assert_eq!(slot.take_queued(), Some((1, 2)));
        slot.close();
        slot.close();
        slot.finish(Ok(3));
        assert_eq!(second.try_recv().ok(), Some(Err("closed")));
        assert_eq!(slot.request(4).err(), Some("closed"));
        Ok(())
    }
}
