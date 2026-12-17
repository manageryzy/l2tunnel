//! The deadline starts before socket creation and covers all requested lanes.

use super::*;
use tokio::time::{Instant as Clock, timeout_at};

// Only the transport calls below can request a new attempt. In particular an
// error from socket protection, decoding or authentication is always final,
// even if it happens to carry the same io::ErrorKind.
#[derive(Debug)]
enum InterruptedSetup {
    Refused(io::Error),
    Handshake(io::Error),
}

impl std::fmt::Display for InterruptedSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(error) | Self::Handshake(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for InterruptedSetup {}

pub(super) fn connect_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::ConnectionRefused {
        io::Error::new(error.kind(), InterruptedSetup::Refused(error))
    } else {
        error
    }
}

pub(super) fn handshake_error(error: io::Error) -> io::Error {
    use io::ErrorKind::*;
    match error.kind() {
        BrokenPipe | ConnectionReset | ConnectionAborted | ConnectionRefused | UnexpectedEof => {
            io::Error::new(error.kind(), InterruptedSetup::Handshake(error))
        }
        _ => error,
    }
}

#[derive(Clone, Copy)]
pub(in crate::hub) struct Budget {
    pub started: Clock,
    pub end: Clock,
    fresh_handshake_available: bool,
}

impl Budget {
    pub fn new(timeout: Duration) -> io::Result<Self> {
        let started = Clock::now();
        let end = started
            .checked_add(timeout)
            .filter(|end| *end > started && u64::try_from(timeout.as_micros()).is_ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Hub client setup timeout",
                )
            })?;
        Ok(Self {
            started,
            end,
            fresh_handshake_available: true,
        })
    }

    pub fn protocol_end(self) -> Time {
        Time(u64::try_from((self.end - self.started).as_micros()).unwrap_or(u64::MAX))
    }

    pub fn now(self) -> io::Result<Time> {
        let elapsed = Time(u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX));
        if elapsed >= self.protocol_end() {
            return Err(expired());
        }
        Ok(elapsed)
    }

    pub fn remaining(self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Clock::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(expired)
    }

    /// First replay C_CONF on the original session. A restarted responder
    /// cannot answer that transcript, so leave room for one fresh M1.
    pub fn confirmation_delay(self, sent: u32) -> io::Result<Duration> {
        let remaining = self.remaining()?;
        if self.fresh_handshake_available
            && sent >= 2
            && (sent >= 3 || remaining < Duration::from_millis(1250))
            && remaining >= Duration::from_millis(250)
        {
            let error = io::Error::new(io::ErrorKind::TimedOut, "Hub confirmation stalled");
            return Err(io::Error::new(
                error.kind(),
                InterruptedSetup::Handshake(error),
            ));
        }
        Ok(Duration::from_millis(250 << sent.min(3)))
    }

    // Restart the complete logical attachment. A downlink reaching a new
    // daemon cannot make an uplink to its predecessor usable.
    async fn attempts<F: Future<Output = io::Result<HubClient>>>(
        mut self,
        mut setup: impl FnMut(Self) -> F,
    ) -> io::Result<HubClient> {
        let mut backoff = [100, 250, 500, 1000].into_iter();
        loop {
            self.remaining()?;
            let error = match setup(self).await {
                Ok(client) => return Ok(client),
                Err(error) => error.downcast::<InterruptedSetup>()?,
            };
            match error {
                InterruptedSetup::Refused(error) => {
                    let Some(delay) = backoff.next().map(Duration::from_millis) else {
                        return Err(error);
                    };
                    if self.remaining()? <= delay {
                        return Err(error);
                    }
                    tokio::time::sleep(delay).await;
                }
                InterruptedSetup::Handshake(error) => {
                    if !self.fresh_handshake_available {
                        return Err(error);
                    }
                    self.fresh_handshake_available = false;
                }
            }
        }
    }

    pub async fn connect<F: Future<Output = io::Result<HubClient>>>(
        self,
        setup: impl FnMut(Self) -> F,
    ) -> io::Result<HubClient> {
        let result = timeout_at(self.end, self.attempts(setup))
            .await
            .map_err(|_| expired())?;
        // A synchronous callback or a ready I/O future can finish after the timer.
        if Clock::now() >= self.end {
            match result {
                Ok(client) => client.control().request_shutdown(),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => return Err(error),
                Err(_) => {}
            }
            return Err(expired());
        }
        result
    }
}

fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Hub client setup deadline elapsed")
}

// Signal a lane that cannot stay active if a paired setup or update is cancelled.
pub(in crate::hub) struct PendingLane(Option<watch::Sender<bool>>);

impl PendingLane {
    pub fn new(lane: &HubClientLaneMeta) -> Self {
        Self(Some(lane.shutdown_tx.clone()))
    }

    pub fn commit(mut self) {
        self.0 = None;
    }
}

impl Drop for PendingLane {
    fn drop(&mut self) {
        if let Some(shutdown) = &self.0 {
            let _ = shutdown.send(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn fresh_confirmation_attempt_is_bounded_by_original_deadline() -> io::Result<()> {
        let budget = Budget::new(Duration::from_secs(5))?;
        let mut attempts = 0;
        let result = budget
            .connect(|attempt| {
                attempts += 1;
                assert_eq!(attempt.started, budget.started);
                assert_eq!(attempt.end, budget.end);
                async move {
                    for sent in 0..10 {
                        tokio::time::sleep(attempt.confirmation_delay(sent)?).await;
                    }
                    Err(io::Error::other("deadline missed"))
                }
            })
            .await;
        assert_eq!(attempts, 2);
        assert_eq!(Clock::now(), budget.end);
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn only_transport_interruptions_reopen_a_handshake() -> io::Result<()> {
        use io::ErrorKind::*;
        for (kind, wrap, expected) in [
            (PermissionDenied, handshake_error as fn(_) -> _, 1),
            (InvalidData, handshake_error, 1),
            (UnexpectedEof, handshake_error, 2),
            (ConnectionReset, handshake_error, 2),
            (ConnectionRefused, connect_error, 5),
            // Matching OS error propagated from a protector or configuration.
            (ConnectionRefused, std::convert::identity, 1),
        ] {
            let mut attempts = 0;
            let result = Budget::new(Duration::from_secs(10))?
                .connect(|_| {
                    attempts += 1;
                    std::future::ready(Err(wrap(io::Error::from(kind))))
                })
                .await;
            assert_eq!(attempts, expected);
            assert_eq!(result.err().map(|e| e.kind()), Some(kind));
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn protocol_clock_counts_time_spent_before_noise_and_between_lanes() -> io::Result<()> {
        let budget = Budget::new(Duration::from_secs(10))?;
        tokio::time::advance(Duration::from_secs(7)).await;
        assert_eq!(budget.remaining()?, Duration::from_secs(3));
        assert_eq!(budget.now()?, Time(7_000_000));
        assert_eq!(budget.protocol_end(), Time(10_000_000));
        tokio::time::advance(Duration::from_secs(3)).await;
        assert_eq!(
            budget.remaining().err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(
            budget.now().err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        Ok(())
    }
}
