//! The deadline starts before socket creation and covers all requested lanes.

use super::*;
use tokio::time::{Instant as Clock, timeout_at};

#[derive(Clone, Copy)]
pub(in crate::hub) struct Budget {
    pub started: Clock,
    pub end: Clock,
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
        Ok(Self { started, end })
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

    pub async fn connect(
        self,
        setup: impl Future<Output = io::Result<HubClient>>,
    ) -> io::Result<HubClient> {
        self.remaining()?;
        let result = timeout_at(self.end, setup).await.map_err(|_| expired())?;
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
