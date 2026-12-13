//! Each listener owns its handlers. Reserve setup capacity at accept time
//! and keep the same deadline through authentication and final confirmation.

use super::*;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant as Deadline, sleep_until};

pub(in crate::hub) struct Connections {
    pub tasks: JoinSet<()>,
    pending: Arc<Semaphore>,
    timeout: Duration,
}

impl Connections {
    pub fn new(timeout: Duration) -> Self {
        Self {
            tasks: JoinSet::new(),
            pending: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES_TOTAL)),
            timeout,
        }
    }

    pub fn accept(&self, shutdown: &watch::Receiver<bool>) -> Option<Setup> {
        if *shutdown.borrow() {
            return None;
        }
        Some(Setup {
            deadline: Deadline::now().checked_add(self.timeout)?,
            shutdown: shutdown.clone(),
            _slot: Arc::clone(&self.pending).try_acquire_owned().ok()?,
        })
    }

    pub async fn drain(mut self) {
        while self.tasks.join_next().await.is_some() {}
    }
}

pub(in crate::hub) struct Setup {
    deadline: Deadline,
    shutdown: watch::Receiver<bool>,
    _slot: OwnedSemaphorePermit,
}

impl Setup {
    pub fn deadline(&self) -> Deadline {
        self.deadline
    }

    pub async fn wait<F: Future>(&mut self, stage: F) -> io::Result<F::Output> {
        let timeout = || io::Error::new(io::ErrorKind::TimedOut, "Hub setup deadline elapsed");
        if Deadline::now() >= self.deadline {
            return Err(timeout());
        }
        tokio::select! {
            biased;
            _ = self.shutdown.wait_for(|stop| *stop) => Err(io::ErrorKind::Interrupted.into()),
            _ = sleep_until(self.deadline) => Err(timeout()),
            value = stage => Ok(value),
        }
    }

    pub fn established(self) -> watch::Receiver<bool> {
        self.shutdown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{advance, sleep};

    #[tokio::test(start_paused = true)]
    async fn stages_share_deadline_and_only_pending_connections_consume_slots() -> io::Result<()> {
        let (stop, shutdown) = watch::channel(false);
        let clients = Connections::new(Duration::from_secs(10));
        let mut pending: Vec<_> = (0..MAX_PENDING_HANDSHAKES_TOTAL)
            .filter_map(|_| clients.accept(&shutdown))
            .collect();
        assert_eq!(pending.len(), MAX_PENDING_HANDSHAKES_TOTAL);
        assert!(clients.accept(&shutdown).is_none());
        let take = |p: &mut Vec<Setup>| p.pop().ok_or_else(|| io::Error::other("missing slot"));
        let mut first = take(&mut pending)?;
        let established = take(&mut pending)?.established();
        let mut replacement = clients
            .accept(&shutdown)
            .ok_or_else(|| io::Error::other("slot retained"))?;
        first.wait(sleep(Duration::from_secs(7))).await?;
        assert_eq!(
            first
                .wait(sleep(Duration::from_secs(4)))
                .await
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(Deadline::now(), first.deadline());
        advance(Duration::from_secs(2)).await;
        assert_eq!(
            replacement.wait(async {}).await.err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(!*established.borrow());
        drop(first);
        let mut last = clients
            .accept(&shutdown)
            .ok_or_else(|| io::Error::other("missing slot"))?;
        stop.send_replace(true);
        assert_eq!(
            last.wait(async {}).await.err().map(|e| e.kind()),
            Some(io::ErrorKind::Interrupted)
        );
        assert!(clients.accept(&shutdown).is_none());
        assert!(*established.borrow());
        Ok(())
    }
}
