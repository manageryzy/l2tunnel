//! Local API v5 test ownership for one negotiated Hub session.
//! Hub uses in-band messages on the control lane. Common has its own TCP
//! and ICMP endpoints and retains its separate limits and cancellation.
use crate::local::tunnel_test::{
    Direction, PingResult, TestPhase, TestReply, TestRequest, TestState,
};
use crate::local::{OperationAction, OperationReply, WAIT_LIMIT_MS};
use l2tunnel_runtime::hub::HubClientControl;
use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// Hub generates one payload flow for up to ten seconds.
pub const MAX_SPEED_SECONDS: u32 = 10;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// One running test or the last report. Create a fresh owner on reconnect.
#[derive(Default)]
pub struct HubTests {
    slot: Mutex<Slot>,
}

#[derive(Default)]
struct Slot {
    closed: bool,
    job: Option<Job>,
}

struct Job {
    state: watch::Sender<TestState>,
    task: tokio::task::AbortHandle,
}

impl Job {
    fn cancel(&self) {
        if update(&self.state, |state| state.state = TestPhase::Cancelled) {
            self.task.abort();
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel();
    }
}

// Cancellation and late completion compete on the same report. Waiters
// subscribe to the original job and cannot follow a replacement by mistake.
fn update(tx: &watch::Sender<TestState>, apply: impl FnOnce(&mut TestState)) -> bool {
    tx.send_if_modified(|state| {
        if state.state != TestPhase::Running {
            return false;
        }
        apply(state);
        true
    })
}

fn initial(test: &TestRequest) -> Result<TestState, &'static str> {
    test.validate().map_err(|_| "invalid_test")?;
    let mut state = TestState {
        id: 0,
        kind: test.kind().into(),
        state: TestPhase::Running,
        direction: None,
        streams: None,
        duration_ms: None,
        elapsed_ms: 0,
        bytes: 0,
        bits_per_second: 0,
        samples: Vec::new(),
        ping: None,
        error: None,
    };
    match *test {
        TestRequest::Ping { .. } => state.ping = Some(PingResult::default()),
        TestRequest::Speed {
            direction,
            streams,
            duration_ms,
        } => {
            if streams != 1 {
                return Err("unsupported_streams");
            }
            if duration_ms > MAX_SPEED_SECONDS * 1000 {
                return Err("unsupported_duration");
            }
            state.direction = Some(direction);
            state.streams = Some(streams);
            state.duration_ms = Some(duration_ms);
        }
    }
    Ok(state)
}

fn elapsed(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

async fn measure(
    control: &HubClientControl,
    test: TestRequest,
    tx: &watch::Sender<TestState>,
    start: Instant,
) -> io::Result<()> {
    match test {
        TestRequest::Ping { count, interval_ms } => {
            // One outstanding echo gives one genuine RTT. The burst summary
            // cannot recover probe order or individual values. Never catch up
            // by sending a burst when a previous echo took longer than the gap.
            for index in 0..count {
                let sent = Instant::now();
                let probe = control.tunnel_ping(1, Duration::from_secs(1)).await?;
                if probe.sent != 1 || probe.received != 1 {
                    return Err(io::Error::other("incomplete Hub echo"));
                }
                let rtt = u32::try_from(probe.min_rtt_micros).map_err(io::Error::other)?;
                if !update(tx, |s| {
                    let ping = s.ping.get_or_insert_with(PingResult::default);
                    ping.sent = index + 1;
                    ping.rtts_us.push(Some(rtt));
                    ping.summarize();
                    s.elapsed_ms = elapsed(start);
                    if ping.sent == count {
                        s.state = TestPhase::Completed;
                    }
                }) {
                    return Ok(());
                }
                if index + 1 < count {
                    tokio::time::sleep_until(sent + Duration::from_millis(u64::from(interval_ms)))
                        .await;
                }
            }
        }
        TestRequest::Speed {
            direction,
            duration_ms,
            ..
        } => {
            let duration = Duration::from_millis(u64::from(duration_ms));
            let result = control
                .tunnel_speed_test(
                    direction == Direction::Upload,
                    duration,
                    duration + Duration::from_secs(5),
                )
                .await?;
            update(tx, |s| {
                s.elapsed_ms = result.elapsed_micros / 1000;
                s.bytes = result.bytes;
                s.bits_per_second = result.bps;
                // Hub returns only the final average, no per-second samples.
                s.state = TestPhase::Completed;
            });
        }
    }
    Ok(())
}

fn reply(ok: bool, code: &str, test: Option<TestState>) -> OperationReply {
    OperationReply {
        test: Some(Box::new(TestReply { test })),
        ..OperationReply::code(ok, code, None)
    }
}

impl HubTests {
    fn lock(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// End this generation and release any outstanding runtime request.
    pub fn close(&self) {
        let mut slot = self.lock();
        slot.closed = true;
        if let Some(job) = &slot.job {
            job.cancel();
        }
    }

    fn start(&self, control: &HubClientControl, test: TestRequest) -> OperationReply {
        let mut state = match initial(&test) {
            Ok(state) => state,
            Err(code) => return OperationReply::code(false, code, None),
        };
        if control.negotiated_profile().is_none() {
            return OperationReply::code(false, "unsupported", None);
        }
        let mut slot = self.lock();
        if slot.closed {
            return OperationReply::code(false, "not_connected", None);
        }
        if let Some(job) = &slot.job {
            let current = job.state.borrow();
            if current.state == TestPhase::Running {
                return reply(false, "busy", Some(current.clone()));
            }
        }
        let Ok(id) =
            NEXT_ID.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        else {
            return OperationReply::code(false, "id_exhausted", None);
        };
        state.id = id;
        let control = control.clone();
        let (tx, _) = watch::channel(state.clone());
        let sender = tx.clone();
        let task = tokio::spawn(async move {
            let start = Instant::now();
            if let Err(error) = measure(&control, test, &sender, start).await {
                update(&sender, |s| {
                    s.elapsed_ms = elapsed(start);
                    s.state = TestPhase::Failed;
                    s.error = Some(error.to_string().chars().take(160).collect());
                });
            }
        });
        slot.job = Some(Job {
            state: tx,
            task: task.abort_handle(),
        });
        reply(true, "accepted", Some(state))
    }

    fn cancel(&self, id: u64) -> OperationReply {
        let slot = self.lock();
        let Some(job) = &slot.job else {
            return reply(false, "unknown_test", None);
        };
        if job.state.borrow().id != id {
            return reply(false, "unknown_test", Some(job.state.borrow().clone()));
        }
        job.cancel();
        reply(true, "ok", Some(job.state.borrow().clone()))
    }

    async fn get(&self, id: Option<u64>, timeout_ms: u32) -> OperationReply {
        let Some(mut rx) = self.lock().job.as_ref().map(|j| j.state.subscribe()) else {
            return if id.is_some() {
                reply(false, "unknown_test", None)
            } else {
                reply(true, "ok", None)
            };
        };
        if id.is_some_and(|wanted| rx.borrow().id != wanted) {
            return reply(false, "unknown_test", None);
        }
        if timeout_ms > 0 {
            let wait = Duration::from_millis(u64::from(timeout_ms.min(WAIT_LIMIT_MS)));
            let _ =
                tokio::time::timeout(wait, rx.wait_for(|s| s.state != TestPhase::Running)).await;
        }
        reply(true, "ok", Some(rx.borrow().clone()))
    }

    /// Dispatch only the three typed test commands for this session.
    pub async fn request(
        &self,
        control: &HubClientControl,
        action: OperationAction,
    ) -> OperationReply {
        match action {
            OperationAction::TestStart { test } => self.start(control, test),
            OperationAction::TestCancel { id } => self.cancel(id),
            OperationAction::TestGet { id, timeout_ms } => self.get(id, timeout_ms).await,
            _ => OperationReply::code(false, "unsupported", None),
        }
    }
}
