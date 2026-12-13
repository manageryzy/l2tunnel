//! Bounded automatic outage and lease-expiry recovery for fixed-peer sessions (`CL-38`).
//!
//! When enabled, recoverable session terminations (`lease_expired`, `peer_timeout`,
//! Hub `peer_closed`, transient `io_error`) schedule a bounded exponential-backoff fresh-authentication
//! reconnect (fresh Noise DH handshake + Ed25519 member proof on a new generation).
//! Old-session nonces and packets are never replayed. Any explicit user command
//! (`disconnect`, `connect`, `reconnect`, `stop`) immediately cancels pending recovery.

use std::time::Duration;
use tokio::time::Instant;

use crate::local::{RecoveryStatus, Role};

use super::{Observation, Terminal};

/// Hard upper bound on automatic recovery retries per outage episode.
pub const MAX_RECOVERY_ATTEMPTS: u32 = 20;

/// Bounded automatic recovery policy for a service instance (`CL-38`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutoRecoveryPolicy {
    /// Whether automatic fresh-authentication recovery is active.
    pub enabled: bool,
    /// Maximum consecutive recovery attempts before transitioning to `recovery_exhausted`.
    pub max_attempts: u32,
    /// Initial backoff delay before the first retry after a peer timeout or I/O outage.
    pub initial_backoff: Duration,
    /// Upper cap on exponential backoff between retries.
    pub max_backoff: Duration,
}

impl Default for AutoRecoveryPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_attempts: 6,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }
}

impl AutoRecoveryPolicy {
    /// Standard daemon policy: bounded automatic recovery enabled (`6` attempts, `1s..=30s`).
    #[must_use]
    pub fn default_enabled() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    fn effective_max_attempts(self) -> u32 {
        self.max_attempts.min(MAX_RECOVERY_ATTEMPTS)
    }
}

/// Extract a distinct, bounded snake_case termination reason from a stopped session.
pub(super) fn classify_stop_reason(
    observation: Option<&Observation>,
    terminal: Terminal,
) -> &'static str {
    if let Some(Observation::SecureUdpCommon(frame)) = observation
        && let Some(runtime) = &frame.runtime
        && let Some(reason) = runtime.terminal
    {
        use l2tunnel_runtime::secure_udp::transport::StopReason;
        return match reason {
            StopReason::Cancelled => "cancelled",
            StopReason::ProxyRetired => "proxy_retired",
            StopReason::LeaseExpired => "lease_expired",
            StopReason::PeerTimeout => "peer_timeout",
            StopReason::NativeStall => "native_stall",
            StopReason::PolicyTimeout => "policy_timeout",
            StopReason::Protocol => "protocol",
            StopReason::CounterExhausted => "counter_exhausted",
            StopReason::Io(_) => "io_error",
        };
    }
    if let Some(Observation::HubClient(frame)) = observation
        && let Some(term) = &frame.termination
    {
        use l2tunnel_runtime::hub::HubSessionExitReason;
        return match term.reason {
            HubSessionExitReason::IdleTimeout { .. } => "peer_timeout",
            HubSessionExitReason::DeviceClosed => "device_closed",
            HubSessionExitReason::PeerClosed => "peer_closed",
            HubSessionExitReason::Cancelled => "cancelled",
            HubSessionExitReason::Shutdown => "closed",
            HubSessionExitReason::Io { .. } => "io_error",
        };
    }
    match terminal {
        Terminal::Aborted => "cancelled",
        Terminal::Closed => "closed",
        Terminal::Failed(failure) => match failure.kind {
            std::io::ErrorKind::TimedOut => "timed_out",
            std::io::ErrorKind::ConnectionRefused => "connection_refused",
            std::io::ErrorKind::PermissionDenied => "permission_denied",
            std::io::ErrorKind::NotFound => "not_found",
            std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => "protocol",
            _ => "io_error",
        },
    }
}

#[cfg(unix)]
pub(super) fn transient_connect_error(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind;
    matches!(
        kind,
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::BrokenPipe
            | ErrorKind::TimedOut
            | ErrorKind::UnexpectedEof
            | ErrorKind::AddrNotAvailable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
    )
}

/// A closed Hub peer can return. Local shutdown, device EOF and protocol errors
/// must not start another connection.
pub(super) fn is_recoverable(reason: &str) -> bool {
    matches!(
        reason,
        "lease_expired" | "counter_exhausted" | "peer_timeout" | "peer_closed" | "io_error"
    )
}

#[derive(Clone, Copy, Debug)]
struct Attempt {
    number: u32,
    reason: &'static str,
    role: Role,
}

#[derive(Debug, Default)]
enum RecoveryPhase {
    #[default]
    Idle,
    Waiting(Attempt, Instant),
    Authenticating(Attempt),
    Exhausted(Attempt),
}

/// One service-owned episode, shared by Common and Hub clients.
#[derive(Debug, Default)]
pub(super) struct RecoveryTracker {
    policy: AutoRecoveryPolicy,
    phase: RecoveryPhase,
    total_recoveries: u64,
    last_reason: Option<&'static str>,
}

impl RecoveryTracker {
    pub(super) fn set_policy(&mut self, policy: AutoRecoveryPolicy) {
        self.policy = policy;
        // A policy change can stop future retries. Only the owner can
        // cancel a setup it has already started.
        if (!policy.enabled || policy.effective_max_attempts() == 0)
            && !matches!(self.phase, RecoveryPhase::Authenticating(_))
        {
            self.cancel();
        }
    }

    pub(super) fn cancel(&mut self) {
        self.phase = RecoveryPhase::Idle;
    }

    pub(super) fn owner_closed(&mut self) {
        if matches!(
            self.phase,
            RecoveryPhase::Waiting(..) | RecoveryPhase::Authenticating(_)
        ) {
            self.cancel();
        }
    }

    fn schedule(&mut self, attempt: Attempt) -> bool {
        let delay = self.backoff(attempt.number, attempt.reason, attempt.role);
        let Some(at) = self
            .next_generation()
            .and_then(|_| Instant::now().checked_add(delay))
        else {
            self.phase = RecoveryPhase::Exhausted(attempt);
            return false;
        };
        self.phase = RecoveryPhase::Waiting(attempt, at);
        true
    }

    pub(super) fn schedule_on_stop(&mut self, reason: &'static str, role: Role) -> bool {
        if !self.policy.enabled
            || self.policy.effective_max_attempts() == 0
            || !is_recoverable(reason)
            || matches!(role, Role::Unconfigured)
        {
            self.cancel();
            return false;
        }
        self.last_reason = Some(reason);
        self.schedule(Attempt {
            number: 1,
            reason,
            role,
        })
    }

    pub(super) fn next_generation(&self) -> Option<super::OperationId> {
        // Count publications for this service lifetime, independent of
        // intervening connects, cancellations and failed setups.
        super::FIRST_RECOVERY
            .checked_add(self.total_recoveries)
            .filter(|id| *id < 2 * super::FIRST_RECOVERY)
            .map(super::OperationId)
    }

    pub(super) fn next_retry(&self) -> Option<Instant> {
        match self.phase {
            RecoveryPhase::Waiting(_, at) => Some(at),
            _ => None,
        }
    }

    pub(super) fn take_due(&mut self) -> bool {
        if let RecoveryPhase::Waiting(attempt, at) = self.phase
            && Instant::now() >= at
        {
            self.phase = RecoveryPhase::Authenticating(attempt);
            return true;
        }
        false
    }

    /// Return true only on the transition to exhausted.
    pub(super) fn record_attempt_failure(&mut self) -> bool {
        let RecoveryPhase::Authenticating(attempt) = self.phase else {
            return false;
        };
        if !self.policy.enabled || attempt.number >= self.policy.effective_max_attempts() {
            self.phase = RecoveryPhase::Exhausted(attempt);
            return true;
        }
        !self.schedule(Attempt {
            number: attempt.number + 1,
            ..attempt
        })
    }

    pub(super) fn mark_recovered(&mut self) {
        if matches!(self.phase, RecoveryPhase::Authenticating(_)) {
            self.phase = RecoveryPhase::Idle;
            self.total_recoveries = self.total_recoveries.saturating_add(1);
        }
    }

    pub(super) fn snapshot(&self, now: Instant) -> Option<RecoveryStatus> {
        let (active, attempt, reason, next_retry_ms) = match self.phase {
            RecoveryPhase::Waiting(a, at) => {
                let ms = u64::try_from(at.saturating_duration_since(now).as_millis())
                    .unwrap_or(u64::MAX);
                (true, a.number, a.reason, Some(ms))
            }
            RecoveryPhase::Authenticating(a) => (true, a.number, a.reason, None),
            RecoveryPhase::Exhausted(a) => (false, a.number, a.reason, None),
            RecoveryPhase::Idle if self.total_recoveries > 0 => {
                (false, 0, self.last_reason.unwrap_or("recovered"), None)
            }
            RecoveryPhase::Idle => return None,
        };
        Some(RecoveryStatus {
            active,
            attempt,
            max_attempts: self.policy.effective_max_attempts(),
            next_retry_ms,
            reason: reason.to_owned(),
            total_recoveries: self.total_recoveries,
        })
    }

    fn backoff(&self, attempt: u32, reason: &str, role: Role) -> Duration {
        // Server re-listens first (50 ms socket settle); client waits slightly longer
        // (200 ms) on lease/counter rotation so the server listener is already bound
        // before the client sends its fresh Noise M1.
        if attempt <= 1 {
            if role == Role::Server {
                return Duration::from_millis(50);
            }
            if matches!(reason, "lease_expired" | "counter_exhausted") {
                return Duration::from_millis(200);
            }
        }
        let shift = attempt.saturating_sub(1).min(16);
        let factor = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.policy
            .initial_backoff
            .saturating_mul(factor)
            .min(self.policy.max_backoff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn request_and_recovery_ranges_never_overlap_or_wrap() {
        use super::super::{FIRST_RECOVERY, RequestKey};
        assert!(RequestKey::new(FIRST_RECOVERY - 1).is_some());
        assert!(RequestKey::new(FIRST_RECOVERY).is_none());
        let mut tracker = RecoveryTracker {
            total_recoveries: FIRST_RECOVERY - 1,
            policy: AutoRecoveryPolicy::default_enabled(),
            ..Default::default()
        };
        assert_eq!(
            tracker.next_generation().map(|id| id.value()),
            Some((1_u64 << 53) - 1)
        );
        assert!(tracker.schedule_on_stop("peer_closed", Role::Client));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(tracker.take_due());
        tracker.mark_recovered();
        assert!(tracker.next_generation().is_none());
        assert!(!tracker.schedule_on_stop("peer_closed", Role::Client));
        assert!(tracker.next_retry().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn status_covers_backoff_and_running_attempts_until_exhaustion() {
        let mut tracker = RecoveryTracker::default();
        tracker.set_policy(AutoRecoveryPolicy {
            max_attempts: 2,
            ..AutoRecoveryPolicy::default_enabled()
        });
        assert!(tracker.schedule_on_stop("peer_timeout", Role::Client));
        for attempt in 1..=2 {
            assert!(!tracker.take_due());
            let waiting = tracker.snapshot(Instant::now());
            assert!(
                waiting
                    .is_some_and(|s| s.active && s.attempt == attempt && s.next_retry_ms.is_some())
            );
            tokio::time::advance(Duration::from_secs(3)).await;
            assert!(tracker.take_due());
            assert!(tracker.next_retry().is_none());
            assert!(!tracker.take_due());
            let running = tracker.snapshot(Instant::now());
            assert!(running.is_some_and(|s| s.active
                && s.attempt == attempt
                && s.reason == "peer_timeout"
                && s.next_retry_ms.is_none()));
            assert_eq!(tracker.record_attempt_failure(), attempt == 2);
        }
        assert!(
            tracker
                .snapshot(Instant::now())
                .is_some_and(|s| !s.active && s.attempt == 2 && s.next_retry_ms.is_none())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn later_reauthentication_stays_observable_until_success_or_cancellation() {
        let mut tracker = RecoveryTracker::default();
        tracker.set_policy(AutoRecoveryPolicy::default_enabled());
        for completed in 0..=1 {
            assert!(tracker.schedule_on_stop("lease_expired", Role::Server));
            tokio::time::advance(Duration::from_millis(50)).await;
            assert!(tracker.take_due());
            assert!(tracker.snapshot(Instant::now()).is_some_and(|s| s.active
                && s.total_recoveries == completed
                && s.next_retry_ms.is_none()));
            if completed == 0 {
                tracker.mark_recovered();
            } else {
                tracker.cancel();
            }
            assert!(
                tracker
                    .snapshot(Instant::now())
                    .is_some_and(|s| !s.active && s.total_recoveries == 1)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn closing_the_service_clears_backoff_and_reauthentication() {
        use crate::service::channel;
        for in_flight in [false, true] {
            let (handle, run) = channel();
            handle.set_auto_recovery(AutoRecoveryPolicy::default_enabled());
            assert!(
                handle
                    .0
                    .lock()
                    .recovery
                    .schedule_on_stop("peer_timeout", Role::Client)
            );
            if in_flight {
                tokio::time::advance(Duration::from_secs(1)).await;
                assert!(handle.0.lock().recovery.take_due());
            }
            let status = || handle.0.lock().recovery.snapshot(Instant::now());
            assert!(status().is_some_and(|s| s.active));
            drop(run);
            assert!(status().is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_backoff_and_unrepresentable_deadlines_do_not_start() {
        let mut tracker = RecoveryTracker::default();
        tracker.set_policy(AutoRecoveryPolicy::default_enabled());
        assert!(tracker.schedule_on_stop("peer_timeout", Role::Client));
        tracker.set_policy(AutoRecoveryPolicy::default());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!tracker.take_due());
        assert!(tracker.snapshot(Instant::now()).is_none());
        tracker.set_policy(AutoRecoveryPolicy {
            initial_backoff: Duration::MAX,
            max_backoff: Duration::MAX,
            ..AutoRecoveryPolicy::default_enabled()
        });
        assert!(!tracker.schedule_on_stop("peer_timeout", Role::Client));
        assert!(tracker.next_retry().is_none());
        assert!(tracker.snapshot(Instant::now()).is_some_and(|s| !s.active));
    }
}
