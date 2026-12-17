//! One optional fresh authentication inside an existing Common operation.

use super::*;

/// The caller's unchanged deadline, optionally sharing retry limits across attempts.
/// Existing fixed-deadline callers keep single-attempt behavior.
pub struct SetupDeadline<'a> {
    pub(super) end: Instant,
    pub(in crate::secure_udp) budget: Option<&'a mut UdpSetupBudget>,
}

impl SetupDeadline<'_> {
    /// Hand the current phase the same limits without moving the next phase's owner.
    pub fn reborrow(&mut self) -> SetupDeadline<'_> {
        SetupDeadline {
            end: self.end,
            budget: self.budget.as_deref_mut(),
        }
    }
}

impl From<Instant> for SetupDeadline<'_> {
    fn from(end: Instant) -> Self {
        Self { end, budget: None }
    }
}

impl<'a> From<&'a mut UdpSetupBudget> for SetupDeadline<'a> {
    fn from(budget: &'a mut UdpSetupBudget) -> Self {
        Self {
            end: budget.end,
            budget: Some(budget),
        }
    }
}

/// Initial authentication over a verified outer connection. Diagnostics are
/// write-only. The optional limits belong to the original service operation.
pub struct InitialSetup<'a, 'b> {
    pub(in crate::secure_udp) observe: &'a mut diagnostics::Observer<'b>,
    pub(in crate::secure_udp) budget: Option<&'a mut UdpSetupBudget>,
}

impl<'a, 'b> InitialSetup<'a, 'b> {
    /// Charge one operation across carrier replacements and membership.
    pub fn new(observe: &'a mut diagnostics::Observer<'b>, budget: &'a mut UdpSetupBudget) -> Self {
        Self {
            observe,
            budget: Some(budget),
        }
    }
}

impl<'a, F> From<&'a mut F> for InitialSetup<'a, 'a>
where
    F: FnMut(diagnostics::Observation) + Send,
{
    fn from(observe: &'a mut F) -> Self {
        Self {
            observe,
            budget: None,
        }
    }
}

impl<'a, 'b> From<&'a mut diagnostics::Observer<'b>> for InitialSetup<'a, 'b> {
    fn from(observe: &'a mut diagnostics::Observer<'b>) -> Self {
        Self {
            observe,
            budget: None,
        }
    }
}

/// Operation-local limits. Never derive permission to retry from diagnostics,
/// a generic socket timeout or an authentication failure.
pub struct UdpSetupBudget {
    end: Instant,
    gate_left: u32,
    pub(in crate::secure_udp) member_left: u32,
    wait: Duration,
    state: State,
}

#[derive(PartialEq)]
enum State {
    First,
    Stalled,
    Last,
}

impl UdpSetupBudget {
    /// Reserve room for one new exchange after several ordinary retransmissions.
    /// An idle responder still waits for Echo up to the original deadline.
    pub fn new(end: Instant, gate: gate::Config, member_attempts: u32, responder: bool) -> Self {
        // Reopen the responder first. Give the original client an additional
        // retransmission interval before replacing its own unconfirmed ticket.
        let wait = gate
            .cookie_ttl
            .max(gate.maximum_rto)
            .max(Duration::from_secs(3));
        let wait = if responder {
            wait
        } else {
            wait.saturating_add(gate.maximum_rto)
        };
        Self {
            end,
            gate_left: gate.gate_attempts,
            member_left: member_attempts,
            wait,
            state: State::First,
        }
    }

    /// Original deadline across both sockets.
    pub fn deadline(&self) -> Instant {
        self.end
    }

    /// Consume exactly one retry, after the previous future and its socket dropped.
    pub fn take_restart(&mut self) -> bool {
        if self.state != State::Stalled
            || self.end.saturating_duration_since(Instant::now()) < Duration::from_secs(1)
        {
            return false;
        }
        self.state = State::Last;
        true
    }

    /// A verified outer stream may close before the progress timer fires.
    /// Do not use this for opener, protection or certificate failures.
    pub fn interrupted(&mut self, error: &io::Error) {
        use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
        if self.can_restart()
            && matches!(
                error.kind(),
                BrokenPipe | ConnectionAborted | ConnectionReset | UnexpectedEof
            )
        {
            self.state = State::Stalled;
        }
    }

    pub(super) fn charge_gate(&mut self) -> Result<(), Error> {
        self.gate_left = self
            .gate_left
            .checked_sub(1)
            .ok_or(gate::Error::RetryExhausted)?;
        Ok(())
    }

    pub(in crate::secure_udp) fn can_restart(&self) -> bool {
        self.state == State::First && self.gate_left >= 2 && self.member_left > 0
    }

    pub(in crate::secure_udp) fn restart_at(
        &self,
        now: Instant,
        deadline: Instant,
    ) -> Option<Instant> {
        if !self.can_restart() {
            return None;
        }
        // Do not curtail a short operation or offer an unusable last attempt.
        let at = now.checked_add(self.wait)?;
        (at.checked_add(Duration::from_secs(1))? < deadline.min(self.end)).then_some(at)
    }

    pub(in crate::secure_udp) fn stall(&mut self) -> io::Error {
        self.state = State::Stalled;
        io::Error::new(
            io::ErrorKind::Interrupted,
            "no handshake progress from Common peer",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(end: Instant, responder: bool) -> Result<UdpSetupBudget, Error> {
        let path = gate::Path {
            client: ([127, 0, 0, 1], 41230).into(),
            server: ([127, 0, 0, 1], 41231).into(),
        };
        let gate = gate::Config::new(path, [11; 32], 1)?;
        Ok(UdpSetupBudget::new(end, gate, 2, responder))
    }

    #[tokio::test(start_paused = true)]
    async fn common_restart_requires_progress_timeout_or_closed_outer_and_keeps_caps()
    -> Result<(), Error> {
        let now = Instant::now();
        let end = now + Duration::from_secs(30);
        let mut client = budget(end, false)?;
        let server = budget(end, true)?;
        assert_eq!(
            server.restart_at(now, end),
            Some(now + Duration::from_secs(3))
        );
        assert_eq!(
            client.restart_at(now, end),
            Some(now + Duration::from_secs(5))
        );
        assert_eq!(client.restart_at(now, now + Duration::from_secs(6)), None);
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidData,
            io::ErrorKind::TimedOut,
            io::ErrorKind::Interrupted,
            io::ErrorKind::Other,
        ] {
            client.interrupted(&kind.into());
            assert!(!client.take_restart());
        }
        client.charge_gate()?;
        client.charge_gate()?;
        client.member_left -= 1;
        client.interrupted(&io::ErrorKind::UnexpectedEof.into());
        assert!(client.take_restart());
        assert_eq!(client.deadline(), end);
        assert_eq!((client.gate_left, client.member_left), (10, 1));
        assert_eq!(client.restart_at(now, end), None);
        client.interrupted(&io::ErrorKind::ConnectionReset.into());
        assert!(!client.take_restart());
        for _ in 0..10 {
            client.charge_gate()?;
        }
        assert!(client.charge_gate().is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn common_restart_does_not_reopen_on_exhaustion_or_late_wake() -> Result<(), Error> {
        let now = Instant::now();
        let end = now + Duration::from_secs(10);
        let mut limits = budget(end, false)?;
        limits.gate_left = 1;
        assert_eq!(limits.restart_at(now, end), None);
        limits.gate_left = 2;
        limits.member_left = 0;
        assert_eq!(limits.restart_at(now, end), None);
        limits.member_left = 1;
        let _ = limits.stall();
        tokio::time::advance(Duration::from_millis(9_500)).await;
        assert!(!limits.take_restart());
        Ok(())
    }
}
