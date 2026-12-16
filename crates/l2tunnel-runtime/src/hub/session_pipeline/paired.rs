//! One in-flight transaction per pair, with two independently authenticated
//! votes. No lane installs a profile until its host has a committed decision.
use super::*;
use crate::hub::session_runner::SharedPeerTelemetry;
use l2tunnel_hub::control::{PairChange as Change, PairFrame as Frame, PairPhase as Phase};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::oneshot;

const RETRY: u64 = 100_000;
const LIMIT: u64 = 4_000_000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

type Profile = HubNegotiatedProfile;
type Report = io::Result<(u32, Profile)>;
type Snapshot = (Profile, Profile);
type Ack = oneshot::Sender<Report>;

/// Publish a consistent pair to readers while the two workers materialize
/// the decision. The owner removes the snapshot after both have reported.
#[derive(Clone, Default)]
pub(in crate::hub) struct ClientPair(Arc<Mutex<Option<Snapshot>>>);

impl ClientPair {
    pub(in crate::hub) fn read<T>(&self, f: impl FnOnce(Option<Snapshot>) -> T) -> T {
        let held = lock(&self.0);
        f(*held)
    }

    pub(in crate::hub) fn hold(&self, old: Snapshot) -> Publication {
        *lock(&self.0) = Some(old);
        Publication(self.clone())
    }
}

pub(in crate::hub) struct Publication(ClientPair);
impl Drop for Publication {
    fn drop(&mut self) {
        *lock(&self.0.0) = None;
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Waiting,
    First(HubLaneRole, u32, Change),
    Released,
    Committed,
    Aborted,
}

#[derive(Default)]
pub(in crate::hub) struct Decision(Mutex<State>);

impl Decision {
    fn vote(&self, role: HubLaneRole, frame: Frame, server: bool) {
        let mut s = lock(&self.0);
        match *s {
            State::Waiting => *s = State::First(role, frame.epoch, frame.change),
            State::First(other, epoch, change) if other != role => {
                *s = if (epoch, change) != (frame.epoch, frame.change) {
                    State::Aborted
                } else if server {
                    State::Committed
                } else {
                    State::Released
                };
            }
            _ => {}
        }
    }

    fn state(&self) -> State {
        *lock(&self.0)
    }

    // A commit acknowledgement from either lane proves the server collected
    // both votes. It authorizes both local participants, including a lane
    // whose individual response was lost.
    fn confirm(&self) {
        let mut s = lock(&self.0);
        if *s == State::Released {
            *s = State::Committed;
        }
    }

    pub(in crate::hub) fn abort_before_commit(&self) -> bool {
        let mut s = lock(&self.0);
        if matches!(*s, State::Released | State::Committed) {
            return false;
        }
        *s = State::Aborted;
        true
    }
}

// A server link belongs to an exact pair of registry generations. Removing
// either lane closes the link even if a displaced task is still running.
#[derive(Default)]
struct Host {
    closed: bool,
    current: Option<(Frame, Arc<Decision>)>,
}

#[derive(Default, Clone)]
pub(in crate::hub) struct PeerLink(Arc<Mutex<Option<Arc<Mutex<Host>>>>>);

impl PeerLink {
    pub(in crate::hub) fn bind(&self, other: &Self) {
        let host = Arc::new(Mutex::new(Host::default()));
        *lock(&self.0) = Some(host.clone());
        *lock(&other.0) = Some(host);
    }
    pub(in crate::hub) fn disconnect(&self) {
        if let Some(host) = lock(&self.0).take() {
            let mut h = lock(&host);
            h.closed = true;
            if let Some((_, decision)) = &h.current {
                decision.abort_before_commit();
            }
        }
    }
    fn connected(&self) -> bool {
        lock(&self.0)
            .as_ref()
            .is_some_and(|host| !lock(host).closed)
    }
    fn join(&self, frame: Frame) -> Option<Arc<Decision>> {
        let host = lock(&self.0).clone()?;
        let mut h = lock(&host);
        if h.closed {
            return None;
        }
        if let Some((prior, gate)) = &h.current {
            if prior.id == frame.id {
                if prior.epoch != frame.epoch || prior.change != frame.change {
                    gate.abort_before_commit();
                    return None;
                }
                return (!matches!(gate.state(), State::Aborted | State::Committed))
                    .then(|| gate.clone());
            }
            if !(1..=i32::MAX as u32).contains(&frame.id.wrapping_sub(prior.id))
                || !matches!(gate.state(), State::Aborted | State::Committed)
            {
                return None;
            }
        }
        let gate = Arc::new(Decision::default());
        h.current = Some((frame, gate.clone()));
        Some(gate)
    }
}

/// Single-use client vote, admitted only by the paired update owner.
pub struct PairCommand {
    id: u32,
    change: Change,
    decision: Arc<Decision>,
    telemetry: SharedPeerTelemetry,
    reply: Option<Ack>,
}
impl PairCommand {
    pub(in crate::hub) fn new(
        id: u32,
        change: Change,
        decision: Arc<Decision>,
        telemetry: SharedPeerTelemetry,
        reply: Ack,
    ) -> Self {
        Self {
            id,
            change,
            decision,
            telemetry,
            reply: Some(reply),
        }
    }
    fn finish(mut self, result: Report) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(result);
        }
    }
}
impl Drop for PairCommand {
    fn drop(&mut self) {
        self.decision.abort_before_commit();
    }
}

#[derive(Default)]
pub(super) struct PairState {
    link: PeerLink,
    active: Option<Box<Pending>>,
    applied: Option<Frame>,
}

struct Pending {
    initial: Frame,
    target: Frame,
    profile: Profile,
    staged: Option<Box<StagedEpochState>>,
    decision: Arc<Decision>,
    client: Option<PairCommand>,
    sent: bool,
    ready: bool,
    committed_vote: bool,
    retry: u64,
    expires: u64,
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.decision.abort_before_commit();
    }
}

impl PairState {
    // A synchronous observer can inspect a lane between the other lane's
    // decision and this runner's next turn. The decision is already binding.
    pub(super) fn committed(&self) -> Option<(Profile, u32)> {
        let p = self.active.as_ref()?;
        (p.decision.state() == State::Committed).then_some((p.profile, p.target.epoch))
    }
    pub(super) fn pending(&self) -> bool {
        self.active.is_some()
    }
    pub(super) fn deadline(&self, now: u64) -> Option<u64> {
        let p = self.active.as_ref()?;
        // The other task can release a vote without receiving more local input.
        let check = now.saturating_add(1_000);
        Some(p.expires.min(if p.retry > now {
            p.retry.min(check)
        } else {
            check
        }))
    }
    pub(super) fn awaiting_record(&self, epoch: u32) -> bool {
        self.active.as_ref().is_some_and(|p| {
            p.staged.is_some()
                && p.target.epoch == epoch
                && p.client.is_some()
                && matches!(p.decision.state(), State::Released | State::Committed)
        })
    }
}

fn reject() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "paired profile refused")
}

fn with_phase(frame: Frame, phase: Phase) -> Frame {
    Frame { phase, ..frame }
}

fn valid_grant(request: Change, granted: Change) -> bool {
    use super::tuning::allowed_rate;
    match (request, granted) {
        (Change::Rates(a, b), Change::Rates(c, d)) => allowed_rate(a, c) && allowed_rate(b, d),
        (Change::Tune(n, d, c, m, p, r), Change::Tune(nn, dd, cc, mm, pp, rr)) => {
            (n, d, c, m, p) == (nn, dd, cc, mm, pp) && allowed_rate(r, rr)
        }
        _ => request == granted,
    }
}

impl HubSessionPipeline {
    pub(in crate::hub) fn pair_link(&self) -> PeerLink {
        self.pair.link.clone()
    }

    pub(super) fn paired_control_required(&self) -> bool {
        self.negotiated.is_some_and(|p| {
            p.lane_role.is_paired() && p.capabilities & capabilities::ATOMIC_PAIR != 0
        }) && (self.is_client || self.pair.link.connected())
    }

    fn pair_frame(&self, id: u32, change: Change, profile: Profile) -> io::Result<Frame> {
        let epoch = if matches!(change, Change::Record(..)) {
            self.record_epoch.checked_add(1).ok_or_else(reject)?
        } else {
            self.record_epoch
        };
        let mut frame = Frame {
            phase: Phase::Prepare,
            id,
            epoch,
            change,
            digest: [0; 32],
        };
        let mut input = b"l2tunnel/hub-pair/v1\0".to_vec();
        input.extend(HubControlMsg::Paired(frame).encode());
        input.push(profile.lane_role as u8);
        input.extend(HubRecordProfileSpec::from_profile(&profile).config_digest(
            self.layer,
            profile.device_mtu,
            profile.path_mtu,
            profile.max_datagram_payload,
        ));
        input.extend(profile.rate_budget_bps.to_be_bytes());
        input.extend(profile.receive_rate_budget_bps.to_be_bytes());
        frame
            .digest
            .copy_from_slice(digest(&SHA256, &input).as_ref());
        Ok(frame)
    }

    fn stage_pair(
        &self,
        now: u64,
        id: u32,
        change: Change,
        decision: Arc<Decision>,
    ) -> io::Result<Box<Pending>> {
        let base = self.negotiated.ok_or_else(reject)?;
        if !self.paired_control_required()
            || self.switching()
            || self.pending_update.is_some()
            || self.requires_reconnect()
        {
            return Err(reject());
        }
        let initial = self.pair_frame(id, change, base)?;
        let clamp = |rate| {
            if self.is_client {
                rate
            } else {
                self.clamp_to_peer_quota(rate)
            }
        };
        let mut profile = base;
        let mut staged = None;
        let effective = match change {
            Change::Rates(tx, rx) => {
                if tx > MAX_HUB_RATE_BUDGET_BPS
                    || rx > MAX_HUB_RATE_BUDGET_BPS
                    || (tx != rx && base.capabilities & capabilities::ASYMMETRIC_RATE_BUDGET == 0)
                {
                    return Err(reject());
                }
                profile.rate_budget_bps = clamp(tx);
                profile.receive_rate_budget_bps = clamp(rx);
                Change::Rates(profile.rate_budget_bps, profile.receive_rate_budget_bps)
            }
            Change::Tune(n, d, c, m, p, r) => {
                profile = self.tune_target(n, d, c, m, p, r)?;
                profile.rate_budget_bps = clamp(profile.rate_budget_bps);
                profile.receive_rate_budget_bps = clamp(profile.receive_rate_budget_bps);
                Change::Tune(n, d, c, m, p, profile.rate_budget_bps)
            }
            Change::Record(mode, tx, rx, mapping, n, d, c) => {
                let spec = HubRecordProfileSpec {
                    mode,
                    tx_mux_channels: tx,
                    rx_mux_channels: rx,
                    mux_mapping: mapping,
                    fec_numerator: n,
                    fec_denominator: d,
                    compression: c,
                };
                profile = spec.checked_target(base)?;
                staged = Some(Box::new(build_epoch_state(
                    self.layer,
                    &profile,
                    initial.epoch,
                    self.is_client,
                )?));
                change
            }
        };
        let target = self.pair_frame(id, effective, profile)?;
        Ok(Box::new(Pending {
            initial,
            target,
            profile,
            staged,
            decision,
            client: None,
            sent: false,
            ready: false,
            committed_vote: false,
            retry: now,
            expires: now.saturating_add(LIMIT),
        }))
    }
    pub(in crate::hub) fn begin_pair(&mut self, now: u64, cmd: PairCommand) {
        self.advance_pair(now);
        if !self.is_client || cmd.reply.as_ref().is_none_or(Ack::is_closed) {
            return;
        }
        match self.stage_pair(now, cmd.id, cmd.change, cmd.decision.clone()) {
            Ok(mut pending) => {
                pending.client = Some(cmd);
                self.pair.active = Some(pending);
            }
            Err(e) => cmd.finish(Err(e)),
        }
    }

    pub(super) fn poll_pair(&mut self, now: u64) -> Option<HubControlMsg> {
        let p = self.pair.active.as_ref()?;
        if now < p.retry || !self.record_drained() {
            return None;
        }
        let p = self.pair.active.as_mut()?;
        let frame = if !self.is_client {
            with_phase(p.target, Phase::Ready)
        } else if p.ready {
            if p.decision.state() != State::Released {
                p.retry = now.saturating_add(1_000);
                return None;
            }
            p.committed_vote = true;
            with_phase(p.target, Phase::Commit)
        } else {
            p.initial
        };
        p.sent = true;
        p.retry = now.saturating_add(RETRY);
        Some(HubControlMsg::Paired(frame))
    }

    pub(super) fn advance_pair(&mut self, now: u64) {
        let Some(active) = self.pair.active.as_ref() else {
            return;
        };
        if now >= active.expires {
            active.decision.abort_before_commit();
        }
        let state = active.decision.state();
        if !matches!(state, State::Committed | State::Aborted) && now < active.expires {
            return;
        }
        let Some(mut pending) = self.pair.active.take() else {
            return;
        };
        let result = if state == State::Committed {
            if let Some(staged) = pending.staged.take() {
                self.install_staged_epoch(now, pending.target.epoch, *staged);
            } else if matches!(pending.target.change, Change::Rates(..)) {
                self.install_rate_budgets_local(now, pending.profile);
            } else {
                self.install_tuning_local(now, pending.profile);
            }
            if !self.is_client {
                self.pair.applied = Some(pending.target);
                self.queue_control(&HubControlMsg::Paired(with_phase(
                    pending.target,
                    Phase::Applied,
                )));
            }
            Ok((self.record_epoch, pending.profile))
        } else if state == State::Released {
            self.fail_uncertain();
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "paired commit unconfirmed",
            ))
        } else {
            // A client that withdraws a proposal also frees remote holds
            // promptly. A lost withdrawal falls back to the original expiry.
            if !self.is_client || pending.sent {
                self.queue_control(&HubControlMsg::Paired(with_phase(
                    pending.initial,
                    Phase::Refused,
                )));
            }
            if now >= pending.expires {
                Err(io::ErrorKind::TimedOut.into())
            } else {
                Err(reject())
            }
        };
        self.release_held(now);
        if let Some(cmd) = pending.client.take() {
            cmd.telemetry.sample_pipeline(self);
            cmd.finish(result);
        }
    }

    pub(super) fn receive_pair(&mut self, now: u64, frame: Frame) {
        if !self.paired_control_required() {
            return;
        }
        let role = self.lane_role();
        let key = with_phase(frame, Phase::Prepare);
        if !self.is_client {
            if frame.phase == Phase::Commit && self.pair.applied == Some(key) {
                self.queue_control(&HubControlMsg::Paired(with_phase(key, Phase::Applied)));
                return;
            }
            if frame.phase == Phase::Refused {
                if let Some(p) = self.pair.active.as_ref()
                    && key == p.initial
                {
                    p.decision.abort_before_commit();
                }
            } else if frame.phase == Phase::Prepare {
                if let Some(p) = self.pair.active.as_mut()
                    && p.initial == frame
                {
                    p.retry = now;
                    return;
                }
                if self.pair.active.is_none()
                    && let Some(decision) = self.pair.link.join(frame)
                {
                    if let Ok(p) = self.stage_pair(now, frame.id, frame.change, decision.clone())
                        && p.initial == frame
                    {
                        self.pair.active = Some(p);
                        return;
                    }
                    decision.abort_before_commit();
                }
                self.queue_control(&HubControlMsg::Paired(with_phase(frame, Phase::Refused)));
            } else if frame.phase == Phase::Commit
                && self.record_drained()
                && let Some(p) = self.pair.active.as_ref()
                && p.sent
                && p.target == key
            {
                p.decision.vote(role, key, true);
            }
        } else {
            let Some(p) = self.pair.active.as_ref() else {
                return;
            };
            if p.initial.id != frame.id || !p.sent {
                return;
            }
            match frame.phase {
                Phase::Refused if key == p.initial => {
                    p.decision.abort_before_commit();
                }
                Phase::Applied if p.committed_vote && key == p.target => p.decision.confirm(),
                Phase::Ready if !p.ready && self.record_drained() => {
                    let mut effective = p.profile;
                    if !valid_grant(p.initial.change, frame.change) {
                        p.decision.abort_before_commit();
                        return;
                    }
                    match frame.change {
                        Change::Rates(tx, rx) => {
                            effective.rate_budget_bps = tx;
                            effective.receive_rate_budget_bps = rx;
                        }
                        Change::Tune(_, _, _, _, _, r) => {
                            if effective.rate_budget_bps == effective.receive_rate_budget_bps {
                                effective.receive_rate_budget_bps = r;
                            }
                            effective.rate_budget_bps = r;
                        }
                        Change::Record(..) => {}
                    }
                    if self.pair_frame(frame.id, frame.change, effective).ok() != Some(key) {
                        p.decision.abort_before_commit();
                        return;
                    }
                    if let Some(p) = self.pair.active.as_mut() {
                        p.profile = effective;
                        p.target = key;
                        p.ready = true;
                        p.retry = now;
                        p.decision.vote(role, key, false);
                    }
                }
                _ => {}
            }
        }
        self.advance_pair(now);
    }
}

#[cfg(test)]
#[path = "paired_tests.rs"]
mod tests;
