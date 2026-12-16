//! Bounded, authenticated Hub record transactions. Each side owns one reservation.
//! Retries are generated from the live transaction, never from stale queued control.
use super::*;

const RETRY_US: u64 = 100_000;
const TIMEOUT_US: u64 = 4_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    req_id: u32,
    next_epoch: u32,
    config_digest: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Preparing,
    Responding,
    Committing,
}

// Only the two initiating pipelines share this gate. Each still authenticates
// and drains its own epoch and verifies its own configuration digest.
#[derive(Default)]
enum Decision {
    #[default]
    Waiting,
    Ready(u32),
    Released,
    Aborted,
}

#[derive(Default)]
pub(in crate::hub) struct PairDecision(std::sync::Mutex<Decision>);

impl PairDecision {
    fn lock(&self) -> std::sync::MutexGuard<'_, Decision> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(in crate::hub) fn abort_before_commit(&self) -> bool {
        let mut state = self.lock();
        if matches!(*state, Decision::Released) {
            return false;
        }
        *state = Decision::Aborted;
        true
    }
}

/// Single-use local vote for one lane of a paired record change.
pub struct RecordVote {
    decision: std::sync::Arc<PairDecision>,
    voted: bool,
}

impl RecordVote {
    pub(in crate::hub) fn pair() -> (std::sync::Arc<PairDecision>, Self, Self) {
        let decision = std::sync::Arc::new(PairDecision::default());
        let vote = || Self {
            decision: decision.clone(),
            voted: false,
        };
        (decision.clone(), vote(), vote())
    }

    fn aborted(&self) -> bool {
        matches!(*self.decision.lock(), Decision::Aborted)
    }

    fn ready(&mut self, epoch: u32) -> bool {
        let mut state = self.decision.lock();
        match *state {
            Decision::Waiting => *state = Decision::Ready(epoch),
            Decision::Ready(other) if !self.voted => {
                *state = if epoch == other {
                    Decision::Released
                } else {
                    Decision::Aborted
                };
            }
            _ => {}
        }
        self.voted = true;
        matches!(*state, Decision::Released)
    }
}

impl Drop for RecordVote {
    fn drop(&mut self) {
        self.decision.abort_before_commit();
    }
}

struct Pending {
    vote: Option<RecordVote>,
    id: Identity,
    phase: Phase,
    spec: HubRecordProfileSpec,
    staged: Box<StagedEpochState>,
    expires: u64,
    retry_at: u64,
    sent: bool,
}

#[derive(Default)]
pub(super) struct SwitchState {
    pending: Option<Pending>,
    last_commit: Option<Identity>,
    last_prepare: Option<u32>,
    timeout: Option<u32>,
    uncertain: bool,
}

impl HubSessionPipeline {
    pub(super) fn switching(&self) -> bool {
        self.switch.pending.is_some()
    }

    /// Ambiguous negotiation or a terminal owner requires fresh authentication.
    pub const fn requires_reconnect(&self) -> bool {
        self.switch.uncertain
            || self.update_uncertain
            || self.mux_failed
            || matches!(&self.record_owner, Some(owner) if owner.failure().is_some())
    }

    pub(crate) fn take_switch_timeout(&mut self) -> Option<u32> {
        self.switch.timeout.take()
    }

    fn release_held(&mut self, now: u64) {
        while let Some(packet) = self.switch_hold_queue.pop_front() {
            self.enqueue_inner_packet(now, &packet);
        }
    }

    fn fail_uncertain(&mut self) {
        self.switch.uncertain = true;
        self.metrics.rx_drops = self
            .metrics
            .rx_drops
            .saturating_add(self.early_records.len() as u64);
        self.early_records.clear();
        self.metrics.tx_drops = self
            .metrics
            .tx_drops
            .saturating_add(self.switch_hold_queue.len() as u64);
        self.switch_hold_queue.clear();
    }

    // Also called by blocked carrier runners and before processing inbound events.
    pub(crate) fn expire_switch(&mut self, now: u64) {
        if let Some(p) = &self.switch.pending
            && (now >= p.expires || p.vote.as_ref().is_some_and(RecordVote::aborted))
        {
            let (id, phase, sent) = (p.id, p.phase, p.sent);
            self.switch.pending = None;
            if phase != Phase::Responding {
                self.switch.timeout = Some(id.req_id);
            }
            if phase == Phase::Committing && sent {
                self.fail_uncertain();
            } else {
                self.release_held(now);
            }
        }
    }

    pub(crate) fn cancel_switch(&mut self, now: u64, req_id: u32) {
        if let Some(p) = &mut self.switch.pending
            && p.phase != Phase::Responding
            && p.id.req_id == req_id
        {
            p.expires = now;
            self.expire_switch(now);
        }
    }

    pub(super) fn awaiting_commit_ack(&self, epoch: u32) -> bool {
        self.switch
            .pending
            .as_ref()
            .is_some_and(|p| p.phase == Phase::Committing && p.sent && p.id.next_epoch == epoch)
    }

    fn record_drained(&self) -> bool {
        self.direct_out.is_empty()
            && self.pending_probes == 0
            && self.reassembly.is_empty()
            && self
                .mux_scheduler
                .as_ref()
                .is_none_or(LogicalMuxScheduler::is_empty)
            && self
                .swift_sender
                .as_ref()
                .is_none_or(|s| s.queued() == 0 && s.unconfirmed() == 0)
            && self.swift_receiver.as_ref().is_none_or(|r| r.drained())
            && self
                .record_owner
                .as_ref()
                .is_none_or(HubRecordOwner::drained)
    }

    pub(super) fn switch_deadline(&self, now: u64) -> Option<u64> {
        let p = self.switch.pending.as_ref()?;
        let retry = if p.retry_at <= now && !self.record_drained() {
            now.saturating_add(1_000)
        } else {
            p.retry_at
        };
        Some(p.expires.min(retry))
    }

    /// Begin a digest-bound switch. Polling drains old obligations before PREPARE.
    pub fn begin_record_switch(
        &mut self,
        now: u64,
        req_id: u32,
        spec: HubRecordProfileSpec,
    ) -> io::Result<()> {
        self.begin_voted_switch(now, req_id, spec, None)
    }

    pub(in crate::hub) fn begin_voted_switch(
        &mut self,
        now: u64,
        req_id: u32,
        spec: HubRecordProfileSpec,
        vote: Option<RecordVote>,
    ) -> io::Result<()> {
        self.expire_switch(now);
        if self.requires_reconnect() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "record switch requires reconnect",
            ));
        }
        let Some(prof) = self.negotiated else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "record switch requires Hub v2",
            ));
        };
        if self.switching() || self.pending_update.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "record switch busy",
            ));
        }
        let next_epoch = self
            .record_epoch
            .checked_add(1)
            .ok_or_else(|| io::Error::other("record epoch exhausted"))?;
        let id = Identity {
            req_id,
            next_epoch,
            config_digest: spec.config_digest(
                self.layer,
                prof.device_mtu,
                prof.path_mtu,
                prof.max_datagram_payload,
            ),
        };
        self.stage_switch(now, id, spec, prof, Phase::Preparing, vote)
    }

    fn stage_switch(
        &mut self,
        now: u64,
        id: Identity,
        spec: HubRecordProfileSpec,
        prof: HubNegotiatedProfile,
        phase: Phase,
        vote: Option<RecordVote>,
    ) -> io::Result<()> {
        let target = spec.checked_target(prof)?;
        let staged = Box::new(build_epoch_state(
            self.layer,
            &target,
            id.next_epoch,
            self.is_client,
        )?);
        self.switch.pending = Some(Pending {
            vote,
            id,
            phase,
            spec,
            staged,
            expires: now.saturating_add(TIMEOUT_US),
            retry_at: now,
            sent: false,
        });
        Ok(())
    }

    pub(super) fn poll_switch(&mut self, now: u64) -> Option<HubControlMsg> {
        if now < self.switch.pending.as_ref()?.retry_at || !self.record_drained() {
            return None;
        }
        let p = self.switch.pending.as_mut()?;
        let Identity {
            req_id,
            next_epoch,
            config_digest,
        } = p.id;
        if p.phase == Phase::Committing
            && !p.sent
            && let Some(vote) = &mut p.vote
            && !vote.ready(next_epoch)
        {
            p.retry_at = now.saturating_add(1_000);
            return None;
        }
        p.sent = true;
        p.retry_at = now.saturating_add(RETRY_US);
        Some(match p.phase {
            Phase::Preparing => HubControlMsg::RecordSwitchPrepare {
                req_id,
                next_epoch,
                config_digest,
                mode: p.spec.mode,
                tx_mux_channels: p.spec.tx_mux_channels,
                rx_mux_channels: p.spec.rx_mux_channels,
                mux_mapping: p.spec.mux_mapping,
                fec_num: p.spec.fec_numerator,
                fec_den: p.spec.fec_denominator,
                compression: p.spec.compression,
            },
            Phase::Responding => HubControlMsg::RecordSwitchReady {
                req_id,
                next_epoch,
                config_digest,
                accepted: true,
            },
            Phase::Committing => HubControlMsg::RecordSwitchCommit {
                req_id,
                next_epoch,
                config_digest,
            },
        })
    }

    fn finish_switch(&mut self, now: u64, accepted: bool, events: &mut Vec<HubPipelineEvent>) {
        let Some(p) = self.switch.pending.take() else {
            return;
        };
        if accepted {
            self.install_staged_epoch(now, p.id.next_epoch, *p.staged);
            if p.phase == Phase::Responding {
                self.switch.last_commit = Some(p.id);
            }
        } else if p.phase == Phase::Committing && p.sent {
            self.fail_uncertain();
        }
        if let Some(profile) = self.negotiated {
            events.push(HubPipelineEvent::RecordSwitched {
                req_id: p.id.req_id,
                accepted,
                epoch: self.record_epoch,
                profile,
            });
        }
        self.release_held(now);
    }

    pub(super) fn handle_switch(
        &mut self,
        now: u64,
        msg: HubControlMsg,
        events: &mut Vec<HubPipelineEvent>,
    ) {
        let Some(prof) = self.negotiated else { return };
        match msg {
            HubControlMsg::RecordSwitchPrepare {
                req_id,
                next_epoch,
                config_digest,
                mode,
                tx_mux_channels,
                rx_mux_channels,
                mux_mapping,
                fec_num,
                fec_den,
                compression,
            } => {
                let id = Identity {
                    req_id,
                    next_epoch,
                    config_digest,
                };
                let spec = HubRecordProfileSpec {
                    mode,
                    tx_mux_channels,
                    rx_mux_channels,
                    mux_mapping,
                    fec_numerator: fec_num,
                    fec_denominator: fec_den,
                    compression,
                };
                if let Some(p) = self.switch.pending.as_mut()
                    && p.phase == Phase::Responding
                    && p.id == id
                    && p.spec == spec
                {
                    p.retry_at = now;
                    return;
                }
                // Serial comparison admits wraparound but never extends an expired reservation.
                let fresh = self
                    .switch
                    .last_prepare
                    .is_none_or(|last| (1..=i32::MAX as u32).contains(&req_id.wrapping_sub(last)));
                if fresh
                    && !self.switching()
                    && self.pending_update.is_none()
                    && self.record_epoch.checked_add(1) == Some(next_epoch)
                    && config_digest
                        == spec.config_digest(
                            self.layer,
                            prof.device_mtu,
                            prof.path_mtu,
                            prof.max_datagram_payload,
                        )
                    && self
                        .stage_switch(now, id, spec, prof, Phase::Responding, None)
                        .is_ok()
                {
                    self.switch.last_prepare = Some(req_id);
                    return;
                }
                self.queue_control(&HubControlMsg::RecordSwitchReady {
                    req_id,
                    next_epoch,
                    accepted: false,
                    config_digest,
                });
            }
            HubControlMsg::RecordSwitchReady {
                req_id,
                next_epoch,
                config_digest,
                accepted,
            } => {
                let id = Identity {
                    req_id,
                    next_epoch,
                    config_digest,
                };
                if let Some(p) = self.switch.pending.as_mut()
                    && p.id == id
                    && p.phase == Phase::Preparing
                    && p.sent
                {
                    if accepted {
                        p.phase = Phase::Committing;
                        p.retry_at = now;
                        p.sent = false;
                    } else {
                        self.finish_switch(now, false, events);
                    }
                }
            }
            HubControlMsg::RecordSwitchCommit {
                req_id,
                next_epoch,
                config_digest,
            } => {
                let id = Identity {
                    req_id,
                    next_epoch,
                    config_digest,
                };
                let prepared = self
                    .switch
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.id == id && p.phase == Phase::Responding && p.sent);
                if prepared {
                    if !self.record_drained() {
                        return;
                    }
                    self.finish_switch(now, true, events);
                }
                let applied =
                    self.record_epoch == next_epoch && self.switch.last_commit == Some(id);
                self.queue_control(&HubControlMsg::RecordSwitchCommitAck {
                    req_id,
                    next_epoch,
                    config_digest,
                    applied,
                });
            }
            HubControlMsg::RecordSwitchCommitAck {
                req_id,
                next_epoch,
                config_digest,
                applied,
            } => {
                let id = Identity {
                    req_id,
                    next_epoch,
                    config_digest,
                };
                if self
                    .switch
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.id == id && p.phase == Phase::Committing && p.sent)
                {
                    self.finish_switch(now, applied, events);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "record_switch_tests.rs"]
mod tests;
