//! In-band remote CSR meter reads (`docs/modules/meter-csr.md`, MCSR-09).
//!
//! Carried on the authenticated `Liveness` control stream (`ProfileTag::MetersV1`,
//! `Control` scope) under whole-message custody, with the same MUX admission and
//! channel budget as other control traffic. Enforces single-in-flight reads,
//! `MIN_INTERVAL_MS` (250 ms) rate gating, `DEADLINE_MS` (2 s) deadlines, and
//! stream-bounded reply paging (`answer_bounded`). Decode errors and refusals
//! never panic and never alter session state.

use super::profile_exchange::Exchange;
use std::io;
use std::sync::Arc;

use l2tunnel_meters::wire::{
    self, Code, DEADLINE_MS, MAX_REPLY_BYTES, Message, RateGate, Refusal, Request,
};

/// Most queued outbound replies/refusals waiting for control-stream space.
const MAX_OUTGOING_RESPONSES: usize = 2;

/// One completed remote CSR meter page from the authenticated peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteMeterReply {
    /// Peer session generation reported in the reply.
    pub generation: u64,
    /// Register `(path, value)` pairs in strictly increasing order.
    pub entries: Vec<(String, u64)>,
    /// Last path when more matching entries follow.
    pub next: Option<String>,
}

/// Failure of one remote CSR meter read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteMeterError {
    /// Another read is in flight or faster than `MIN_INTERVAL_MS` (250 ms).
    Busy,
    /// Peer did not answer within `DEADLINE_MS` (2 s).
    Timeout,
    /// Peer answered with a typed refusal.
    PeerRefused(Code),
    /// Request or reply failed wire validation.
    Malformed,
    /// The session ended before the read completed.
    Closed,
}

pub(super) type Shared =
    super::command_slot::Slot<(String, Option<String>, u16), RemoteMeterReply, RemoteMeterError>;

struct ExpectedPage {
    prefix: String,
    cursor: Option<String>,
    limit: u16,
}

/// Session-loop side of remote CSR meter reads.
pub(super) struct Port {
    shared: Option<Arc<Shared>>,
    outbound_gate: RateGate,
    inbound_gate: RateGate,
    exchange: Exchange<Vec<u8>, ExpectedPage, MAX_OUTGOING_RESPONSES>,
}

impl Port {
    pub(super) fn new(shared: Option<Arc<Shared>>) -> Self {
        Self {
            shared,
            outbound_gate: RateGate::default(),
            inbound_gate: RateGate::default(),
            exchange: Exchange::new(super::control::ProfileTag::MetersV1),
        }
    }

    fn queue_refusal(&mut self, id: u32, code: Code, deadline_us: u64) {
        if !self.exchange.can_reply() {
            return;
        }
        let mut encoded = Vec::new();
        if (Refusal { id, code }).encode(&mut encoded).is_ok() {
            self.exchange.reply(encoded, deadline_us);
        }
    }

    fn complete_active(&mut self, result: Result<RemoteMeterReply, RemoteMeterError>) {
        self.exchange.finish();
        if let Some(shared) = &self.shared {
            shared.finish(result);
        }
    }

    fn expire(&mut self, now: u64) {
        if self.exchange.expired(now) {
            self.complete_active(Err(RemoteMeterError::Timeout));
        }
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        if let Some(shared) = &self.shared {
            shared.close();
        }
    }
}

impl super::Driver {
    pub(super) fn install_remote_meters(&mut self, shared: Option<Arc<Shared>>) {
        self.remote_meters = Some(Box::new(Port::new(shared)));
    }

    pub(super) fn service_remote_meters(&mut self, now: u64) -> io::Result<()> {
        let Some(mut port) = self.remote_meters.take() else {
            return Ok(());
        };
        let result = self.drive_remote_meters(&mut port, now);
        self.remote_meters = Some(port);
        result
    }

    fn drive_remote_meters(&mut self, port: &mut Port, now: u64) -> io::Result<()> {
        port.expire(now);
        if port.exchange.idle()
            && let Some(shared) = port.shared.clone()
            && let Some((id, (prefix, cursor, limit))) = shared.take_queued()
        {
            let now_ms = now / 1000;
            if !port.outbound_gate.admit(now_ms) {
                shared.finish(Err(RemoteMeterError::Busy));
            } else {
                let mut encoded = Vec::new();
                let req = Request {
                    id,
                    limit,
                    prefix: &prefix,
                    cursor: cursor.as_deref(),
                };
                if req.encode(&mut encoded).is_err() {
                    shared.finish(Err(RemoteMeterError::Malformed));
                } else {
                    let deadline_us = now.saturating_add(DEADLINE_MS.saturating_mul(1000));
                    port.exchange.start(
                        id,
                        ExpectedPage {
                            prefix,
                            cursor,
                            limit,
                        },
                        encoded,
                        deadline_us,
                    )?;
                }
            }
        }

        port.exchange.drive(self, now)
    }

    pub(super) fn receive_remote_meters(&mut self, now: u64, bytes: &[u8]) {
        let Some(mut port) = self.remote_meters.take() else {
            return;
        };
        port.expire(now);
        let deadline_us = now.saturating_add(DEADLINE_MS.saturating_mul(1000));
        match Message::decode(bytes) {
            Ok(Message::Request(req)) => {
                let now_ms = now / 1000;
                if !port.inbound_gate.admit(now_ms) {
                    port.queue_refusal(req.id, Code::Busy, deadline_us);
                } else if !port.exchange.can_reply() {
                    // Already saturated with queued replies; drop excess.
                } else if let Some(table) = self.current_meters_table(now) {
                    let cap = self.control.liveness_max_body_bytes().min(MAX_REPLY_BYTES);
                    let mut out = Vec::new();
                    let generation = self.source_scope.epoch.0;
                    match wire::answer_bounded(&table, generation, &req, cap, &mut out) {
                        Ok(()) => port.exchange.reply(out, deadline_us),
                        Err(wire::Error::Limits) => {
                            port.queue_refusal(req.id, Code::Limits, deadline_us);
                        }
                        Err(_) => {
                            port.queue_refusal(req.id, Code::Malformed, deadline_us);
                        }
                    }
                } else {
                    port.queue_refusal(req.id, Code::NotRunning, deadline_us);
                }
            }
            Ok(Message::Reply(reply)) => {
                if let Some(active) = port.exchange.expected(now, reply.id) {
                    let req = Request {
                        id: reply.id,
                        limit: active.limit,
                        prefix: &active.prefix,
                        cursor: active.cursor.as_deref(),
                    };
                    if reply.check(&req).is_ok() {
                        let next = reply
                            .more
                            .then(|| reply.entries.last().map(|(path, _)| path.clone()))
                            .flatten();
                        port.complete_active(Ok(RemoteMeterReply {
                            generation: reply.generation,
                            entries: reply.entries,
                            next,
                        }));
                    } else {
                        port.complete_active(Err(RemoteMeterError::Malformed));
                    }
                }
            }
            Ok(Message::Refusal(refusal)) => {
                if port.exchange.expected(now, refusal.id).is_some() {
                    port.complete_active(Err(RemoteMeterError::PeerRefused(refusal.code)));
                }
            }
            Err(error) => {
                if let Some(id) = Message::id_of(bytes) {
                    if port.exchange.expected(now, id).is_some() {
                        port.complete_active(Err(RemoteMeterError::Malformed));
                    } else {
                        let code = match error {
                            wire::Error::Limits => Code::Limits,
                            _ => Code::Malformed,
                        };
                        port.queue_refusal(id, code, deadline_us);
                    }
                }
            }
        }
        self.remote_meters = Some(port);
    }

    pub(super) fn remote_meters_wake(&self) -> Option<u64> {
        self.remote_meters.as_deref()?.exchange.wake_at()
    }
}
