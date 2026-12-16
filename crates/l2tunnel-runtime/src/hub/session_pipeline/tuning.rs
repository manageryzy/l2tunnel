//! One outstanding mutation per authenticated lane. The caller owns the deadline.
//! Only a matching reply may publish the proposed local settings.
use super::*;

pub(super) struct PendingUpdate {
    req_id: u32,
    target: HubNegotiatedProfile,
    budget: bool,
    pub(super) sent: bool,
}

pub(super) fn allowed_rate(requested: u64, effective: u64) -> bool {
    effective <= MAX_HUB_RATE_BUDGET_BPS
        && (requested == 0 || (effective != 0 && effective <= requested))
}

impl HubSessionPipeline {
    fn update_base(&self) -> io::Result<HubNegotiatedProfile> {
        if self.requires_reconnect() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "Hub session requires fresh authentication",
            ));
        }
        if self.pending_update.is_some() || self.switching() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Hub profile update busy",
            ));
        }
        self.negotiated
            .filter(|p| p.capabilities & capabilities::INBAND_CONTROL != 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "live updates require Hub control",
                )
            })
    }

    pub(crate) fn cancel_update(&mut self, req_id: u32) {
        if self
            .pending_update
            .as_ref()
            .is_some_and(|u| u.req_id == req_id)
        {
            self.update_uncertain |= self.pending_update.take().is_some_and(|u| u.sent);
        }
    }

    pub(super) fn poll_update(&mut self) -> Option<HubControlMsg> {
        let u = self.pending_update.as_mut()?;
        if u.sent {
            return None;
        }
        u.sent = true;
        let p = u.target;
        let req_id = u.req_id;
        Some(if u.budget {
            HubControlMsg::RateBudgetRequest {
                req_id,
                send_rate_bps: p.rate_budget_bps,
                receive_rate_bps: p.receive_rate_budget_bps,
            }
        } else {
            HubControlMsg::LiveTuneRequest {
                req_id,
                fec_num: p.fec_numerator,
                fec_den: p.fec_denominator,
                compression: p.compression,
                device_mtu: p.device_mtu,
                path_mtu: p.path_mtu,
                rate_budget_bps: p.rate_budget_bps,
            }
        })
    }

    fn matches_update(&self, req_id: u32, budget: bool) -> bool {
        self.pending_update
            .as_ref()
            .is_some_and(|u| u.sent && u.req_id == req_id && u.budget == budget)
    }

    /// Stage a directional budget request. Older peers can use symmetric LiveTune only.
    pub fn apply_rate_budget(
        &mut self,
        now: u64,
        req_id: u32,
        send_rate_bps: u64,
        receive_rate_bps: u64,
    ) -> io::Result<()> {
        let mut p = self.update_base()?;
        if send_rate_bps > MAX_HUB_RATE_BUDGET_BPS || receive_rate_bps > MAX_HUB_RATE_BUDGET_BPS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rate budget exceeds limit",
            ));
        }
        if p.capabilities & capabilities::ASYMMETRIC_RATE_BUDGET == 0 {
            if send_rate_bps != receive_rate_bps {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "peer lacks directional rate budgets",
                ));
            }
            self.apply_live_tune(
                now,
                req_id,
                p.fec_numerator,
                p.fec_denominator,
                p.compression,
                p.device_mtu,
                p.path_mtu,
                send_rate_bps,
            )?;
            return Ok(());
        }
        p.rate_budget_bps = send_rate_bps;
        p.receive_rate_budget_bps = receive_rate_bps;
        self.pending_update = Some(PendingUpdate {
            req_id,
            target: p,
            budget: true,
            sent: false,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn tune_target(
        &self,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate: u64,
    ) -> io::Result<HubNegotiatedProfile> {
        let mut p = self.update_base()?;
        if !p.allows_live_tune(fec_num, fec_den, compression, device_mtu, path_mtu, rate) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live tuning unavailable for this negotiated profile",
            ));
        }
        if p.rate_budget_bps == p.receive_rate_budget_bps {
            p.receive_rate_budget_bps = rate;
        }
        p.rate_budget_bps = rate;
        p.fec_numerator = fec_num;
        p.fec_denominator = fec_den;
        p.compression = compression;
        p.device_mtu = device_mtu;
        p.path_mtu = path_mtu;
        p.validate().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid live tuning parameters",
            )
        })?;
        Ok(p)
    }

    /// Return the proposed profile. The negotiated profile changes only on acknowledgement.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_live_tune(
        &mut self,
        _now: u64,
        req_id: u32,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate_budget_bps: u64,
    ) -> io::Result<HubNegotiatedProfile> {
        let target = self.tune_target(
            fec_num,
            fec_den,
            compression,
            device_mtu,
            path_mtu,
            rate_budget_bps,
        )?;
        self.pending_update = Some(PendingUpdate {
            req_id,
            target,
            budget: false,
            sent: false,
        });
        Ok(target)
    }

    pub(super) fn handle_update(
        &mut self,
        now: u64,
        msg: HubControlMsg,
        events: &mut Vec<HubPipelineEvent>,
    ) {
        if self.paired_control_required()
            && matches!(
                msg,
                HubControlMsg::LiveTuneRequest { .. } | HubControlMsg::RateBudgetRequest { .. }
            )
        {
            return;
        }
        let Some(mut p) = self.negotiated else { return };
        // A replayed request must never roll a later configuration back. Re-emit
        // the last answer for an identical retry without reapplying the update.
        if let HubControlMsg::LiveTuneRequest { req_id, .. }
        | HubControlMsg::RateBudgetRequest { req_id, .. } = &msg
            && let Some((last, request, reply)) = &self.last_update
        {
            if request == &msg {
                self.queue_control(&reply.clone());
                return;
            }
            if !(1..=i32::MAX as u32).contains(&req_id.wrapping_sub(*last)) {
                return;
            }
        }
        match msg {
            HubControlMsg::LiveTuneRequest {
                req_id,
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
            } => {
                // Older senders installed the new Swift prefix before sending
                // LiveTune and ignored refusals. Once the prefix is ambiguous,
                // delivering another record could inject its tag as user data.
                if self.swift_receiver.is_some() && compression != p.compression {
                    self.update_uncertain = true;
                    return;
                }
                let target = self.tune_target(
                    fec_num,
                    fec_den,
                    compression,
                    device_mtu,
                    path_mtu,
                    rate_budget_bps,
                );
                let accepted = target.is_ok();
                if let Ok(mut next) = target {
                    next.rate_budget_bps = self.clamp_to_peer_quota(next.rate_budget_bps);
                    next.receive_rate_budget_bps =
                        self.clamp_to_peer_quota(next.receive_rate_budget_bps);
                    p = next;
                    self.install_tuning_local(now, p);
                    events.push(HubPipelineEvent::TuningUpdated(p));
                }
                let reply = HubControlMsg::LiveTuneAck {
                    req_id,
                    accepted,
                    fec_num: p.fec_numerator,
                    fec_den: p.fec_denominator,
                    compression: p.compression,
                    device_mtu: p.device_mtu,
                    path_mtu: p.path_mtu,
                    rate_budget_bps: p.rate_budget_bps,
                };
                self.queue_control(&reply);
                self.last_update = Some((req_id, msg, reply));
            }
            HubControlMsg::LiveTuneAck {
                req_id,
                accepted,
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
            } if self.matches_update(req_id, false) => {
                let Some(u) = self.pending_update.take() else {
                    return;
                };
                let mut next = u.target;
                let valid = fec_num == next.fec_numerator
                    && fec_den == next.fec_denominator
                    && compression == next.compression
                    && device_mtu == next.device_mtu
                    && path_mtu == next.path_mtu
                    && allowed_rate(next.rate_budget_bps, rate_budget_bps);
                if accepted && valid {
                    if next.rate_budget_bps == next.receive_rate_budget_bps {
                        next.receive_rate_budget_bps = rate_budget_bps;
                    }
                    next.rate_budget_bps = rate_budget_bps;
                    p = next;
                    self.install_tuning_local(now, p);
                } else if accepted {
                    self.update_uncertain = true;
                }
                events.push(HubPipelineEvent::TuningReply {
                    req_id,
                    accepted: accepted && valid,
                    profile: p,
                });
            }
            HubControlMsg::RateBudgetRequest {
                req_id,
                send_rate_bps,
                receive_rate_bps,
            } => {
                let accepted = self.update_base().is_ok()
                    && p.capabilities & capabilities::ASYMMETRIC_RATE_BUDGET != 0
                    && send_rate_bps <= MAX_HUB_RATE_BUDGET_BPS
                    && receive_rate_bps <= MAX_HUB_RATE_BUDGET_BPS;
                if accepted {
                    p.rate_budget_bps = self.clamp_to_peer_quota(send_rate_bps);
                    p.receive_rate_budget_bps = self.clamp_to_peer_quota(receive_rate_bps);
                    self.install_rate_budgets_local(now, p);
                    events.push(HubPipelineEvent::TuningUpdated(p));
                }
                let reply = HubControlMsg::RateBudgetAck {
                    req_id,
                    accepted,
                    effective_send_rate_bps: p.rate_budget_bps,
                    effective_receive_rate_bps: p.receive_rate_budget_bps,
                };
                self.queue_control(&reply);
                self.last_update = Some((req_id, msg, reply));
            }
            HubControlMsg::RateBudgetAck {
                req_id,
                accepted,
                effective_send_rate_bps: send,
                effective_receive_rate_bps: recv,
            } if self.matches_update(req_id, true) => {
                let Some(u) = self.pending_update.take() else {
                    return;
                };
                let valid = allowed_rate(u.target.rate_budget_bps, send)
                    && allowed_rate(u.target.receive_rate_budget_bps, recv);
                if accepted && valid {
                    p.rate_budget_bps = send;
                    p.receive_rate_budget_bps = recv;
                    self.install_rate_budgets_local(now, p);
                } else if accepted {
                    self.update_uncertain = true;
                }
                events.push(HubPipelineEvent::RateBudgetUpdated {
                    req_id,
                    accepted: accepted && valid,
                    send_rate_bps: p.rate_budget_bps,
                    receive_rate_bps: p.receive_rate_budget_bps,
                    profile: p,
                });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tunnel_hub::{ActiveCarrier, HubClientOffer, HubServerTransportPolicy};

    fn pair() -> io::Result<(HubSessionPipeline, HubSessionPipeline)> {
        let prof = HubNegotiatedProfile::negotiate(
            Some(&HubClientOffer::default()),
            &HubServerTransportPolicy::default(),
            0,
            ActiveCarrier::QuicLike,
            None,
        );
        Ok((
            HubSessionPipeline::new_with_role(PacketLayer::Ip, prof, 0, true, 0)?,
            HubSessionPipeline::new_with_role(PacketLayer::Ip, prof, 0, false, 60_000_000)?,
        ))
    }

    fn tune(p: &mut HubSessionPipeline, id: u32, rate: u64) -> io::Result<HubNegotiatedProfile> {
        p.apply_live_tune(0, id, 1, 8, HubCompression::None, 1500, 1350, rate)
    }

    fn frame(p: &mut HubSessionPipeline) -> io::Result<HubControlMsg> {
        let frame = p
            .poll_outbound(1)
            .ok_or_else(|| io::Error::other("expected control"))?;
        HubControlMsg::decode(&frame.bytes[1..]).ok_or_else(|| io::Error::other("invalid control"))
    }

    #[test]
    fn swift_prefix_conflict_fences_only_authenticated_changes() -> io::Result<()> {
        for (old, new) in [
            (HubCompression::None, HubCompression::Lz4),
            (HubCompression::Lz4, HubCompression::None),
        ] {
            let (mut a, mut b) = pair()?;
            let p = b
                .negotiated
                .as_mut()
                .ok_or_else(|| io::Error::other("profile"))?;
            p.compression = old;
            p.capabilities &= !(capabilities::DIRECTIONAL_TUNING
                | capabilities::RECORD_EPOCH_FRAMING
                | capabilities::SWIFT_DEVICE_MTU);
            let original = *p;
            let mut request = vec![TAG_CONTROL];
            request.extend(
                HubControlMsg::LiveTuneRequest {
                    req_id: 9,
                    fec_num: 1,
                    fec_den: 4,
                    compression: new,
                    device_mtu: p.device_mtu,
                    path_mtu: p.path_mtu,
                    rate_budget_bps: 0,
                }
                .encode(),
            );
            let mut delivered = Vec::new();
            let mut events = Vec::new();
            b.on_wire_payload(0, &request, false, &mut delivered, &mut events);
            assert!(!b.requires_reconnect());
            b.on_wire_payload(1, &request, true, &mut delivered, &mut events);
            // The original LiveTune sender installed its new stream prefix
            // before sending the request and ignored a negative acknowledgement.
            a.install_tuning_local(
                2,
                HubNegotiatedProfile {
                    compression: new,
                    ..original
                },
            );
            assert!(a.enqueue_inner_packet(3, &[0; 512]));
            let data = a
                .poll_outbound(1000)
                .ok_or_else(|| io::Error::other("missing Swift data"))?;
            assert_eq!(data.bytes.first(), Some(&TAG_SWIFT_DATA));
            b.on_wire_payload(1000, &data.bytes, true, &mut delivered, &mut events);
            assert!(
                delivered.is_empty(),
                "delivered with the wrong Swift prefix"
            );
            assert!(b.requires_reconnect());
            assert_eq!(b.negotiated(), Some(original));
            assert!(events.is_empty());
            assert!(!b.enqueue_inner_packet(1001, &[1; 64]));
            assert_eq!(
                b.apply_rate_budget(1002, 10, 0, 0).err().map(|e| e.kind()),
                Some(io::ErrorKind::ConnectionAborted)
            );
        }
        Ok(())
    }

    #[test]
    fn unsolicited_crossed_and_duplicate_acknowledgements_never_install() -> io::Result<()> {
        let (mut a, mut b) = pair()?;
        let initial = a.negotiated();
        tune(&mut a, 42, 100_000_000)?;
        assert_eq!(a.negotiated(), initial);
        assert_eq!(
            a.apply_rate_budget(1, 43, 1, 1).err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        let mut events = vec![];
        b.handle_update(1, frame(&mut a)?, &mut vec![]);
        let ack = frame(&mut b)?;
        let mut crossed = ack.clone();
        if let HubControlMsg::LiveTuneAck { req_id, .. } = &mut crossed {
            *req_id = 41;
        }
        a.handle_update(2, crossed, &mut events);
        a.handle_update(
            2,
            HubControlMsg::RateBudgetAck {
                req_id: 42,
                accepted: true,
                effective_send_rate_bps: 1,
                effective_receive_rate_bps: 2,
            },
            &mut events,
        );
        assert!(events.is_empty());
        assert_eq!(a.negotiated(), initial);
        a.handle_update(3, ack.clone(), &mut events);
        assert!(matches!(
            events.as_slice(),
            [HubPipelineEvent::TuningReply {
                req_id: 42,
                accepted: true,
                ..
            }]
        ));
        assert_eq!(a.metrics().rate_budget_bps, 60_000_000);
        a.apply_rate_budget(4, 43, 20_000_000, 70_000_000)?;
        b.handle_update(4, frame(&mut a)?, &mut vec![]);
        a.handle_update(5, frame(&mut b)?, &mut events);
        a.handle_update(6, ack, &mut events);
        assert_eq!(events.len(), 2);
        assert_eq!(a.metrics().rate_budget_bps, 20_000_000);
        assert_eq!(a.metrics().receive_rate_budget_bps, 60_000_000);
        tune(&mut a, 44, 20_000_000)?;
        let request = frame(&mut a)?;
        b.handle_update(7, request.clone(), &mut vec![]);
        b.handle_update(8, request, &mut vec![]);
        let reply = frame(&mut b)?;
        assert_eq!(reply, frame(&mut b)?);
        a.handle_update(9, reply, &mut events);
        assert_eq!(a.metrics().receive_rate_budget_bps, 60_000_000);
        assert_eq!(b.metrics().rate_budget_bps, 60_000_000);
        assert_eq!(b.metrics().receive_rate_budget_bps, 20_000_000);
        Ok(())
    }

    #[test]
    fn legacy_asymmetry_rejection_and_cancel_leave_no_local_proposal_installed() -> io::Result<()> {
        let (mut a, mut b) = pair()?;
        let initial = a.negotiated();
        tune(&mut a, 1, 15_000_000)?;
        a.cancel_update(1);
        assert!(!a.has_control_outbound());
        assert!(!a.requires_reconnect());
        tune(&mut a, 2, 15_000_000)?;
        let mut events = vec![];
        let _ = frame(&mut a)?;
        a.handle_update(
            2,
            HubControlMsg::LiveTuneAck {
                req_id: 2,
                accepted: false,
                fec_num: 1,
                fec_den: 8,
                compression: HubCompression::None,
                device_mtu: 1500,
                path_mtu: 1350,
                rate_budget_bps: 15_000_000,
            },
            &mut events,
        );
        assert!(matches!(
            events.as_slice(),
            [HubPipelineEvent::TuningReply {
                req_id: 2,
                accepted: false,
                ..
            }]
        ));
        assert_eq!(a.negotiated(), initial);
        a.apply_rate_budget(3, 3, 10, 20)?;
        b.handle_update(4, frame(&mut a)?, &mut events);
        a.handle_update(5, frame(&mut b)?, &mut events);
        if let Some(prof) = &mut a.negotiated {
            prof.capabilities &= !capabilities::DIRECTIONAL_TUNING;
        }
        assert_eq!(
            tune(&mut a, 4, 10).err().map(|e| e.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        assert_eq!(a.metrics().receive_rate_budget_bps, 20);
        a.apply_rate_budget(6, 5, 50, 60)?;
        let _ = frame(&mut a)?;
        a.cancel_update(5);
        assert!(a.requires_reconnect());
        Ok(())
    }
}
