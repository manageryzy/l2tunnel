//! One deadline covers queueing, peer confirmation and any companion lane.
use super::*;
use l2tunnel_hub::control::PairChange as Change;
use tokio::time::{Instant as Deadline, timeout_at};

fn deadline(timeout: Duration) -> io::Result<Deadline> {
    Deadline::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Hub operation timeout overflow",
        )
    })
}

fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Hub operation deadline expired")
}

async fn reserve(
    lane: &HubClientLaneMeta,
    until: Deadline,
) -> io::Result<mpsc::OwnedPermit<HubClientCommand>> {
    if lane.stopped() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "paired lane unavailable",
        ));
    }
    timeout_at(until, lane.cmd_tx.clone().reserve_owned())
        .await
        .map_err(|_| expired())?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Hub lane stopped"))
}

async fn enqueue<T>(
    commands: &mpsc::Sender<HubClientCommand>,
    until: Deadline,
    make: impl FnOnce(oneshot::Sender<io::Result<T>>) -> HubClientCommand,
) -> io::Result<oneshot::Receiver<io::Result<T>>> {
    if Deadline::now() >= until {
        return Err(expired());
    }
    let (reply, rx) = oneshot::channel();
    timeout_at(until, commands.send(make(reply)))
        .await
        .map_err(|_| expired())?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Hub lane stopped"))?;
    Ok(rx)
}

// Separate an explicit negative response from a lost or expired reply.
async fn response<T>(
    rx: oneshot::Receiver<io::Result<T>>,
    until: Deadline,
) -> io::Result<io::Result<T>> {
    timeout_at(until, rx)
        .await
        .map_err(|_| expired())?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Hub lane reply dropped"))
}

async fn request<T>(
    commands: &mpsc::Sender<HubClientCommand>,
    until: Deadline,
    make: impl FnOnce(oneshot::Sender<io::Result<T>>) -> HubClientCommand,
) -> io::Result<T> {
    response(enqueue(commands, until, make).await?, until).await?
}

impl HubClientControl {
    /// Run a read-only operation or probe on the control lane.
    async fn control_request<T>(
        &self,
        timeout: Duration,
        make: impl FnOnce(oneshot::Sender<io::Result<T>>) -> HubClientCommand,
    ) -> io::Result<T> {
        request(&self.primary.cmd_tx, deadline(timeout)?, make).await
    }
}

impl HubClientLaneMeta {
    fn stopped(&self) -> bool {
        self.telemetry.termination().is_some()
            || *self.shutdown_tx.borrow()
            || self.cmd_tx.is_closed()
    }
}

impl HubClientControl {
    fn lock_update(&self) -> io::Result<tokio::sync::OwnedMutexGuard<u32>> {
        self.primary
            .update_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "Hub update in progress"))
    }

    async fn paired(
        &self,
        sec: &HubClientLaneMeta,
        change: Change,
        timeout: Duration,
    ) -> io::Result<(u32, HubNegotiatedProfile)> {
        let until = deadline(timeout)?;
        let mut lock = self.lock_update()?;
        let Some((up, Some(down))) = self.live_tuning_lanes() else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        if [up, down]
            .iter()
            .any(|p| p.capabilities & l2tunnel_hub::capabilities::ATOMIC_PAIR == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "paired updates require atomic support on both lanes",
            ));
        }
        let (a, b) = tokio::try_join!(reserve(&self.primary, until), reserve(sec, until))?;
        if Deadline::now() >= until {
            return Err(expired());
        }
        *lock = lock.wrapping_add(1).max(1);
        let id = *lock;
        let decision = Arc::new(session_pipeline::Decision::default());
        let publication = self.primary.pair_view.hold((up, down));
        let guards = (
            client::PendingLane::new(&self.primary),
            client::PendingLane::new(sec),
        );
        let send = |permit: mpsc::OwnedPermit<HubClientCommand>, lane: &HubClientLaneMeta| {
            let (reply, rx) = oneshot::channel();
            permit.send(HubClientCommand::Paired(
                session_pipeline::PairCommand::new(
                    id,
                    change,
                    decision.clone(),
                    lane.telemetry.clone(),
                    reply,
                ),
            ));
            async move { response(rx, until).await? }
        };
        let first = send(a, &self.primary);
        let second = send(b, sec);
        // The caller may leave at any await point. Once admitted, one owner
        // retains both replies, the snapshot and the absolute deadline.
        tokio::spawn(async move {
            let _lock = lock;
            let _publication = publication;
            let result = tokio::try_join!(first, second);
            let answer = match result {
                Ok((a, b)) if a.0 == b.0 => Ok(a),
                Err(e) if decision.abort_before_commit() => Err(e),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "paired commit unconfirmed, reconnect both lanes",
                    ));
                }
            };
            guards.0.commit();
            guards.1.commit();
            answer
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Snapshot all live negotiated lanes once for a catalog or a command.
    /// A missing companion must never reduce a pair to a single-lane update.
    pub fn live_tuning_lanes(
        &self,
    ) -> Option<(HubNegotiatedProfile, Option<HubNegotiatedProfile>)> {
        self.primary.pair_view.read(|snapshot| {
            if self.primary.stopped()
                || self
                    .secondary
                    .as_ref()
                    .is_some_and(HubClientLaneMeta::stopped)
            {
                return None;
            }
            if let Some((up, down)) = snapshot {
                return Some((up, Some(down)));
            }
            let up = self.primary.telemetry.negotiated()?;
            let down = match &self.secondary {
                Some(lane) => Some(lane.telemetry.negotiated()?),
                None => None,
            };
            Some((up, down))
        })
    }

    /// Apply tuning on every configured lane under one absolute deadline.
    /// An interrupted pair requires an explicit primary-only operation.
    #[allow(clippy::too_many_arguments)]
    pub async fn live_tune(
        &self,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate_budget_bps: u64,
        timeout: Duration,
    ) -> io::Result<HubNegotiatedProfile> {
        let (primary, downlink) = self
            .live_tuning_lanes()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "live tuning unavailable"))?;
        let supported = std::iter::once(primary).chain(downlink).all(|p| {
            p.allows_live_tune(
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
            )
        });
        if !supported {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live tuning unavailable on a configured lane",
            ));
        }
        if let Some(sec) = &self.secondary {
            return self
                .paired(
                    sec,
                    Change::Tune(
                        fec_num,
                        fec_den,
                        compression,
                        device_mtu,
                        path_mtu,
                        rate_budget_bps,
                    ),
                    timeout,
                )
                .await
                .map(|(_, p)| p);
        }
        let _lock = self.lock_update()?;
        request(&self.primary.cmd_tx, deadline(timeout)?, |reply| {
            HubClientCommand::LiveTune {
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
                reply,
            }
        })
        .await
    }

    /// Explicitly tune the surviving uplink after downlink termination.
    #[allow(clippy::too_many_arguments)]
    pub async fn live_tune_primary(
        &self,
        fec_num: u16,
        fec_den: u16,
        compression: HubCompression,
        device_mtu: u16,
        path_mtu: u16,
        rate_budget_bps: u64,
        timeout: Duration,
    ) -> io::Result<HubNegotiatedProfile> {
        if self
            .secondary
            .as_ref()
            .is_some_and(|s| s.telemetry.termination().is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "paired downlink still active",
            ));
        }
        let mut primary = self.clone();
        primary.secondary = None;
        primary
            .live_tune(
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
                timeout,
            )
            .await
    }

    /// Request directional wire budgets on all configured lanes, in bits per second.
    pub async fn set_rate_budget(
        &self,
        send_rate_bps: u64,
        receive_rate_bps: u64,
        timeout: Duration,
    ) -> io::Result<(u64, u64)> {
        if send_rate_bps != receive_rate_bps
            && std::iter::once(&self.primary)
                .chain(self.secondary.iter())
                .any(|lane| {
                    !lane.telemetry.negotiated().is_some_and(|p| {
                        p.capabilities & l2tunnel_hub::capabilities::ASYMMETRIC_RATE_BUDGET != 0
                    })
                })
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a configured lane lacks directional budgets",
            ));
        }
        if let Some(sec) = &self.secondary {
            return self
                .paired(sec, Change::Rates(send_rate_bps, receive_rate_bps), timeout)
                .await
                .map(|(_, p)| (p.rate_budget_bps, p.receive_rate_budget_bps));
        }
        let _lock = self.lock_update()?;
        request(&self.primary.cmd_tx, deadline(timeout)?, |reply| {
            HubClientCommand::SetRateBudget {
                send_rate_bps,
                receive_rate_bps,
                reply,
            }
        })
        .await
    }

    /// Validate both lanes before proposing an authenticated record epoch change.
    pub async fn switch_record_profile(
        &self,
        spec: HubRecordProfileSpec,
        timeout: Duration,
    ) -> io::Result<(u32, HubNegotiatedProfile)> {
        spec.validate()?;
        for lane in std::iter::once(&self.primary).chain(self.secondary.iter()) {
            if !lane
                .telemetry
                .negotiated()
                .is_some_and(|p| p.allows_record_switch(spec.mode, spec.compression))
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "record target unavailable on a configured lane",
                ));
            }
        }
        let until = deadline(timeout)?;
        if let Some(sec) = &self.secondary {
            return self
                .paired(
                    sec,
                    Change::Record(
                        spec.mode,
                        spec.tx_mux_channels,
                        spec.rx_mux_channels,
                        spec.mux_mapping,
                        spec.fec_numerator,
                        spec.fec_denominator,
                        spec.compression,
                    ),
                    timeout,
                )
                .await;
        }
        let _lock = self.lock_update()?;
        request(&self.primary.cmd_tx, until, |reply| {
            HubClientCommand::SwitchRecordProfile { spec, reply }
        })
        .await
    }

    /// Query the remote Hub server's metrics on the control lane.
    pub async fn request_remote_meters(&self, timeout: Duration) -> io::Result<HubPeerMetrics> {
        self.control_request(timeout, |reply| HubClientCommand::RemoteMeters { reply })
            .await
    }

    /// Effective primary carrier and committed cover requests for this session.
    /// Every clone observes the same pair, including changes made through other handles.
    pub fn carrier_status(&self) -> (ActiveCarrier, u64) {
        self.primary.telemetry.carrier_status(self.primary.carrier)
    }

    /// Switch the active control lane's UDP cover.
    pub async fn switch_udp_cover(
        &self,
        appearance: Appearance,
        timeout: Duration,
    ) -> io::Result<()> {
        if !self.is_bare_udp() || self.negotiated_profile().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live cover switching requires ordinary UDP and negotiated Hub v2",
            ));
        }
        self.control_request(timeout, |reply| HubClientCommand::SwitchUdpCover {
            appearance,
            reply,
        })
        .await
    }

    /// Measure tunnel ping latency without a virtual device.
    pub async fn tunnel_ping(
        &self,
        count: u32,
        timeout: Duration,
    ) -> io::Result<HubTunnelPingResult> {
        self.control_request(timeout, |reply| HubClientCommand::TunnelPing {
            count,
            reply,
        })
        .await
    }

    /// Run an in-band tunnel speed test on the control lane.
    pub async fn tunnel_speed_test(
        &self,
        upload: bool,
        duration: Duration,
        timeout: Duration,
    ) -> io::Result<HubTunnelSpeedResult> {
        let duration_ms = u64::try_from(duration.as_millis().clamp(100, 10_000)).unwrap_or(10_000);
        self.control_request(timeout, |reply| HubClientCommand::TunnelSpeedTest {
            upload,
            duration_ms,
            reply,
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn deadline_includes_wait_for_a_full_command_queue() -> io::Result<()> {
        let (tx, mut rx) = mpsc::channel(1);
        let (reply, _live) = oneshot::channel();
        tx.try_send(HubClientCommand::RemoteMeters { reply })
            .map_err(|_| io::Error::other("queue unavailable"))?;
        let result = request(&tx, deadline(Duration::from_millis(5))?, |reply| {
            HubClientCommand::RemoteMeters { reply }
        })
        .await;
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
        Ok(())
    }
}
