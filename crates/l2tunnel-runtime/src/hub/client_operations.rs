//! One deadline covers queueing, peer confirmation and any companion lane.
use super::*;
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

/// The primary lane confirmed a mutation, but the downlink failed or disagreed.
/// The downlink is stopped. The primary stays available for control and diagnosis.
#[derive(Debug)]
pub struct PartialLaneUpdate {
    /// Reason the downlink could not confirm the same effective settings.
    pub downlink: io::Error,
}

impl std::fmt::Display for PartialLaneUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "primary lane applied the change, downlink interrupted ({})",
            self.downlink
        )
    }
}
impl std::error::Error for PartialLaneUpdate {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.downlink)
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
    async fn update<T>(
        &self,
        timeout: Duration,
        make: impl Fn(oneshot::Sender<io::Result<T>>) -> HubClientCommand,
        agrees: impl Fn(&T, &T) -> bool,
    ) -> io::Result<T> {
        let until = deadline(timeout)?;
        let _guard = self
            .primary
            .update_lock
            .try_lock()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "Hub update in progress"))?;
        if self
            .secondary
            .as_ref()
            .is_some_and(HubClientLaneMeta::stopped)
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "paired downlink unavailable",
            ));
        }
        let Some(sec) = &self.secondary else {
            return request(&self.primary.cmd_tx, until, make).await;
        };
        let rx = enqueue(&self.primary.cmd_tx, until, &make).await?;
        // No await separates admission from arming the guard. The primary
        // can install its ACK even if the caller never polls the reply.
        let guard = client::PendingLane::new(sec);
        let primary = match response(rx, until).await? {
            Ok(value) => value,
            Err(error) => {
                // A fenced primary cannot certify that both lanes still agree.
                if error.kind() != io::ErrorKind::ConnectionAborted {
                    guard.commit();
                }
                return Err(error);
            }
        };
        let downlink = match request(&sec.cmd_tx, until, make).await {
            Ok(value) if agrees(&primary, &value) => {
                guard.commit();
                return Ok(primary);
            }
            Ok(_) => io::Error::new(io::ErrorKind::InvalidData, "lane settings disagree"),
            Err(e) => e,
        };
        Err(io::Error::new(
            downlink.kind(),
            PartialLaneUpdate { downlink },
        ))
    }

    /// Snapshot all live negotiated lanes once for a catalog or a command.
    /// A missing companion must never reduce a pair to a single-lane update.
    pub fn live_tuning_lanes(
        &self,
    ) -> Option<(HubNegotiatedProfile, Option<HubNegotiatedProfile>)> {
        let active = |lane: &HubClientLaneMeta| {
            if lane.stopped() {
                None
            } else {
                lane.telemetry.negotiated()
            }
        };
        let primary = active(&self.primary)?;
        let downlink = match &self.secondary {
            None => None,
            Some(lane) => Some(active(lane)?),
        };
        Some((primary, downlink))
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
        let supported = self.live_tuning_lanes().is_some_and(|(primary, downlink)| {
            std::iter::once(primary).chain(downlink).all(|p| {
                p.allows_live_tune(
                    fec_num,
                    fec_den,
                    compression,
                    device_mtu,
                    path_mtu,
                    rate_budget_bps,
                )
            })
        });
        if !supported {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live tuning unavailable on a configured lane",
            ));
        }
        self.update(
            timeout,
            |reply| HubClientCommand::LiveTune {
                fec_num,
                fec_den,
                compression,
                device_mtu,
                path_mtu,
                rate_budget_bps,
                reply,
            },
            |a, b| {
                a.fec_numerator == b.fec_numerator
                    && a.fec_denominator == b.fec_denominator
                    && a.compression == b.compression
                    && a.device_mtu == b.device_mtu
                    && a.path_mtu == b.path_mtu
                    && a.rate_budget_bps == b.rate_budget_bps
                    && a.receive_rate_budget_bps == b.receive_rate_budget_bps
            },
        )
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
        self.update(
            timeout,
            |reply| HubClientCommand::SetRateBudget {
                send_rate_bps,
                receive_rate_bps,
                reply,
            },
            PartialEq::eq,
        )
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
        self.update(
            timeout,
            |reply| HubClientCommand::SwitchRecordProfile { spec, reply },
            |a, b| {
                a.0 == b.0
                    && HubRecordProfileSpec::from_profile(&a.1) == spec
                    && HubRecordProfileSpec::from_profile(&b.1) == spec
            },
        )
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
