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

// Rate and LiveTune RPCs can compensate a confirmed update using the same
// authenticated command and exact values. Record epochs must never go backwards.
trait Reversible: Copy + Send + Sync + 'static {
    fn snapshot(profile: HubNegotiatedProfile) -> Self;
    fn command(self, reply: oneshot::Sender<io::Result<Self>>) -> HubClientCommand;
    fn agrees(self, other: Self) -> bool;
}

impl Reversible for (u64, u64) {
    fn snapshot(p: HubNegotiatedProfile) -> Self {
        (p.rate_budget_bps, p.receive_rate_budget_bps)
    }
    fn command(self, reply: oneshot::Sender<io::Result<Self>>) -> HubClientCommand {
        HubClientCommand::SetRateBudget {
            send_rate_bps: self.0,
            receive_rate_bps: self.1,
            reply,
        }
    }
    fn agrees(self, other: Self) -> bool {
        self == other
    }
}

impl Reversible for HubNegotiatedProfile {
    fn snapshot(p: HubNegotiatedProfile) -> Self {
        p
    }
    fn command(self, reply: oneshot::Sender<io::Result<Self>>) -> HubClientCommand {
        HubClientCommand::LiveTune {
            fec_num: self.fec_numerator,
            fec_den: self.fec_denominator,
            compression: self.compression,
            device_mtu: self.device_mtu,
            path_mtu: self.path_mtu,
            rate_budget_bps: self.rate_budget_bps,
            reply,
        }
    }
    fn agrees(self, other: Self) -> bool {
        self.fec_numerator == other.fec_numerator
            && self.fec_denominator == other.fec_denominator
            && self.compression == other.compression
            && self.device_mtu == other.device_mtu
            && self.path_mtu == other.path_mtu
            && self.rate_budget_bps == other.rate_budget_bps
            && self.receive_rate_budget_bps == other.receive_rate_budget_bps
    }
}

async fn restore<T: Reversible>(
    lane: &HubClientLaneMeta,
    old: T,
    applied: T,
    until: Deadline,
) -> bool {
    !lane.stopped()
        && (old.agrees(applied)
            || request(&lane.cmd_tx, until, |reply| old.command(reply))
                .await
                .is_ok_and(|confirmed| old.agrees(confirmed)))
}

fn partial(downlink: io::Error) -> io::Error {
    io::Error::new(downlink.kind(), PartialLaneUpdate { downlink })
}

impl HubClientControl {
    fn lock_update(&self) -> io::Result<tokio::sync::OwnedMutexGuard<()>> {
        self.primary
            .update_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "Hub update in progress"))
    }

    async fn update<T: Reversible>(&self, timeout: Duration, change: T) -> io::Result<T> {
        let until = deadline(timeout)?;
        let lock = self.lock_update()?;
        let Some(sec) = &self.secondary else {
            return request(&self.primary.cmd_tx, until, |reply| change.command(reply)).await;
        };
        // Reserve space before either peer can mutate. Only the bounded owner
        // retains the lock and replies after admission, even if its waiter exits.
        let permit = reserve(sec, until).await?;
        let Some((up, Some(down))) = self.live_tuning_lanes() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "paired profiles unavailable",
            ));
        };
        let old = (T::snapshot(up), T::snapshot(down));
        let rx = enqueue(&self.primary.cmd_tx, until, |reply| change.command(reply)).await?;
        let guard = client::PendingLane::new(sec);
        let (a, b) = (self.primary.clone(), sec.clone());
        tokio::spawn(async move {
            let (_lock, guard) = (lock, guard);
            let primary = match response(rx, until).await? {
                Ok(value) => value,
                Err(error) => {
                    if error.kind() != io::ErrorKind::ConnectionAborted {
                        guard.commit();
                    }
                    return Err(error);
                }
            };
            if b.stopped() {
                return Err(partial(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "downlink stopped",
                )));
            }
            if Deadline::now() >= until {
                return Err(partial(expired()));
            }
            let (reply, rx) = oneshot::channel();
            permit.send(change.command(reply));
            match response(rx, until).await.map_err(partial)? {
                Ok(second) if primary.agrees(second) => {
                    guard.commit();
                    Ok(primary)
                }
                Ok(second) => {
                    let error =
                        io::Error::new(io::ErrorKind::InvalidData, "lane settings disagree");
                    let (up, down) = tokio::join!(
                        restore(&a, old.0, primary, until),
                        restore(&b, old.1, second, until)
                    );
                    if up && down {
                        guard.commit();
                        Err(error)
                    } else {
                        Err(partial(error))
                    }
                }
                Err(error) => {
                    if error.kind() != io::ErrorKind::ConnectionAborted
                        && restore(&a, old.0, primary, until).await
                    {
                        guard.commit();
                        Err(error)
                    } else {
                        Err(partial(error))
                    }
                }
            }
        })
        .await
        .map_err(io::Error::other)?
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
        let (mut primary, downlink) = self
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
        primary.fec_numerator = fec_num;
        primary.fec_denominator = fec_den;
        primary.compression = compression;
        primary.device_mtu = device_mtu;
        primary.path_mtu = path_mtu;
        primary.rate_budget_bps = rate_budget_bps;
        self.update(timeout, primary).await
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
        self.update(timeout, (send_rate_bps, receive_rate_bps))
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
        let lock = self.lock_update()?;
        let Some(sec) = &self.secondary else {
            return request(&self.primary.cmd_tx, until, |reply| {
                HubClientCommand::SwitchRecordProfile { spec, reply }
            })
            .await;
        };
        let (up, down) = tokio::try_join!(reserve(&self.primary, until), reserve(sec, until))?;
        if Deadline::now() >= until {
            return Err(expired());
        }
        let (decision, first, second) = session_pipeline::RecordVote::pair();
        let start = |permit: mpsc::OwnedPermit<HubClientCommand>, vote| {
            let (reply, rx) = oneshot::channel();
            permit.send(HubClientCommand::PairedRecordSwitch { spec, vote, reply });
            async move { response(rx, until).await? }
        };
        let guard = client::PendingLane::new(sec);
        let a = start(up, first);
        let b = start(down, second);
        tokio::spawn(async move {
            let (_lock, guard) = (lock, guard);
            match tokio::try_join!(a, b) {
                Ok((a, b))
                    if a.0 == b.0
                        && HubRecordProfileSpec::from_profile(&a.1) == spec
                        && HubRecordProfileSpec::from_profile(&b.1) == spec =>
                {
                    guard.commit();
                    Ok(a)
                }
                Err(e) if decision.abort_before_commit() => {
                    guard.commit();
                    Err(e)
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "paired record commit unconfirmed, downlink interrupted",
                )),
            }
        })
        .await
        .map_err(io::Error::other)?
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
