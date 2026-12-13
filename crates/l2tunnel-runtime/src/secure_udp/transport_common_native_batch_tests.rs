//! Actual Common/Aligned native delivery uses one unchanged per-turn write grant.
use super::*;

fn one_channel_aligned_contracts() -> Result<[CommonTransactionContract; 2]> {
    use l2tunnel::record_configuration as c;
    let kind = cover::Appearance::QuicLike;
    let values = udp_values(kind)?;
    let descriptor = values[1].descriptor();
    let c::Profile::Aligned {
        mut forward,
        mut reverse,
    } = *descriptor.profile()
    else {
        return Err("fixture missing actual Aligned profile".into());
    };
    forward.receiver.channels = 1;
    reverse.receiver.channels = 1;
    let direction = |role| -> Result<c::CommonDirection> {
        let original = descriptor.direction(role).common();
        let mut pipeline = original.pipeline();
        pipeline.flows.channels = 1;
        Ok(c::CommonDirection::new(
            original.traffic(),
            pipeline,
            original.bytes_per_second(),
            original.burst_bytes(),
            original.native_window(),
        )?)
    };
    let descriptor = c::Descriptor::new(
        1500,
        core::Duplex::Full,
        direction(mg::Role::Client)?,
        direction(mg::Role::Server)?,
        c::Profile::Aligned { forward, reverse },
    )?;
    contracts_with_catalog(kind, Catalog::new(descriptor, &[descriptor])?, 2)
}

#[test]
fn common_native_batch_refills_actual_aligned_backlog_with_original_custody() -> Result {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut fixture = Fixture::from_contracts(
                cover::Appearance::QuicLike,
                one_channel_aligned_contracts()?,
            )
            .await?;
            let expected: Vec<_> = (0..4).map(|id| frame(40000, id)).collect();
            for packet in &expected {
                fixture.admit(0, packet).await?;
            }
            // Send and authenticate actual recovery records while retaining the
            // receiver's first native token. No more ingress is needed below.
            for _ in 0..32 {
                fixture.turn_with_held_native(Some(1)).await?;
            }
            let endpoint = &mut fixture.endpoints[1];
            let now = fixture.now;
            assert_eq!(endpoint.driver.config.work.native_write_batch, 2);
            assert_eq!(endpoint.driver.counters.native_written, 0);
            assert_eq!(endpoint.driver.native.len(), 1);
            let first = endpoint.driver.native.front().ok_or("first native")?;
            let token = first.metadata().token;
            let deadline = first.metadata().deadline;
            let bytes = first.bytes().to_vec();
            let mut filler_packets = 0;
            {
                let mut ready = tokio::time::timeout(
                    Duration::from_secs(1),
                    endpoint.device.ready_mut(Interest::WRITABLE),
                )
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "initial native writable readiness")
                })??;
                // Fill the real datagram send queue after acquiring readiness.
                // Draining it below then creates a genuine writable transition.
                let mut saturated = false;
                for _ in 0..4096 {
                    match ready.get_inner_mut().socket.send(&[0]) {
                        Ok(length) => {
                            assert_eq!(length, 1);
                            filler_packets += 1;
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            saturated = true;
                            break;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                assert!(
                    saturated && filler_packets > 0,
                    "bounded fixture queue saturation"
                );
                assert_eq!(
                    endpoint
                        .driver
                        .write_native_batch(&mut ready, 0, || Ok(now))?,
                    0
                );
                assert_eq!(
                    endpoint
                        .driver
                        .write_native_batch(&mut ready, 2, || Ok(now))?,
                    1
                );
            }
            let held = endpoint.driver.native.front().ok_or("blocked native")?;
            assert_eq!(held.metadata().token, token);
            assert_eq!(held.metadata().deadline, deadline);
            assert_eq!(held.bytes(), bytes);
            assert_eq!(endpoint.driver.counters.native_written, 0);
            let mut filler = [0; 2];
            for _ in 0..filler_packets {
                assert_eq!(endpoint.host.recv(&mut filler)?, 1);
                assert_eq!(filler[0], 0);
            }
            assert_eq!(
                endpoint
                    .host
                    .recv(&mut filler)
                    .err()
                    .map(|error| error.kind()),
                Some(io::ErrorKind::WouldBlock)
            );
            // Cache actual writable readiness, then exercise the same production
            // pre-select flush used by the sole runtime loop.
            drop(
                tokio::time::timeout(
                    Duration::from_secs(1),
                    endpoint.device.ready_mut(Interest::WRITABLE),
                )
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "native writable readiness after filler drain",
                    )
                })??,
            );
            assert_eq!(
                endpoint
                    .driver
                    .flush_native_ready(&mut endpoint.device, || Ok(now))
                    .await?,
                2
            );
            assert_eq!(endpoint.driver.counters.native_written, 2);
            assert_eq!(
                endpoint
                    .driver
                    .performance
                    .counters
                    .native_write_batch_limit_hits,
                1
            );
            assert!(
                endpoint.driver.native.is_empty(),
                "no preparation beyond the turn grant"
            );
            let mut actual = Vec::new();
            let mut output = [0; 513];
            for _ in 0..2 {
                let length = endpoint.host.recv(&mut output)?;
                actual.push(output[..length].to_vec());
            }
            assert_eq!(actual, expected[..2]);
            assert_eq!(
                endpoint.host.recv(&mut output).err().map(|e| e.kind()),
                Some(io::ErrorKind::WouldBlock)
            );

            // A clock failure between a completed write and the next refill
            // preserves the successful receipt and does not prepare its successor.
            endpoint.driver.collect_native(now)?;
            let mut ready = tokio::time::timeout(
                Duration::from_secs(1),
                endpoint.device.ready_mut(Interest::WRITABLE),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native writable readiness before refill clock failure",
                )
            })??;
            let mut samples = 0;
            let result = endpoint.driver.write_native_batch(&mut ready, 2, || {
                samples += 1;
                if samples == 3 {
                    Err(io::Error::other("injected refill clock failure"))
                } else {
                    Ok(now)
                }
            });
            assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Other));
            assert_eq!(samples, 3);
            assert_eq!(endpoint.driver.counters.native_written, 3);
            assert!(endpoint.driver.native.is_empty());
            drop(ready);
            let length = endpoint.host.recv(&mut output)?;
            actual.push(output[..length].to_vec());
            endpoint.driver.collect_native(now)?;
            let mut ready = tokio::time::timeout(
                Duration::from_secs(1),
                endpoint.device.ready_mut(Interest::WRITABLE),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native writable readiness for final packet",
                )
            })??;
            assert_eq!(
                endpoint
                    .driver
                    .write_native_batch(&mut ready, 1, || Ok(now))?,
                1
            );
            let length = endpoint.host.recv(&mut output)?;
            actual.push(output[..length].to_vec());
            assert_eq!(actual, expected);
            assert_eq!(endpoint.driver.counters.native_written, 4);
            assert_eq!(
                endpoint.host.recv(&mut output).err().map(|e| e.kind()),
                Some(io::ErrorKind::WouldBlock)
            );
            Ok(())
        })
}

struct WriteFault {
    socket: UnixDatagram,
    error: Option<io::Error>,
    attempts: usize,
}
impl AsRawFd for WriteFault {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}
impl PacketDevice for WriteFault {
    type Error = io::Error;
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ethernet
    }
    fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(None)
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<()> {
        self.attempts += 1;
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        if self.socket.send(packet)? != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

#[tokio::test]
async fn common_native_transient_failure_preserves_custody_until_acceptance_or_expiry() -> Result {
    let mut fixture = Fixture::from_contracts(
        cover::Appearance::QuicLike,
        one_channel_aligned_contracts()?,
    )
    .await?;
    let expected = [frame(40000, 1), frame(40000, 2)];
    for packet in &expected {
        fixture.admit(0, packet).await?;
    }
    for _ in 0..32 {
        fixture.turn_with_held_native(Some(1)).await?;
    }
    let driver = &mut fixture.endpoints[1].driver;
    let first = driver.native.front().ok_or("no held native packet")?;
    let token = first.metadata().token;
    let deadline = first.metadata().deadline;
    let since = first.since();
    let (socket, peer) = UnixDatagram::pair()?;
    socket.set_nonblocking(true)?;
    peer.set_nonblocking(true)?;
    let mut device = NativeReady::with_interest(
        WriteFault {
            socket,
            error: None,
            attempts: 0,
        },
        Interest::WRITABLE,
    )?;
    let mut ready =
        tokio::time::timeout(Duration::from_secs(1), device.ready_mut(Interest::WRITABLE))
            .await??;
    let mut now = fixture.now;
    let failures = [
        io::Error::from(io::ErrorKind::Interrupted),
        io::Error::from(io::ErrorKind::NetworkDown),
        #[cfg(target_os = "linux")]
        io::Error::from_raw_os_error(5),
        #[cfg(target_os = "linux")]
        io::Error::from_raw_os_error(105),
    ];
    let mut output = [0; 1024];
    for error in failures {
        ready.get_inner_mut().error = Some(error);
        assert!(
            !driver.write_native(&mut ready, || Ok(now))?,
            "failed write was committed"
        );
        let held = driver.native.front().ok_or("lost native custody")?;
        assert_eq!(held.metadata().token, token);
        assert_eq!(held.metadata().deadline, deadline);
        assert_eq!(held.since(), since);
        assert_eq!(held.bytes(), expected[0]);
        assert_eq!(driver.counters.native_written, 0);
        assert_eq!(driver.performance.counters.native_write_batch_packets, 0);
        assert_eq!(driver.performance.counters.native_write_would_block, 0);
        assert_eq!(driver.native_retry_at, now + 1_000);
        assert!(driver.wake_common(now)? <= driver.origin + Duration::from_micros(now + 1_000));
        let attempts = ready.get_inner_mut().attempts;
        assert!(!driver.write_native(&mut ready, || Ok(now))?);
        assert_eq!(ready.get_inner_mut().attempts, attempts);
        now += 1_000;
    }
    assert!(driver.write_native(&mut ready, || Ok(now))?);
    assert_eq!(driver.native_retry_at, 0);
    let count = peer.recv(&mut output)?;
    assert_eq!(output[..count], expected[0]);
    assert_eq!(driver.counters.native_written, 1);
    driver.collect_native(now)?;
    let last = driver
        .native
        .front()
        .ok_or("missing second native packet")?;
    let deadline = last.metadata().deadline;
    let token = last.metadata().token;
    ready.get_inner_mut().error = Some(io::ErrorKind::NetworkDown.into());
    assert!(!driver.write_native(&mut ready, || Ok(now))?);
    let attempts = ready.get_inner_mut().attempts;
    assert_eq!(
        driver
            .write_native(&mut ready, || Ok(deadline))
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    assert_eq!(driver.terminal, Some(StopReason::NativeStall));
    assert_eq!(ready.get_inner_mut().attempts, attempts);
    assert_eq!(
        driver
            .native
            .front()
            .ok_or("lost expired packet")?
            .metadata()
            .token,
        token
    );
    assert_eq!(driver.counters.native_written, 1);
    assert_eq!(
        peer.recv(&mut output).err().map(|error| error.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    Ok(())
}
