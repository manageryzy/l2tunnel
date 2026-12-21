//! Actual Common native writes, retry custody and peer delivery observations.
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

fn swift_delivery_status(
    fixture: &Fixture,
    sending: usize,
) -> Result<l2tunnel::flow_control::delivery_window::Status> {
    let driver = &fixture.endpoints[sending].driver;
    let owner = driver.transaction.engine(driver.transaction.epoch())?;
    Ok(owner
        .native_window_status(l2tunnel::record_engine::Tick(fixture.now))?
        .ok_or("missing Swift native window")?)
}

// A complete Ethernet/IPv4/UDP frame larger than either direction's Swift
// symbol. The receipt must return the original bytes, once, across sources.
fn large_swift_frame() -> Vec<u8> {
    let mut bytes = frame(41_000, 13);
    bytes.resize(14 + 700, 13);
    let ip = &mut bytes[14..];
    ip[2..4].copy_from_slice(&700u16.to_be_bytes());
    ip[24..26].copy_from_slice(&680u16.to_be_bytes());
    ip[10..12].fill(0);
    let mut sum: u32 = ip[..20]
        .chunks_exact(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    bytes
}

#[tokio::test]
async fn swift_native_receipt_requires_device_retry_and_authenticated_return_both_ways() -> Result {
    let kind = cover::Appearance::QuicLike;
    let initial = super::native_window::with_window(udp_values(kind)?[0])?;
    let descriptor = *initial.descriptor();
    let large = large_swift_frame();
    let reverse = frame(42_000, 17);
    for sender in [0, 1] {
        let receiver = 1 - sender;
        let contracts = contracts_with_catalog(kind, Catalog::new(descriptor, &[descriptor])?, 16)?;
        let mut fixture = Fixture::from_contracts(kind, contracts).await?;
        fixture.admit(sender, &large).await?;
        fixture.admit(receiver, &reverse).await?;
        for _ in 0..32 {
            fixture.turn_with_held_native(Some(receiver)).await?;
        }

        // Recovery and control still run over the original authenticated
        // sockets while only the selected device's output is held.
        let held = swift_delivery_status(&fixture, sender)?;
        assert_eq!(held.admitted.records, 1);
        assert_eq!(held.admitted.bytes, large.len() as u64);
        assert_eq!(held.flushed_total, held.admitted);
        assert_eq!(held.outstanding, held.admitted);
        assert_eq!(held.delivered.records, 0);
        let opposite = swift_delivery_status(&fixture, receiver)?;
        assert_eq!(opposite.delivered.records, 1);
        assert_eq!(opposite.delivered.bytes, reverse.len() as u64);
        assert_eq!(opposite.outstanding.records, 0);
        let mut actual = [0; 1024];
        let n = fixture.endpoints[sender].host.recv(&mut actual)?;
        assert_eq!(&actual[..n], reverse);

        let now = fixture.now;
        let endpoint = &mut fixture.endpoints[receiver];
        let driver = &mut endpoint.driver;
        let epoch = driver.transaction.epoch();
        let pending = driver.native.front().ok_or("held Swift output")?;
        let metadata = *pending.metadata();
        let since = pending.since();
        let l2tunnel::record_engine::ProfileIdentity::Swift(id) = metadata.identity else {
            return Err("expected Swift output".into());
        };
        // Use the same device socket. Refuse precisely the first attempt
        // and let the real retry write to the fixture's original host.
        let mut device = NativeReady::with_interest(
            WriteFault {
                socket: endpoint.device.get_ref().socket.try_clone()?,
                error: Some(io::ErrorKind::NetworkDown.into()),
                attempts: 0,
            },
            Interest::WRITABLE,
        )?;
        let mut ready =
            tokio::time::timeout(Duration::from_secs(1), device.ready_mut(Interest::WRITABLE))
                .await??;
        assert!(!driver.write_native(&mut ready, || Ok(now))?);
        assert_eq!(driver.native_retry_at, now + 1_000);
        assert!(!driver.write_native(&mut ready, || Ok(now))?);
        assert_eq!(ready.get_inner_mut().attempts, 1);
        let still = driver.native.front().ok_or("lost Swift token")?;
        assert_eq!(still.metadata().token, metadata.token);
        assert_eq!(still.metadata().deadline, metadata.deadline);
        assert_eq!(still.since(), since);
        assert_eq!(still.bytes(), large);
        assert_eq!(driver.counters.native_written, 0);
        assert!(
            driver
                .transaction
                .engine(epoch)?
                .pending_native_delivery()
                .is_none()
        );
        assert_eq!(
            endpoint.host.recv(&mut actual).err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );

        // Service more control turns without native progress. A peer
        // source ACK or a timer cannot create a successful write receipt.
        for _ in 0..4 {
            fixture.turn_with_held_native(Some(receiver)).await?;
        }
        assert_eq!(
            swift_delivery_status(&fixture, sender)?.outstanding,
            held.admitted
        );
        let now = fixture.now;
        let endpoint = &mut fixture.endpoints[receiver];
        let driver = &mut endpoint.driver;
        assert!(driver.write_native(&mut ready, || Ok(now))?);
        assert_eq!(ready.get_inner_mut().attempts, 2);
        assert_eq!(driver.counters.native_written, 1);
        assert!(driver.native.is_empty());
        let receipt = driver
            .transaction
            .engine(epoch)?
            .pending_native_delivery()
            .ok_or("missing completed Swift receipt")?;
        assert_eq!(receipt.identity().record.0, id.record.0);
        assert_eq!(
            usize::from(receipt.identity().channel.0),
            id.channel.index()
        );
        assert_eq!(receipt.bytes(), large.len());
        assert_eq!(receipt.deadline().0, metadata.deadline);
        let n = endpoint.host.recv(&mut actual)?;
        assert_eq!(&actual[..n], large);
        // Device success alone cannot release credit on the other endpoint.
        assert_eq!(
            swift_delivery_status(&fixture, sender)?.outstanding,
            held.admitted
        );

        for _ in 0..100 {
            fixture.turn().await?;
            if fixture.active_engines_drained() {
                break;
            }
        }
        assert!(fixture.active_engines_drained());
        let final_status = swift_delivery_status(&fixture, sender)?;
        assert_eq!(final_status.delivered, held.admitted);
        assert_eq!(final_status.delivered_prefix, held.admitted);
        assert_eq!(final_status.outstanding.records, 0);
        assert_eq!(final_status.retained_records, 0);
        for endpoint in &fixture.endpoints {
            assert_eq!(endpoint.driver.counters.native_written, 1);
            assert_eq!(
                endpoint.host.recv(&mut actual).err().map(|e| e.kind()),
                Some(io::ErrorKind::WouldBlock)
            );
        }
    }
    Ok(())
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
