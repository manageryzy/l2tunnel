//! Fresh peer service owners during a single Common UDP setup, before activation.
//! Paused time controls the schedule. All packets travel over real loopback UDP.

use super::support::*;
use super::*;
use std::os::fd::AsFd;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Loss {
    ServerAfterRetry,
    ServerDuringNoise,
    ClientDuringNoise,
    ServerDuringMembership,
}

#[tokio::test(start_paused = true)]
async fn common_udp_restart_server_after_retry() -> Result {
    restart(Loss::ServerAfterRetry).await
}

#[tokio::test(start_paused = true)]
async fn common_udp_restart_server_after_authenticated_initiation() -> Result {
    restart(Loss::ServerDuringNoise).await
}

#[tokio::test(start_paused = true)]
async fn common_udp_restart_client_during_responder_noise_wait() -> Result {
    restart(Loss::ClientDuringNoise).await
}

#[tokio::test(start_paused = true)]
async fn common_udp_restart_server_during_membership() -> Result {
    restart(Loss::ServerDuringMembership).await
}

#[tokio::test(start_paused = true)]
async fn common_udp_restart_client_during_membership() -> Result {
    use l2tunnel_runtime::secure_udp::establish;
    let hosts = hosts();
    let options = TransactionFixtureOptions {
        setup_timeout: Duration::from_secs(30),
        ..TransactionFixtureOptions::baseline()
    };
    let fixture = transaction_plans_with(l2tunnel_cover::Appearance::QuicLike, &hosts, options)?;
    let (server, run) = channel();
    let accepted = server
        .connect(fixture.plans[1].clone(), RequestKey(1))
        .map_err(submit)?;
    let mut run = Box::pin(run);
    drive_once(&mut run).await;
    let prepared::Endpoint::SecureClient(credentials) = &fixture.plans[0].data.endpoint else {
        return Err("missing actual client identity".into());
    };
    // A normal client can send Joining on the same poll as the final
    // confirmation. Drive just Noise to interrupt it at that boundary.
    let socket = tokio::net::UdpSocket::bind(fixture.addresses[0]).await?;
    socket.connect(fixture.addresses[1]).await?;
    let mut entropy = establish::RuntimeEntropy::new();
    use std::future::Future;
    let mut direct = Box::pin(establish::connect(
        socket,
        fixture.profile.establish_config(Role::Initiator)?,
        credentials.noise().attempt(),
        credentials.admission(),
        Instant::now() + Duration::from_secs(3),
        &mut entropy,
    ));
    let established = timeout(Duration::from_secs(4), async {
        loop {
            drive_once(&mut run).await;
            if let Poll::Ready(result) =
                std::future::poll_fn(|cx| Poll::Ready(direct.as_mut().poll(cx))).await
            {
                return result;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await??;
    drop(direct);
    timeout(Duration::from_secs(2), async {
        loop {
            drive_once(&mut run).await;
            if observation(&server, accepted.operation)?.stage == SetupStage::Membership {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await??;
    assert_unopened(&hosts);
    drop(established);
    let (client, client_run) = channel();
    let request = client
        .connect(fixture.plans[0].clone(), RequestKey(1))
        .map_err(submit)?;
    finish(
        Pair {
            handles: [client, server],
            runs: [Some(Box::pin(client_run)), Some(run)],
            accepted: [request, accepted],
            fixture,
            hosts,
        },
        1,
        accepted,
    )
    .await
}

async fn restart(loss: Loss) -> Result {
    let lost = usize::from(loss != Loss::ClientDuringNoise);
    let survivor = 1 - lost;
    let membership = loss == Loss::ServerDuringMembership;
    let options = TransactionFixtureOptions {
        setup_timeout: Duration::from_secs(30),
        ..TransactionFixtureOptions::baseline()
    };
    let hosts = hosts();
    let fixture = transaction_plans_with(l2tunnel_cover::Appearance::QuicLike, &hosts, options)?;
    let (server, run) = channel();
    let listening = server
        .connect(fixture.plans[1].clone(), RequestKey(1))
        .map_err(submit)?;
    let mut server_run = Box::pin(run);
    drive_once(&mut server_run).await;
    assert!(server.snapshot().listening.is_some());
    if lost == 1 {
        // Put the Retry's issue time well beyond the replacement gate's clock.
        tokio::time::advance(Duration::from_secs(25)).await;
    }

    // Retain a duplicate only to discard a genuine response flight before
    // the paused client is polled again. No packets are forged or modified.
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let initial_client = fixture.plans[0]
        .clone()
        .with_udp_socket_protector(move |socket| {
            let _ = tx.try_send(socket.as_fd().try_clone_to_owned());
            std::future::ready(Ok(()))
        })?;
    let (client, client_run) = channel();
    let request = client
        .connect(initial_client, RequestKey(1))
        .map_err(submit)?;
    let mut pair = Pair {
        handles: [client, server],
        runs: [Some(Box::pin(client_run)), Some(server_run)],
        accepted: [request, listening],
        fixture,
        hosts,
    };
    pair.until(|pair| {
        Ok(observation(&pair.handles[1], listening.operation)?
            .runtime
            .and_then(|state| state.bootstrap)
            .is_some_and(|stats| stats.gate_retries == 1))
    })
    .await?;
    let receiver = std::net::UdpSocket::from(rx.try_recv()??);
    drop(rx);
    // Let the original client consume Retry and transmit Echo + Noise M1.
    // Keep the server paused so it has not yet read either packet.
    timeout(Duration::from_secs(1), async {
        loop {
            pair.drive_side(0).await?;
            if observation(&pair.handles[0], request.operation)?
                .runtime
                .and_then(|state| state.bootstrap)
                .is_some_and(|stats| stats.noise_flights > 0 && stats.socket_sent_datagrams >= 3)
            {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .map_err(|_| "client did not send Echo and Noise initiation")??;
    if loss != Loss::ServerAfterRetry {
        // Explicitly observe admitted Echo and authenticated client control.
        // Stop before the client's next poll, losing the server's response.
        timeout(Duration::from_secs(1), async {
            loop {
                pair.drive_side(1).await?;
                if observation(&pair.handles[1], listening.operation)?
                    .runtime
                    .and_then(|state| state.bootstrap)
                    .is_some_and(|stats| {
                        stats.bootstrap_fresh > 0
                            && stats.noise_flights > 0
                            && stats.socket_sent_datagrams > 1
                    })
                {
                    return Ok::<_, Error>(());
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .map_err(|_| "responder did not authenticate initiation and send its Noise flight")??;
        if !membership {
            let mut dropped = 0;
            while receiver.recv(&mut [0; 2048]).is_ok() {
                dropped += 1;
            }
            assert!(dropped > 0);
        }
    }
    drop(receiver);
    assert_unopened(&pair.hosts);
    assert_eq!(
        observation(&pair.handles[0], request.operation)?.stage,
        SetupStage::Noise
    );
    assert_eq!(
        observation(&pair.handles[1], listening.operation)?.stage,
        if loss == Loss::ServerAfterRetry {
            SetupStage::Admission
        } else {
            SetupStage::Noise
        }
    );

    if membership {
        // Cut off the peer as soon as the surviving owner has completed
        // Noise, before any membership reply can complete the operation.
        timeout(Duration::from_secs(1), async {
            loop {
                for side in [0, 1] {
                    pair.drive_side(side).await?;
                    if observation(&pair.handles[survivor], pair.accepted[survivor].operation)?
                        .stage
                        == SetupStage::Membership
                    {
                        return Ok::<_, Error>(());
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .map_err(|_| "did not reach membership")??;
        assert_unopened(&pair.hosts);
    }
    let original = pair.accepted[survivor];
    drop(pair.runs[lost].take());
    let (replacement, run) = channel();
    let previous = std::mem::replace(&mut pair.handles[lost], replacement);
    let interrupted = pair.accepted[lost].operation;
    assert_eq!(
        observation(&previous, interrupted)?.outcome,
        SetupOutcome::OwnerClosed
    );
    // Same address and explicit pins, but independent service and fresh
    // authentication. The new responder has no previous admission owner.
    let plan = if lost == 1 {
        transaction_server(&pair.fixture.profile, &pair.hosts[1], options)?
    } else {
        pair.fixture.plans[0].clone()
    };
    pair.accepted[lost] = pair.handles[lost]
        .connect(plan, RequestKey(1))
        .map_err(submit)?;
    pair.runs[lost] = Some(Box::pin(run));
    pair.drive_side(lost).await?;
    assert!(previous.snapshot().generation.is_none());
    assert_eq!(
        completed(&previous, interrupted),
        Some(Completed::Cancelled)
    );
    finish(pair, survivor, original).await
}

async fn finish(mut pair: Pair, survivor: usize, original: Accepted) -> Result {
    let deadline = original.deadline.ok_or("missing setup deadline")?;
    tokio::time::timeout_at(deadline, async {
        loop {
            pair.drive().await?;
            if (0..2)
                .all(|side| completed(&pair.handles[side], pair.accepted[side].operation).is_some())
            {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| {
        let progress = |side: usize| {
            observation(&pair.handles[side], pair.accepted[side].operation)
                .map(|obs| (obs.stage, obs.outcome, obs.failure))
        };
        format!(
            "setup deadline after peer restart: client {:?}, server {:?}",
            progress(0),
            progress(1)
        )
    })??;
    pair.ready().await?;
    assert!(Instant::now() < deadline);
    let kept = &pair.handles[survivor];
    assert_eq!(
        kept.operation(original.operation).map_err(submit)?.accepted,
        original
    );
    assert_eq!(history(kept), (1, 1, false, None));
    let gate = observation(&pair.handles[1], pair.accepted[1].operation)?
        .runtime
        .and_then(|state| state.server_gate)
        .ok_or("missing server gate evidence")?;
    assert!(
        gate.response_bytes > 0,
        "the responder must issue a fresh Retry"
    );
    for host in &pair.hosts {
        assert_eq!(host.opened.load(Ordering::SeqCst), 1);
    }
    pair.exchange(0, 73).await?;
    pair.exchange(1, 74).await?;
    pair.close()
}
