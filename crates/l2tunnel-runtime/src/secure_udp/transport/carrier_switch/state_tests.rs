//! Exercise live driver transitions with connected standby sockets.
use super::super::{Class, Driver, duration, meta, tests::common_selected::switch_pair};
use super::*;
use l2tunnel_security::udp_obfs::{OBFS_SALT_BYTES, UdpObfs};

type Test<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const TARGET: CarrierTarget = CarrierTarget::UdpMediaLike;
const TOKEN: [u8; 32] = [9; 32];

fn proposal() -> WireFrame {
    WireFrame {
        kind: KIND_PROPOSE,
        target: TARGET,
        id: 1,
        code: CODE_OK,
        port: 0,
        token: [0; 32],
    }
}

struct Standby {
    driver: Box<Driver>,
    owner: IoOwner,
    peer: UdpSocket,
    remote: Box<Driver>,
    now: u64,
}

impl Standby {
    async fn new(blocked: bool, obfs: Option<Arc<UdpObfs>>) -> Test<Self> {
        let (mut driver, socket, remote, now) = Box::pin(switch_pair(blocked)).await?;
        let owner = IoOwner::from_udp(socket, obfs);
        driver.install_carrier_switch(None, None, &owner);
        let standby = UdpSocket::bind("127.0.0.1:0").await?;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let local_addr = standby.local_addr()?;
        let peer_addr = peer.local_addr()?;
        standby.connect(peer_addr).await?;
        peer.connect(local_addr).await?;
        driver.carrier_switch.as_mut().ok_or("port")?.initiator = Some(InitiatorActive {
            id: 1,
            target: TARGET,
            deadline_us: now + DEADLINE_US,
            phase: InitiatorPhase::Committing {
                socket: standby,
                peer_addr,
                token: TOKEN,
                commit_frame: WireFrame {
                    kind: KIND_COMMIT,
                    token: TOKEN,
                    port: peer_addr.port(),
                    ..proposal()
                }
                .encode(),
                commit_submitted: !blocked,
            },
        });
        Ok(Self {
            driver,
            owner,
            peer,
            remote,
            now,
        })
    }

    async fn receive(&mut self, packet: &[u8]) -> Test<u64> {
        self.peer.send(packet).await?;
        let phase = &self
            .driver
            .carrier_switch
            .as_ref()
            .and_then(|p| p.initiator.as_ref())
            .ok_or("switch ended")?
            .phase;
        let InitiatorPhase::Committing { socket, .. } = phase else {
            return Err("wrong phase".into());
        };
        tokio::time::timeout(std::time::Duration::from_secs(1), socket.readable()).await??;
        let instant = self.driver.origin + duration(self.now);
        self.driver
            .service_carrier_switch(&mut self.owner, self.now, instant)
            .await?;
        Ok(self
            .driver
            .carrier_switch_snapshot()
            .ok_or("missing snapshot")?
            .switches)
    }

    fn control(&mut self) -> Test<Vec<u8>> {
        let d = &mut *self.remote;
        d.submit_control(self.now)?;
        let emission = d
            .control
            .poll(duration(self.now), 1500, &mut d.buffers.control_wire)?
            .ok_or("control")?;
        let sealed = d.records.seal(
            Class::Control,
            meta(d.outer, CoverPhase::Established),
            &d.buffers.control_wire[..emission.bytes],
            &mut d.buffers.seal,
            &mut d.buffers.wire,
        )?;
        Ok(d.buffers.wire[..sealed.bytes].to_vec())
    }
}

#[tokio::test]
async fn standby_requires_submitted_commit() -> Test {
    let mut pair = Standby::new(true, None).await?;
    let confirm = encode_probe(TARGET, &TOKEN, false, PROBE_MAGIC_COMMIT, 1, 1)?;
    assert_eq!(pair.receive(&confirm).await?, 0);
    Ok(())
}

#[tokio::test]
async fn standby_rejects_noise_and_accepts_confirmation() -> Test {
    let mut pair = Standby::new(false, None).await?;
    for packet in [
        vec![0; 3],
        encode_probe(TARGET, &TOKEN, false, PROBE_MAGIC_ACK, 1, 1)?,
        encode_probe(TARGET, &TOKEN, false, PROBE_MAGIC_COMMIT, 2, 1)?,
    ] {
        assert_eq!(pair.receive(&packet).await?, 0);
    }
    let confirm = encode_probe(TARGET, &TOKEN, false, PROBE_MAGIC_COMMIT, 1, 1)?;
    assert_eq!(pair.receive(&confirm).await?, 1);
    Ok(())
}

#[tokio::test]
async fn standby_rejects_control_already_delivered_on_active_socket() -> Test {
    let mut pair = Standby::new(false, None).await?;
    let packet = pair.control()?;
    let instant = pair.driver.origin + duration(pair.now);
    pair.driver.receive_selected(&packet, pair.now, instant)?;
    assert_eq!(pair.receive(&packet).await?, 0);
    assert_eq!(pair.driver.counters.replay_rejections, 1);
    Ok(())
}

#[tokio::test]
async fn standby_unmasks_and_verifies_fallback_once() -> Test {
    let obfs = Arc::new(UdpObfs::new(&[7; 32])?);
    let mut pair = Standby::new(false, Some(obfs.clone())).await?;
    let packet = pair.control()?;
    let wire = obfs.seal_vec([5; OBFS_SALT_BYTES], &packet)?;
    assert_eq!(pair.receive(&wire).await?, 1);
    assert_eq!(pair.driver.live.last_verified_micros, Some(pair.now));
    assert_eq!(pair.driver.counters.replay_rejections, 0);
    assert_eq!(pair.driver.counters.rejected_packets, 0);
    Ok(())
}

#[tokio::test]
async fn proposal_is_responder_only() -> Test {
    let (mut driver, socket, mut remote, now) = switch_pair(false).await?;
    let owner = IoOwner::from(socket);
    for d in [&mut driver, &mut remote] {
        d.install_carrier_switch(None, None, &owner);
        d.receive_carrier_switch(now, &proposal().encode())?;
        assert_eq!(
            d.carrier_switch
                .as_ref()
                .ok_or("port")?
                .responder_pending
                .is_some(),
            d.info.role == Role::Responder
        );
    }
    Ok(())
}

#[tokio::test]
async fn replies_must_match_live_submitted_proposal() -> Test {
    let (mut driver, socket, _remote, now) = switch_pair(false).await?;
    driver.install_carrier_switch(None, None, &IoOwner::from(socket));
    let ready = WireFrame {
        kind: KIND_READY,
        token: TOKEN,
        port: 1234,
        ..proposal()
    };
    let refusal = WireFrame {
        kind: KIND_REFUSE,
        code: CODE_BUSY,
        ..proposal()
    };
    for (submitted, delta, wire) in [
        (false, 0, ready.encode()),
        (false, 0, refusal.encode()),
        (true, DEADLINE_US, ready.encode()),
        (
            true,
            0,
            WireFrame {
                target: CarrierTarget::UdpTlsLike,
                ..refusal
            }
            .encode(),
        ),
        (
            true,
            0,
            WireFrame {
                code: CODE_BUSY,
                ..ready
            }
            .encode(),
        ),
        (
            true,
            0,
            WireFrame {
                code: 99,
                ..refusal
            }
            .encode(),
        ),
        (true, 0, [0; FRAME_BYTES]),
    ] {
        driver.carrier_switch.as_mut().ok_or("port")?.initiator = Some(InitiatorActive {
            id: 1,
            target: TARGET,
            deadline_us: now + DEADLINE_US,
            phase: InitiatorPhase::Proposed {
                frame: proposal().encode(),
                submitted,
            },
        });
        driver.receive_carrier_switch(now + delta, &wire)?;
        assert!(matches!(
            driver
                .carrier_switch
                .as_ref()
                .and_then(|p| p.initiator.as_ref())
                .map(|a| &a.phase),
            Some(InitiatorPhase::Proposed { .. })
        ));
    }
    driver.receive_carrier_switch(now, &ready.encode())?;
    assert!(matches!(
        driver
            .carrier_switch
            .as_ref()
            .and_then(|p| p.initiator.as_ref())
            .map(|a| &a.phase),
        Some(InitiatorPhase::PendingBind { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn pending_protection_yields_and_expires_without_rebinding() -> Test {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (client, socket, server, now) = Box::pin(switch_pair(false)).await?;
    let mut owner = IoOwner::from(socket);
    for mut driver in [client, server] {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        driver.install_carrier_switch(
            None,
            Some(Arc::new(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::pending())
            })),
            &owner,
        );
        if driver.info.role == Role::Initiator {
            driver.carrier_switch.as_mut().ok_or("port")?.initiator = Some(InitiatorActive {
                id: 1,
                target: TARGET,
                deadline_us: now + DEADLINE_US,
                phase: InitiatorPhase::Proposed {
                    frame: proposal().encode(),
                    submitted: true,
                },
            });
            let ready = WireFrame {
                kind: KIND_READY,
                port: 1234,
                token: TOKEN,
                ..proposal()
            };
            driver.receive_carrier_switch(now, &ready.encode())?;
        } else {
            driver.receive_carrier_switch(now, &proposal().encode())?;
        }
        let original = driver.carrier_switch_snapshot();
        for at in [now, now + POLL_WAKE_US, now + DEADLINE_US] {
            let instant = driver.origin + duration(at);
            tokio::time::timeout(
                std::time::Duration::from_millis(250),
                driver.service_carrier_switch(&mut owner, at, instant),
            )
            .await??;
            assert_eq!(driver.carrier_switch_snapshot(), original);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            if at < now + DEADLINE_US {
                assert_eq!(driver.carrier_switch_wake(at), Some(at + POLL_WAKE_US));
            } else {
                assert_eq!(driver.carrier_switch_wake(at), None);
            }
        }
    }
    Ok(())
}
