//! Accepted TCP/TLS, QUIC and HTTPS connections.

use super::*;

#[derive(Clone)]
pub(super) enum TcpMode {
    Single(Option<tcp_capsule::TcpCapsuleServerDemux>),
    Bundle {
        pool: crate::bundle::Pool,
        lanes: usize,
    },
}

pub(super) async fn handle_tcp_client(
    stream: TcpStream,
    remote_addr: SocketAddr,
    mut admission: Admission,
    server_tls: Arc<ServerTls>,
    allowlist: Arc<MemberAllowlist>,
    mode: TcpMode,
    mut setup: Setup,
) -> io::Result<()> {
    let layer = admission.mode.packet_layer();
    let session_cfg = match &mode {
        TcpMode::Single(_) => SessionConfig {
            layer,
            digest: ConfigDigest([0x42; 32]),
        },
        TcpMode::Bundle { lanes, .. } => bundle_tls_config(layer, *lanes)?,
    };
    let mut tls_io = setup
        .wait(server_accept_io(
            stream,
            &server_tls,
            &allowlist,
            session_cfg,
            admission.timeout,
        ))
        .await?
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
    let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
    let tcp_capsule_demux = match mode {
        TcpMode::Single(demux) => demux,
        TcpMode::Bundle { pool, lanes } => {
            // Each socket has already passed the listener's current member
            // allowlist. Only a new parent may consume a Hub session slot.
            let Some(bundle) = setup.wait(pool.accept(tls_io, lanes)).await?? else {
                return Ok(());
            };
            return run_bundle(bundle, remote_addr, admission, setup).await;
        }
    };
    let tls_member = tls_io.info().member;
    let session_id = SessionId(tls_io.info().session_id);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let tcp_observed_mtu = {
        use std::os::fd::AsFd;
        l2tunnel_platform_linux::query_socket_ip_mtu(tls_io.tcp_ref().as_fd()).ok()
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let tcp_observed_mtu: Option<u16> = None;
    if tcp_capsule_demux.is_some()
        && let Some(mtu) = tcp_observed_mtu
    {
        admission.clamp_path_mtu(mtu);
    }
    let StreamLane {
        pipeline,
        crypto,
        vport,
        registered:
            RegisteredLane {
                guard,
                cancel_rx,
                telemetry,
            },
        confirmation,
    } = setup
        .wait(admission.stream(
            &mut tls_io,
            Stream::Tcp,
            tls_member,
            session_id,
            remote_addr,
        ))
        .await??;
    let use_raw_capsule = pipeline
        .negotiated()
        .is_some_and(|n| (n.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE) != 0);
    let deliver = vport.server_delivery(guard.key, admission.fabric_tx.clone(), None);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let raw_capsule_setup = if use_raw_capsule
        && let Some(demux) = tcp_capsule_demux
        && let (Ok(SocketAddr::V4(local_v4)), SocketAddr::V4(client_v4)) =
            (tls_io.local_addr(), remote_addr)
    {
        Some((local_v4, client_v4, demux.attach_peer(client_v4)?))
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (&use_raw_capsule, &tcp_capsule_demux);

    setup
        .wait(write_framed(&mut tls_io, confirmation.bytes()))
        .await??;
    guard.confirmed(None);
    let shutdown = setup.established();

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some((local_v4, client_v4, (pkt_rx, seq, ack, raw_sock, _peer_guard))) =
        raw_capsule_setup
    {
        let held_tls = Arc::new(tls_io);
        let silence_tls = Arc::clone(&held_tls);
        let on_first_rx: Box<dyn FnOnce() + Send> = Box::new(move || {
            let _ = tcp_capsule::silence_authenticated_tcp(&silence_tls);
        });
        session_runner::run_fake_tcp_packet_session(
            local_v4,
            client_v4,
            seq,
            ack,
            true,
            pipeline,
            crypto,
            vport,
            pkt_rx,
            move |pkt| raw_sock.send_to(pkt, client_v4).map(|_| ()),
            deliver,
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
            Some(on_first_rx),
        )
        .await;
        drop(held_tls);
    } else {
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            deliver,
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = tls_io.configure_tcp_notsent_lowat(HUB_TCP_NOTSENT_LOWAT);
        let (reader, writer) = tokio::io::split(tls_io);
        session_runner::run_stream_session(
            reader,
            writer,
            pipeline,
            crypto,
            vport,
            deliver,
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

    drop(guard);
    Ok(())
}

async fn run_bundle(
    mut bundle: crate::bundle::Bond,
    remote_addr: SocketAddr,
    admission: Admission,
    mut setup: Setup,
) -> io::Result<()> {
    let member = bundle.info().member;
    let session = SessionId(bundle.info().session_id);
    let StreamLane {
        pipeline,
        crypto,
        vport,
        registered:
            RegisteredLane {
                guard,
                cancel_rx,
                telemetry,
            },
        confirmation,
    } = setup
        .wait(admission.stream(&mut bundle, Stream::Tcp, member, session, remote_addr))
        .await??;
    setup
        .wait(write_framed(&mut bundle, confirmation.bytes()))
        .await??;
    guard.confirmed(Some(bundle.monitor()));
    let metrics =
        std::env::var_os("LAB_BOND_METRICS").as_deref() == Some(std::ffi::OsStr::new("1"));
    let deliver = vport.bundle_delivery(guard.key, admission.fabric_tx.clone(), metrics);
    session_runner::run_bundle_session(
        bundle,
        pipeline,
        crypto,
        vport,
        deliver,
        telemetry,
        None,
        setup.established(),
        Some(cancel_rx),
    )
    .await;
    drop(guard);
    Ok(())
}

pub(super) async fn handle_quic_client(
    conn: l2tunnel_quic::AuthenticatedConnection,
    admission: Admission,
    mut setup: Setup,
) -> io::Result<()> {
    let info = *conn.info();
    let remote_addr = conn.peer_addr();
    let (mut control, dg_tx, dg_rx) = conn.into_parts();
    let quic_max_dg = dg_tx.max_datagram_size();
    let session_id = SessionId(info.session_id);
    let StreamLane {
        pipeline,
        crypto,
        vport,
        registered:
            RegisteredLane {
                guard,
                cancel_rx,
                telemetry,
            },
        confirmation,
    } = setup
        .wait(admission.stream(
            &mut control,
            Stream::Quic(quic_max_dg),
            info.member,
            session_id,
            remote_addr,
        ))
        .await??;
    let negotiated = pipeline.negotiated();
    setup
        .wait(write_framed(&mut control, confirmation.bytes()))
        .await??;
    guard.confirmed(None);
    let shutdown = setup.established();

    let (ctrl_r, ctrl_w) = control.into_split();
    let deliver = vport.server_delivery(guard.key, admission.fabric_tx.clone(), None);
    if negotiated.is_some_and(|n| n.use_quic_datagram) {
        session_runner::run_quic_datagram_session(
            ctrl_r,
            ctrl_w,
            dg_tx,
            dg_rx,
            pipeline,
            crypto,
            vport,
            deliver,
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    } else {
        session_runner::run_stream_session(
            ctrl_r,
            ctrl_w,
            pipeline,
            crypto,
            vport,
            deliver,
            telemetry,
            None,
            shutdown,
            Some(cancel_rx),
        )
        .await;
    }

    drop(guard);
    Ok(())
}

pub(super) async fn handle_https_client(
    stream: TcpStream,
    remote_addr: SocketAddr,
    admission: Admission,
    server_tls: Arc<l2tunnel_https::ServerTls>,
    h2_cfg: l2tunnel_https::Config,
    allowlist: Arc<MemberAllowlist>,
    mut setup: Setup,
) -> io::Result<()> {
    let setup_deadline = setup.deadline();
    let sess = setup
        .wait(l2tunnel_https::server_full(
            stream,
            &server_tls,
            &allowlist,
            h2_cfg,
            setup_deadline,
        ))
        .await??;
    let (mut h2_io, info) = sess.into_full_stream()?;
    let tls_member = info.member;
    let session_id = SessionId(info.session_id);

    let StreamLane {
        pipeline,
        crypto,
        vport,
        registered:
            RegisteredLane {
                guard,
                cancel_rx,
                telemetry,
            },
        confirmation,
    } = setup
        .wait(admission.stream(
            &mut h2_io,
            Stream::Https,
            tls_member,
            session_id,
            remote_addr,
        ))
        .await??;
    setup
        .wait(write_framed(&mut h2_io, confirmation.bytes()))
        .await??;
    guard.confirmed(None);
    let shutdown = setup.established();

    let deliver = vport.server_delivery(guard.key, admission.fabric_tx.clone(), None);
    let (reader, writer) = tokio::io::split(h2_io);
    session_runner::run_stream_session(
        reader,
        writer,
        pipeline,
        crypto,
        vport,
        deliver,
        telemetry,
        None,
        shutdown,
        Some(cancel_rx),
    )
    .await;

    drop(guard);
    Ok(())
}
