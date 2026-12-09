use super::*;
use l2tunnel_auth::{ClientSni, ServerIdentity};
use l2tunnel_device::PacketDevice;
use l2tunnel_hub::{IpPrefix, PeerL2Policy, PeerL3Policy, PeerQuotas};
use l2tunnel_platform_vxlan::MultiVniVtepHost;
use l2tunnel_router::ClientToClientMode;
use l2tunnel_switch::{SwitchDomainConfig, SwitchStpPolicy};
use l2tunnel_vxlan::Vni;
use l2tunnel_vxlan::vtep::{
    BumPolicy, DomainId, FdbConfig, PeerId as VtepPeerId, UnknownUnicastPolicy, VlanPolicy,
};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};

fn domain_cfg(id: u32, vni: u32) -> SwitchDomainConfig {
    SwitchDomainConfig {
        domain: DomainId(id),
        vni: Vni::new(vni).ok(),
        vlan: VlanPolicy::PreserveAll,
        unknown_unicast: UnknownUnicastPolicy::Flood,
        fdb: FdbConfig {
            max_entries: 128,
            aging_ttl_micros: 60_000_000,
            move_window_micros: 1_000_000,
            max_moves_per_window: 5,
        },
        bum: BumPolicy {
            bytes_per_sec: 10_000_000,
            burst_bytes: 1_000_000,
            packets_per_sec: 10_000,
            burst_packets: 1_000,
            max_replicas_per_frame: 64,
            per_peer_packets_per_sec: 1_000,
        },
        max_frame_bytes: 1518,
        stp: SwitchStpPolicy::BpduGuard,
        reject_recursive_vxlan: true,
        igmp_mld_snooping: false,
    }
}

fn eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn ipv4_pkt(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, ttl: u8, dport: u16) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x45;
    let len = p.len() as u16;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = ttl;
    p[9] = proto;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p
}

type SharedPacketQueue = Arc<Mutex<VecDeque<Vec<u8>>>>;

struct MockDevice {
    layer: PacketLayer,
    inbound: SharedPacketQueue,
    outbound: SharedPacketQueue,
}

impl MockDevice {
    fn new(layer: PacketLayer) -> (Self, SharedPacketQueue, SharedPacketQueue) {
        let inbound = Arc::new(Mutex::new(VecDeque::new()));
        let outbound = Arc::new(Mutex::new(VecDeque::new()));
        (
            Self {
                layer,
                inbound: Arc::clone(&inbound),
                outbound: Arc::clone(&outbound),
            },
            inbound,
            outbound,
        )
    }
}

impl PacketDevice for MockDevice {
    type Error = io::Error;

    fn layer(&self) -> PacketLayer {
        self.layer
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        let maybe = self.inbound.lock().ok().and_then(|mut q| q.pop_front());
        let Some(pkt) = maybe else {
            return Ok(None);
        };
        buffer[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }

    fn transmit(&mut self, packet: &[u8]) -> Result<(), Self::Error> {
        if let Ok(mut q) = self.outbound.lock() {
            q.push_back(packet.to_vec());
        }
        Ok(())
    }
}

#[tokio::test]
async fn mixed_carrier_l2_vxlan_forced_vni_isolation_bpdu_guard_and_roaming() -> io::Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["hub.l2tunnel.internal".to_owned()])
        .map_err(io::Error::other)?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.signing_key.serialize_der();
    let mut pin_bytes = [0u8; 32];
    pin_bytes.copy_from_slice(digest(&SHA256, &cert_der).as_ref());

    let server_tls = ServerTls::from_der(std::slice::from_ref(&cert_der), &key_der)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let client_tls_google = ClientTls::from_der_roots_with_policy(
        std::slice::from_ref(&cert_der),
        ClientSni::named("google.com").map_err(|e| io::Error::other(format!("{e:?}")))?,
        Some(ServerIdentity(pin_bytes)),
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let q_profile = hub_quic_profile();
    let q_limits = hub_quic_limits(16, Duration::from_secs(5));
    let server_quic = QuicServerConfig::from_der(
        std::slice::from_ref(&cert_der),
        &key_der,
        q_profile,
        q_limits,
    )
    .map_err(|e| io::Error::other(format!("{e}")))?;
    let client_quic = QuicClientConfig::from_der_roots_with_pin(
        std::slice::from_ref(&cert_der),
        Some(ServerIdentity(pin_bytes)),
        q_profile,
        q_limits,
    )
    .map_err(|e| io::Error::other(format!("{e}")))?;

    let server_noise_secret = Zeroizing::new([0x41u8; 32]);
    let server_noise_pub = LocalSecret::new(server_noise_secret.clone()).public_key();

    let alice_noise = Zeroizing::new([0x11u8; 32]);
    let bob_noise = Zeroizing::new([0x22u8; 32]);
    let carol_noise = Zeroizing::new([0x33u8; 32]);
    let dave_noise = Zeroizing::new([0x44u8; 32]);
    let alice_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let bob_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let carol_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let dave_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );

    let vni10 = Vni::new(10010).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let vni20 = Vni::new(20020).map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut registry = PeerRegistry::new(16).map_err(|e| io::Error::other(format!("{e:?}")))?;
    for (id, name, noise, mem, dom, vni) in [
        (1, "alice", &alice_noise, &alice_member, DomainId(10), vni10),
        (2, "bob", &bob_noise, &bob_member, DomainId(10), vni10),
        (3, "carol", &carol_noise, &carol_member, DomainId(20), vni20),
        (4, "dave", &dave_noise, &dave_member, DomainId(10), vni10),
    ] {
        let npub = LocalSecret::new(noise.clone()).public_key();
        let mpub = MemberKey::from_pkcs8(mem)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .public_key();
        registry
            .insert(PeerRecord {
                id: HubPeerId(id),
                name: name.to_owned(),
                noise_key: NoiseKey(npub.0),
                member_key: mpub,
                l2: Some(PeerL2Policy::forced_vni(dom, vni)),
                l3: None,
                quotas: PeerQuotas::default(),
            })
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    // Set up external multi-VNI VXLAN peers simulating datacenter VTEPs on VNI 10010 & VNI 20020.
    let mut ext_vtep10 =
        MultiVniVtepHost::bind("127.0.0.1:0".parse().map_err(io::Error::other)?, 1518)?;
    let mut ext_vtep20 =
        MultiVniVtepHost::bind("127.0.0.1:0".parse().map_err(io::Error::other)?, 1518)?;
    let hub_vxlan_host =
        MultiVniVtepHost::bind("127.0.0.1:0".parse().map_err(io::Error::other)?, 1518)?;
    let hub_vxlan_addr = hub_vxlan_host.local_addr();
    ext_vtep10.register_domain(DomainId(10), vni10)?;
    ext_vtep10.register_peer(DomainId(10), VtepPeerId(99), hub_vxlan_addr)?;
    ext_vtep20.register_domain(DomainId(20), vni20)?;
    ext_vtep20.register_peer(DomainId(20), VtepPeerId(99), hub_vxlan_addr)?;

    let mut fabric = HubFabric::new(HubFabricMode::L2Vxlan)?;
    fabric.set_vxlan_host(hub_vxlan_host)?;
    fabric.add_l2_domain(domain_cfg(10, 10010))?;
    fabric.add_l2_domain(domain_cfg(20, 20020))?;
    fabric.add_vxlan_peer(DomainId(10), VtepPeerId(101), ext_vtep10.local_addr())?;
    fabric.add_vxlan_peer(DomainId(20), VtepPeerId(202), ext_vtep20.local_addr())?;

    let server = HubServer::start(
        HubServerConfig {
            mode: HubFabricMode::L2Vxlan,
            server_noise_secret,
            noise_profile: NoiseProfile::Ik,
            registry,
            peer_psks: BTreeMap::new(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            server_tls: Some(server_tls),
            quic_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            quic_server_config: Some(server_quic),
            max_sessions: 16,
            handshake_timeout: Duration::from_secs(5),
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            transport_policy: HubServerTransportPolicy::default(),
        },
        fabric,
    )
    .await?;

    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("no udp"))?;
    let tcp_addr = server
        .tcp_addr()
        .ok_or_else(|| io::Error::other("no tcp"))?;
    let quic_addr = server
        .quic_addr()
        .ok_or_else(|| io::Error::other("no quic"))?;

    // Connect 4 mixed-carrier clients simultaneously:
    // Alice = UDP quic-like (forced VNI 10010, upgraded SwiftFec)
    // Bob   = TCP/TLS 1.3 + SNI google.com (forced VNI 10010, upgraded OuterTransportOnly)
    // Carol = UDP tls-like (forced VNI 20020, legacy v0.3.0 client offer = None!)
    // Dave  = Genuine Quinn QUIC TLS 1.3 (forced VNI 10010, upgraded QUIC DATAGRAM + SwiftFec!)
    let mut alice = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ethernet,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::QuicLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: alice_noise.clone(),
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: alice_member.clone(),
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;
    let mut bob = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ethernet,
        carrier: HubClientCarrier::TcpTls {
            remote: tcp_addr,
            tls: client_tls_google,
            server_name: "hub.l2tunnel.internal".to_owned(),
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: bob_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: bob_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::TcpTls)),
    })
    .await?;
    let mut carol = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ethernet,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::TlsLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: carol_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: carol_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: None, // Exercise exact legacy v0.3.0 wire compatibility!
    })
    .await?;
    let mut dave = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ethernet,
        carrier: HubClientCarrier::Quic {
            remote: quic_addr,
            config: client_quic,
            server_name: "hub.l2tunnel.internal".to_owned(),
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: dave_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: dave_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::Quic)),
    })
    .await?;

    // Verify upgraded vs legacy negotiation results.
    assert!(alice.assigned_debug_info().negotiated.is_some());
    assert!(bob.assigned_debug_info().negotiated.is_some());
    assert!(carol.assigned_debug_info().negotiated.is_none());
    assert!(
        dave.assigned_debug_info()
            .negotiated
            .is_some_and(|n| n.use_quic_datagram)
    );

    // Verify read-only server-assigned debug info echoed in Noise M2.
    assert_eq!(alice.assigned_debug_info().forced_vni, Some(vni10));
    assert_eq!(alice.assigned_debug_info().peer_name, "alice");
    assert_eq!(bob.assigned_debug_info().forced_vni, Some(vni10));
    assert_eq!(bob.assigned_debug_info().peer_name, "bob");
    assert_eq!(carol.assigned_debug_info().forced_vni, Some(vni20));
    assert_eq!(carol.assigned_debug_info().peer_name, "carol");
    assert_eq!(dave.assigned_debug_info().forced_vni, Some(vni10));
    assert_eq!(dave.assigned_debug_info().peer_name, "dave");

    let mac_a = [0x02, 0xaa, 0, 0, 0, 1];
    let mac_b = [0x02, 0xbb, 0, 0, 0, 2];

    // 1. Alice (UDP quic-like) broadcasts -> Bob (TCP/TLS) + ext_vtep10 (VNI 10010) receive it; Carol (VNI 20020) does NOT!
    let arp_a = eth_frame([0xff; 6], mac_a, 0x0806, b"hello-vni-10010-from-alice!!");
    assert!(alice.send_packet(arp_a.clone()));

    let got_bob = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed broadcast"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got_bob, arp_a);

    // Dave (genuine Quinn QUIC in forced VNI 10010) also receives Alice's broadcast!
    let got_dave = tokio::time::timeout(Duration::from_secs(2), dave.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dave (quic) missed broadcast"))?
        .ok_or_else(|| io::Error::other("dave closed"))?;
    assert_eq!(got_dave, arp_a);

    // External VTEP on VNI 10010 receives Alice's frame tagged with server-forced VNI 10010!
    let mut got_ext10 = None;
    for _ in 0..40 {
        if let Some(msg) = ext_vtep10.try_recv()? {
            got_ext10 = Some(msg);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ext10 = got_ext10.ok_or_else(|| io::Error::other("ext_vtep10 missed VNI 10010 frame"))?;
    assert_eq!(ext10.vni, vni10);
    assert_eq!(ext10.frame, arp_a);

    // Carol (VNI 20020) and ext_vtep20 receive ZERO leakage from VNI 10010!
    assert!(
        tokio::time::timeout(Duration::from_millis(80), carol.recv_packet())
            .await
            .is_err()
    );
    assert!(ext_vtep20.try_recv()?.is_none());

    // 2. Alice sends IEEE 802.1D BPDU -> dropped by BpduGuard.
    let bpdu = eth_frame(
        [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00],
        mac_a,
        0x0026,
        &[0u8; 38],
    );
    assert!(alice.send_packet(bpdu));

    // 3. Alice sends crafted nested VXLAN UDP/4789 escape attempt -> dropped by recursive VXLAN guard.
    let mut nested_ip = ipv4_pkt(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        17,
        64,
        4789,
    );
    nested_ip.extend_from_slice(&[0u8; 16]);
    let nested = eth_frame(mac_b, mac_a, 0x0800, &nested_ip);
    assert!(alice.send_packet(nested));

    // 4. Alice roams to a brand new UDP source port mid-session (authenticated NAT roaming!)
    //    and sends unicast to Bob (after Bob teaches its MAC).
    let reply_b = eth_frame(mac_a, mac_b, 0x0800, &[0x55u8; 40]);
    assert!(bob.send_packet(reply_b.clone()));
    let got_a = tokio::time::timeout(Duration::from_secs(2), alice.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "alice missed unicast"))?
        .ok_or_else(|| io::Error::other("alice closed"))?;
    assert_eq!(got_a, reply_b);

    let new_bind: SocketAddr = "127.0.0.1:0".parse().map_err(io::Error::other)?;
    alice.roam_udp_socket(new_bind).await?;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let post_roam = eth_frame(mac_b, mac_a, 0x0800, b"after-nat-roam-authenticated-ok!!");
    assert!(alice.send_packet(post_roam.clone()));
    let got_bob_roam = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed post-roam frame"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got_bob_roam, post_roam);

    let snap = server.snapshot().await?;
    assert_eq!(snap.active_sessions.len(), 4);
    // Verify genuine Quinn QUIC peer recorded its real remote socket address (never 0.0.0.0:0).
    let dave_sess = snap
        .active_sessions
        .iter()
        .find(|s| s.peer_id == HubPeerId(4))
        .ok_or_else(|| io::Error::other("missing dave session"))?;
    assert_ne!(dave_sess.remote_addr.port(), 0);
    assert!(!dave_sess.remote_addr.ip().is_unspecified());
    let l2_stats = snap
        .fabric
        .l2
        .ok_or_else(|| io::Error::other("missing l2 stats"))?;
    assert!(l2_stats.bpdu_guard_drops >= 1);
    assert!(l2_stats.recursive_vxlan_drops >= 1);
    // Unquarantine on an unquarantined port cleanly returns false.
    assert!(!server.unquarantine_port(DomainId(10), HubPeerId(1)).await?);

    // 5. Atomic session replacement on reconnect: Alice reconnects fresh on MediaLike -> replaces old session!
    let alice_v2 = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ethernet,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::MediaLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: alice_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: alice_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;
    let snap2 = server.snapshot().await?;
    assert_eq!(snap2.active_sessions.len(), 4);
    assert!(server.kick_peer(HubPeerId(4)).await?);
    let snap3 = server.snapshot().await?;
    assert_eq!(snap3.active_sessions.len(), 3);
    // Kicking Dave (genuine Quinn QUIC) must immediately terminate his session task.
    let kicked_rx = tokio::time::timeout(Duration::from_secs(2), dave.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "kicked QUIC peer did not close"))?;
    assert!(
        kicked_rx.is_none(),
        "kicked peer must observe immediate close"
    );

    alice.close().await;
    alice_v2.close().await;
    bob.close().await;
    carol.close().await;
    dave.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn l3_shared_tun_default_disabled_c2c_and_anti_spoofing() -> io::Result<()> {
    let server_noise_secret = Zeroizing::new([0x51u8; 32]);
    let server_noise_pub = LocalSecret::new(server_noise_secret.clone()).public_key();
    let alice_noise = Zeroizing::new([0x61u8; 32]);
    let bob_noise = Zeroizing::new([0x62u8; 32]);
    let alice_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let bob_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );

    let ip_a = Ipv4Addr::new(10, 231, 0, 10);
    let ip_b = Ipv4Addr::new(10, 231, 0, 11);
    let mut registry = PeerRegistry::new(8).map_err(|e| io::Error::other(format!("{e:?}")))?;
    for (id, name, noise, mem, ip) in [
        (1, "alice-l3", &alice_noise, &alice_member, ip_a),
        (2, "bob-l3", &bob_noise, &bob_member, ip_b),
    ] {
        let npub = LocalSecret::new(noise.clone()).public_key();
        let mpub = MemberKey::from_pkcs8(mem)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .public_key();
        let prefix = IpPrefix::v4(ip, 32).map_err(|e| io::Error::other(format!("{e:?}")))?;
        registry
            .insert(PeerRecord {
                id: HubPeerId(id),
                name: name.to_owned(),
                noise_key: NoiseKey(npub.0),
                member_key: mpub,
                l2: None,
                l3: Some(PeerL3Policy {
                    allowed_ips: vec![prefix],
                    assigned_ipv4: Some(ip),
                    assigned_ipv6: None,
                    vrf_id: 0,
                    routing_link_local_allow: false,
                }),
                quotas: PeerQuotas::default(),
            })
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let (host_tun, host_in, host_out) = MockDevice::new(PacketLayer::Ip);
    let mut fabric = HubFabric::new(HubFabricMode::L3SharedTun(ClientToClientMode::default()))?;
    fabric.attach_host_tun(0, Box::new(host_tun))?;

    let server = HubServer::start(
        HubServerConfig {
            mode: HubFabricMode::L3SharedTun(ClientToClientMode::default()),
            server_noise_secret,
            noise_profile: NoiseProfile::Ik,
            registry,
            peer_psks: BTreeMap::new(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            server_tls: None,
            quic_bind: None,
            quic_server_config: None,
            max_sessions: 8,
            handshake_timeout: Duration::from_secs(5),
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            transport_policy: HubServerTransportPolicy::default(),
        },
        fabric,
    )
    .await?;
    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("no udp"))?;

    let alice = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::MediaLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: alice_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: alice_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;
    let mut bob = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::QuicLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: bob_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: bob_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;

    assert_eq!(alice.assigned_debug_info().assigned_ipv4, Some(ip_a));
    assert_eq!(bob.assigned_debug_info().assigned_ipv4, Some(ip_b));

    // 1. Alice -> Internet (1.1.1.1): arrives at server host TUN.
    let to_inet = ipv4_pkt(ip_a, Ipv4Addr::new(1, 1, 1, 1), 6, 64, 443);
    assert!(alice.send_packet(to_inet.clone()));

    // 2. Alice -> Bob: dropped by default ClientToClientMode::Disabled!
    let c2c = ipv4_pkt(ip_a, ip_b, 1, 64, 0);
    assert!(alice.send_packet(c2c));

    // 3. Alice spoofs Bob's source IP: dropped by strict RPF!
    let spoof = ipv4_pkt(ip_b, Ipv4Addr::new(1, 1, 1, 1), 6, 64, 443);
    assert!(alice.send_packet(spoof));

    // 4. Host TUN -> Bob: routed via LPM to Bob!
    let from_inet = ipv4_pkt(Ipv4Addr::new(1, 1, 1, 1), ip_b, 6, 55, 443);
    if let Ok(mut q) = host_in.lock() {
        q.push_back(from_inet.clone());
    }
    let got_bob = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed host TUN reply"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got_bob, from_inet);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let host_received: Vec<Vec<u8>> = host_out
        .lock()
        .map(|mut q| q.drain(..).collect())
        .unwrap_or_default();
    assert_eq!(host_received, vec![to_inet]);

    let snap = server.snapshot().await?;
    let l3 = snap
        .fabric
        .l3
        .ok_or_else(|| io::Error::other("missing l3 stats"))?;
    assert!(l3.dropped_client_to_client >= 1);
    assert!(l3.dropped_spoofed_source >= 1);

    alice.close().await;
    bob.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn l3_per_peer_tun_preserves_ospf_ttl1_and_bgp_for_frr_bird() -> io::Result<()> {
    let server_noise_secret = Zeroizing::new([0x71u8; 32]);
    let server_noise_pub = LocalSecret::new(server_noise_secret.clone()).public_key();
    let router_noise = Zeroizing::new([0x72u8; 32]);
    let router_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );

    let mut registry = PeerRegistry::new(8).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let npub = LocalSecret::new(router_noise.clone()).public_key();
    let mpub = MemberKey::from_pkcs8(&router_member)
        .map_err(|e| io::Error::other(format!("{e:?}")))?
        .public_key();
    registry
        .insert(PeerRecord {
            id: HubPeerId(7),
            name: "branch-frr".to_owned(),
            noise_key: NoiseKey(npub.0),
            member_key: mpub,
            l2: None,
            l3: Some(PeerL3Policy {
                allowed_ips: vec![
                    IpPrefix::v4(Ipv4Addr::new(10, 240, 7, 0), 24)
                        .map_err(|e| io::Error::other(format!("{e:?}")))?,
                ],
                assigned_ipv4: Some(Ipv4Addr::new(10, 240, 7, 2)),
                assigned_ipv6: None,
                vrf_id: 100,
                routing_link_local_allow: true,
            }),
            quotas: PeerQuotas::default(),
        })
        .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let (peer_tun, peer_tun_in, peer_tun_out) = MockDevice::new(PacketLayer::Ip);
    let mut fabric = HubFabric::new(HubFabricMode::L3PerPeerTun)?;
    fabric.attach_per_peer_device(HubPeerId(7), Box::new(peer_tun))?;

    let server = HubServer::start(
        HubServerConfig {
            mode: HubFabricMode::L3PerPeerTun,
            server_noise_secret,
            noise_profile: NoiseProfile::Ik,
            registry,
            peer_psks: BTreeMap::new(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            server_tls: None,
            quic_bind: None,
            quic_server_config: None,
            max_sessions: 8,
            handshake_timeout: Duration::from_secs(5),
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            transport_policy: HubServerTransportPolicy::default(),
        },
        fabric,
    )
    .await?;
    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("no udp"))?;

    let mut client = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::QuicLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: router_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: router_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;

    assert_eq!(client.assigned_debug_info().vrf_id, 100);
    assert_eq!(
        client.assigned_debug_info().assigned_ipv4,
        Some(Ipv4Addr::new(10, 240, 7, 2))
    );

    // 1. Client sends OSPF Hello (proto 89, dst 224.0.0.5, TTL=1) -> must arrive intact on per-peer TUN!
    let ospf_hello = ipv4_pkt(
        Ipv4Addr::new(10, 240, 7, 2),
        Ipv4Addr::new(224, 0, 0, 5),
        89,
        1,
        0,
    );
    assert!(client.send_packet(ospf_hello.clone()));

    // 2. Client sends BGP (TCP/179, GTSM TTL=255) -> must arrive intact!
    let bgp_open = ipv4_pkt(
        Ipv4Addr::new(10, 240, 7, 2),
        Ipv4Addr::new(10, 240, 7, 1),
        6,
        255,
        179,
    );
    assert!(client.send_packet(bgp_open.clone()));

    // 3. Server FRR sends OSPF Hello back via per-peer TUN -> arrives at client intact!
    let ospf_reply = ipv4_pkt(
        Ipv4Addr::new(10, 240, 7, 1),
        Ipv4Addr::new(224, 0, 0, 5),
        89,
        1,
        0,
    );
    if let Ok(mut q) = peer_tun_in.lock() {
        q.push_back(ospf_reply.clone());
    }
    let got_client = tokio::time::timeout(Duration::from_secs(2), client.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client missed OSPF reply"))?
        .ok_or_else(|| io::Error::other("client closed"))?;
    assert_eq!(got_client, ospf_reply);
    assert_eq!(got_client[8], 1, "OSPF TTL=1 must be preserved");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let received: Vec<Vec<u8>> = peer_tun_out
        .lock()
        .map(|mut q| q.drain(..).collect())
        .unwrap_or_default();
    assert_eq!(received, vec![ospf_hello, bgp_open]);
    assert_eq!(received[0][8], 1, "client->server OSPF TTL=1 preserved");
    assert_eq!(
        received[1][8], 255,
        "client->server BGP GTSM TTL=255 preserved"
    );

    let snap = server.snapshot().await?;
    assert!(snap.fabric.routing_control_packets >= 2);

    client.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn l3_shared_tun_userspace_hairpin_forwards_client_to_client_with_rpf() -> io::Result<()> {
    let server_noise_secret = Zeroizing::new([0x81u8; 32]);
    let server_noise_pub = LocalSecret::new(server_noise_secret.clone()).public_key();
    let alice_noise = Zeroizing::new([0x82u8; 32]);
    let bob_noise = Zeroizing::new([0x83u8; 32]);
    let alice_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let bob_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );

    let ip_a = Ipv4Addr::new(10, 235, 0, 10);
    let ip_b = Ipv4Addr::new(10, 235, 0, 11);
    let mut registry = PeerRegistry::new(8).map_err(|e| io::Error::other(format!("{e:?}")))?;
    for (id, name, noise, mem, ip) in [
        (1, "alice-hp", &alice_noise, &alice_member, ip_a),
        (2, "bob-hp", &bob_noise, &bob_member, ip_b),
    ] {
        let npub = LocalSecret::new(noise.clone()).public_key();
        let mpub = MemberKey::from_pkcs8(mem)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .public_key();
        let prefix = IpPrefix::v4(ip, 32).map_err(|e| io::Error::other(format!("{e:?}")))?;
        registry
            .insert(PeerRecord {
                id: HubPeerId(id),
                name: name.to_owned(),
                noise_key: NoiseKey(npub.0),
                member_key: mpub,
                l2: None,
                l3: Some(PeerL3Policy {
                    allowed_ips: vec![prefix],
                    assigned_ipv4: Some(ip),
                    assigned_ipv6: None,
                    vrf_id: 0,
                    routing_link_local_allow: false,
                }),
                quotas: PeerQuotas::default(),
            })
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let fabric = HubFabric::new(HubFabricMode::L3SharedTun(
        ClientToClientMode::UserspaceHairpin,
    ))?;
    let server = HubServer::start(
        HubServerConfig {
            mode: HubFabricMode::L3SharedTun(ClientToClientMode::UserspaceHairpin),
            server_noise_secret,
            noise_profile: NoiseProfile::Ik,
            registry,
            peer_psks: BTreeMap::new(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            server_tls: None,
            quic_bind: None,
            quic_server_config: None,
            max_sessions: 8,
            handshake_timeout: Duration::from_secs(5),
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            transport_policy: HubServerTransportPolicy::default(),
        },
        fabric,
    )
    .await?;
    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("no udp"))?;

    let alice = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::QuicLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: alice_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: alice_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;
    let mut bob = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::TlsLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: bob_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: bob_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;

    let c2c = ipv4_pkt(ip_a, ip_b, 1, 64, 0);
    assert!(alice.send_packet(c2c.clone()));
    let got_bob = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed hairpin packet"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got_bob, c2c);

    // Spoofed source IP from Alice is STILL rejected even in hairpin mode!
    let spoof = ipv4_pkt(Ipv4Addr::new(10, 235, 0, 99), ip_b, 1, 64, 0);
    assert!(alice.send_packet(spoof));
    tokio::time::sleep(Duration::from_millis(40)).await;
    let snap = server.snapshot().await?;
    let l3 = snap
        .fabric
        .l3
        .ok_or_else(|| io::Error::other("missing l3"))?;
    assert!(l3.dropped_spoofed_source >= 1);

    alice.close().await;
    bob.close().await;
    server.shutdown().await;
    Ok(())
}

/// Fault-injecting UDP relay proxy that deterministically drops specific packet
/// indices (1-based) in client->server (`drop_c2s`) and server->client (`drop_s2c`)
/// directions so handshake retry & idempotent confirmation replay can be verified.
async fn spawn_fault_udp_proxy(
    server_addr: SocketAddr,
    drop_c2s: Vec<usize>,
    drop_s2c: Vec<usize>,
) -> io::Result<(SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>)> {
    let front = UdpSocket::bind("127.0.0.1:0").await?;
    let front_addr = front.local_addr()?;
    let back = UdpSocket::bind("127.0.0.1:0").await?;
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        let mut client_addr: Option<SocketAddr> = None;
        let mut c2s_count = 0usize;
        let mut s2c_count = 0usize;
        let mut buf_c = vec![0u8; MAX_HUB_DATAGRAM];
        let mut buf_s = vec![0u8; MAX_HUB_DATAGRAM];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                res = front.recv_from(&mut buf_c) => {
                    let Ok((n, src)) = res else { continue; };
                    client_addr = Some(src);
                    c2s_count += 1;
                    if drop_c2s.contains(&c2s_count) {
                        continue;
                    }
                    let _ = back.send_to(&buf_c[..n], server_addr).await;
                }
                res = back.recv_from(&mut buf_s) => {
                    let Ok((n, _)) = res else { continue; };
                    s2c_count += 1;
                    if drop_s2c.contains(&s2c_count) {
                        continue;
                    }
                    if let Some(dst) = client_addr {
                        let _ = front.send_to(&buf_s[..n], dst).await;
                    }
                }
            }
        }
    });
    Ok((front_addr, stop_tx, handle))
}

#[tokio::test]
async fn udp_handshake_recovers_dropped_m1_m2_cconf_sconf_without_duplicate_session()
-> io::Result<()> {
    let server_noise_secret = Zeroizing::new([0x61; 32]);
    let server_noise_pub = LocalSecret::new(server_noise_secret.clone()).public_key();
    let alice_noise = Zeroizing::new([0x62; 32]);
    let bob_noise = Zeroizing::new([0x63; 32]);
    let alice_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let bob_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );

    let ip_a = Ipv4Addr::new(10, 236, 0, 10);
    let ip_b = Ipv4Addr::new(10, 236, 0, 11);
    let mut registry = PeerRegistry::new(8).map_err(|e| io::Error::other(format!("{e:?}")))?;
    for (id, name, noise, mem, ip) in [
        (1, "alice-loss", &alice_noise, &alice_member, ip_a),
        (2, "bob-loss", &bob_noise, &bob_member, ip_b),
    ] {
        let npub = LocalSecret::new(noise.clone()).public_key();
        let mpub = MemberKey::from_pkcs8(mem)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .public_key();
        let prefix = IpPrefix::v4(ip, 32).map_err(|e| io::Error::other(format!("{e:?}")))?;
        registry
            .insert(PeerRecord {
                id: HubPeerId(id),
                name: name.to_owned(),
                noise_key: NoiseKey(npub.0),
                member_key: mpub,
                l2: None,
                l3: Some(PeerL3Policy {
                    allowed_ips: vec![prefix],
                    assigned_ipv4: Some(ip),
                    assigned_ipv6: None,
                    vrf_id: 0,
                    routing_link_local_allow: false,
                }),
                quotas: PeerQuotas::default(),
            })
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let fabric = HubFabric::new(HubFabricMode::L3SharedTun(
        ClientToClientMode::UserspaceHairpin,
    ))?;
    let server = HubServer::start(
        HubServerConfig {
            mode: HubFabricMode::L3SharedTun(ClientToClientMode::UserspaceHairpin),
            server_noise_secret,
            noise_profile: NoiseProfile::Ik,
            registry,
            peer_psks: BTreeMap::new(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            server_tls: None,
            quic_bind: None,
            quic_server_config: None,
            max_sessions: 8,
            handshake_timeout: Duration::from_secs(5),
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            transport_policy: HubServerTransportPolicy::default(),
        },
        fabric,
    )
    .await?;
    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("no udp"))?;

    // 1. Alice drops first S_CONF (2nd S->C datagram) AND first M1 (1st C->S datagram).
    // Server must replay cached S_CONF without creating a second session (generation == 1).
    let (proxy_a, stop_a, task_a) = spawn_fault_udp_proxy(udp_addr, vec![1], vec![2]).await?;
    let mut alice = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: proxy_a,
            appearance: Appearance::QuicLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: alice_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: alice_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;

    // 2. Bob drops first M2 (1st S->C datagram) AND first C_CONF (3rd C->S datagram).
    let (proxy_b, stop_b, task_b) = spawn_fault_udp_proxy(udp_addr, vec![3], vec![1]).await?;
    let mut bob = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: proxy_b,
            appearance: Appearance::QuicLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: bob_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: bob_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;

    let snap = server.snapshot().await?;
    assert_eq!(snap.active_sessions.len(), 2);
    let mut generations: Vec<u64> = snap.active_sessions.iter().map(|s| s.generation).collect();
    generations.sort_unstable();
    assert_eq!(
        generations,
        vec![1, 2],
        "each peer must activate exactly one session (no duplicate generation on S_CONF replay)"
    );
    assert!(
        snap.udp.s_conf_replayed >= 1,
        "expected S_CONF replay counter >= 1, got {:?}",
        snap.udp
    );
    assert!(
        snap.udp.m1_replayed >= 1,
        "expected M1 replay counter >= 1, got {:?}",
        snap.udp
    );

    // Bidirectional data flows cleanly through both fault-recovered sessions.
    let pkt_ab = ipv4_pkt(ip_a, ip_b, 1, 64, 0);
    assert!(alice.send_packet(pkt_ab.clone()));
    let got_b = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed pkt"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got_b, pkt_ab);

    let pkt_ba = ipv4_pkt(ip_b, ip_a, 1, 64, 0);
    assert!(bob.send_packet(pkt_ba.clone()));
    let got_a = tokio::time::timeout(Duration::from_secs(2), alice.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "alice missed pkt"))?
        .ok_or_else(|| io::Error::other("alice closed"))?;
    assert_eq!(got_a, pkt_ba);

    // Probe diagnostic error counters: bogus non-cover datagram + unknown established CID.
    let probe = UdpSocket::bind("127.0.0.1:0").await?;
    let _ = probe.send_to(&[0x00, 0x01, 0x02], udp_addr).await;
    let mut bogus_est = vec![0x43; 32];
    bogus_est[1..9].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_be_bytes());
    let _ = probe.send_to(&bogus_est, udp_addr).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let snap2 = server.snapshot().await?;
    assert!(snap2.udp.rx_peek_rejected >= 1);
    assert!(snap2.udp.rx_unknown_session >= 1);
    assert!(snap2.udp.rx_forwarded_to_fabric >= 2);
    assert!(snap2.udp.tx_datagrams >= 2);
    assert!(snap2.udp.rx_max_datagram_bytes > 0);
    assert!(snap2.udp.tx_max_datagram_bytes > 0);

    alice.close().await;
    bob.close().await;
    let _ = stop_a.send(true);
    let _ = stop_b.send(true);
    let _ = task_a.await;
    let _ = task_b.await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hub_v2_quic_datagram_bbr_swift_fec_live_tuning_cover_switch_meters_and_live_revoke()
-> io::Result<()> {
    let server_noise_secret = Zeroizing::new([0x91u8; 32]);
    let server_noise_pub = LocalSecret::new(server_noise_secret.clone()).public_key();
    let alice_noise = Zeroizing::new([0x92u8; 32]);
    let bob_noise = Zeroizing::new([0x93u8; 32]);
    let charlie_noise = Zeroizing::new([0x94u8; 32]);
    let alice_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let bob_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let charlie_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );

    let cert = rcgen::generate_simple_self_signed(vec!["hub.l2tunnel.internal".into()])
        .map_err(|e| io::Error::other(format!("rcgen: {e}")))?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.signing_key.serialize_der();
    let tuning = hub_quic_transport_tuning();
    let server_quic = QuicServerConfig::from_der(
        std::slice::from_ref(&cert_der),
        &key_der,
        hub_quic_profile(),
        hub_quic_limits(16, Duration::from_secs(5)),
    )
    .map_err(|e| io::Error::other(format!("{e}")))?
    .with_transport_tuning(tuning)
    .map_err(|e| io::Error::other(format!("{e}")))?;
    let client_quic = QuicClientConfig::from_der_roots(
        &[cert_der],
        hub_quic_profile(),
        hub_quic_limits(4, Duration::from_secs(5)),
    )
    .map_err(|e| io::Error::other(format!("{e}")))?
    .with_transport_tuning(tuning)
    .map_err(|e| io::Error::other(format!("{e}")))?;

    let ip_a = Ipv4Addr::new(10, 239, 0, 10);
    let ip_b = Ipv4Addr::new(10, 239, 0, 11);
    let ip_c = Ipv4Addr::new(10, 239, 0, 12);
    let mut registry = PeerRegistry::new(8).map_err(|e| io::Error::other(format!("{e:?}")))?;
    for (id, name, noise, mem, ip) in [
        (1, "alice-udp", &alice_noise, &alice_member, ip_a),
        (2, "bob-quic", &bob_noise, &bob_member, ip_b),
    ] {
        let npub = LocalSecret::new(noise.clone()).public_key();
        let mpub = MemberKey::from_pkcs8(mem)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .public_key();
        let prefix = IpPrefix::v4(ip, 32).map_err(|e| io::Error::other(format!("{e:?}")))?;
        registry
            .insert(PeerRecord {
                id: HubPeerId(id),
                name: name.to_owned(),
                noise_key: NoiseKey(npub.0),
                member_key: mpub,
                l2: None,
                l3: Some(PeerL3Policy {
                    allowed_ips: vec![prefix],
                    assigned_ipv4: Some(ip),
                    assigned_ipv6: None,
                    vrf_id: 0,
                    routing_link_local_allow: false,
                }),
                quotas: PeerQuotas::default(),
            })
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let fabric = HubFabric::new(HubFabricMode::L3SharedTun(
        ClientToClientMode::UserspaceHairpin,
    ))?;
    let server = HubServer::start(
        HubServerConfig {
            mode: HubFabricMode::L3SharedTun(ClientToClientMode::UserspaceHairpin),
            server_noise_secret,
            noise_profile: NoiseProfile::Ik,
            registry,
            peer_psks: BTreeMap::new(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            server_tls: None,
            quic_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            quic_server_config: Some(server_quic),
            max_sessions: 8,
            handshake_timeout: Duration::from_secs(5),
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            transport_policy: HubServerTransportPolicy::default(),
        },
        fabric,
    )
    .await?;
    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("no udp"))?;
    let quic_addr = server
        .quic_addr()
        .ok_or_else(|| io::Error::other("no quic"))?;

    let mut alice = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::QuicLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: alice_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: alice_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;
    let mut bob = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Quic {
            remote: quic_addr,
            config: client_quic.clone(),
            server_name: "hub.l2tunnel.internal".to_owned(),
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: bob_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: bob_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::Quic)),
    })
    .await?;

    let bob_neg = bob
        .negotiated_profile()
        .ok_or_else(|| io::Error::other("missing bob negotiated profile"))?;
    assert!(bob_neg.use_quic_datagram);
    assert_eq!(bob_neg.protection, HubProtectionSuite::OuterTransportOnly);

    // 1. Live UDP cover switch (quic-like -> media-like -> tls-like) without dropping session!
    alice
        .switch_udp_cover(Appearance::MediaLike, Duration::from_secs(2))
        .await?;
    let p1 = ipv4_pkt(ip_a, ip_b, 17, 64, 5555);
    assert!(alice.send_packet(p1.clone()));
    let got1 = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed media-like pkt"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got1, p1);

    alice
        .switch_udp_cover(Appearance::TlsLike, Duration::from_secs(2))
        .await?;
    let p2 = ipv4_pkt(ip_b, ip_a, 17, 64, 5556);
    assert!(bob.send_packet(p2.clone()));
    let got2 = tokio::time::timeout(Duration::from_secs(2), alice.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "alice missed tls-like pkt"))?
        .ok_or_else(|| io::Error::other("alice closed"))?;
    assert_eq!(got2, p2);

    alice
        .switch_udp_cover(Appearance::StunLike, Duration::from_secs(2))
        .await?;
    let p3 = ipv4_pkt(ip_a, ip_b, 17, 64, 5557);
    assert!(alice.send_packet(p3.clone()));
    let got3 = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed stun-like pkt"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got3, p3);
    let p4 = ipv4_pkt(ip_b, ip_a, 17, 64, 5558);
    assert!(bob.send_packet(p4.clone()));
    let got4 = tokio::time::timeout(Duration::from_secs(2), alice.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "alice missed stun-like pkt"))?
        .ok_or_else(|| io::Error::other("alice closed"))?;
    assert_eq!(got4, p4);

    // 2. Live tuning (FEC 1/3 + LZ4 + jumbo 9000 MTU + 200 Mbps rate budget) on QUIC DATAGRAM!
    let tuned = bob
        .live_tune(
            1,
            3,
            HubCompression::Lz4,
            9000,
            1350,
            200_000_000,
            Duration::from_secs(2),
        )
        .await?;
    assert_eq!(tuned.fec_numerator, 1);
    assert_eq!(tuned.fec_denominator, 3);
    assert_eq!(tuned.device_mtu, 9000);
    assert_eq!(tuned.rate_budget_bps, 200_000_000);

    // 3. Remote CSR meters & in-band tunnel ping + upload speed test on QUIC DATAGRAM!
    let remote_m = bob.request_remote_meters(Duration::from_secs(2)).await?;
    assert!(remote_m.wire_rx_packets >= 1);
    let ping = bob.tunnel_ping(4, Duration::from_secs(2)).await?;
    assert_eq!(ping.sent, 4);
    assert_eq!(ping.received, 4);
    assert!(ping.avg_rtt_micros > 0);
    let ul = bob
        .tunnel_speed_test(true, Duration::from_millis(150), Duration::from_secs(3))
        .await?;
    assert!(ul.upload);
    assert!(ul.bytes > 0);
    assert!(ul.bps > 0);

    // 4. Live add_peer_live + revoke_peer_live without restarting HubServer!
    let c_npub = LocalSecret::new(charlie_noise.clone()).public_key();
    let c_mpub = MemberKey::from_pkcs8(&charlie_member)
        .map_err(|e| io::Error::other(format!("{e:?}")))?
        .public_key();
    let c_prefix = IpPrefix::v4(ip_c, 32).map_err(|e| io::Error::other(format!("{e:?}")))?;
    server
        .add_peer_live(
            PeerRecord {
                id: HubPeerId(3),
                name: "charlie-live".to_owned(),
                noise_key: NoiseKey(c_npub.0),
                member_key: c_mpub,
                l2: None,
                l3: Some(PeerL3Policy {
                    allowed_ips: vec![c_prefix],
                    assigned_ipv4: Some(ip_c),
                    assigned_ipv6: None,
                    vrf_id: 0,
                    routing_link_local_allow: false,
                }),
                quotas: PeerQuotas::default(),
            },
            None,
        )
        .await?;
    let charlie = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Quic {
            remote: quic_addr,
            config: client_quic.clone(),
            server_name: "hub.l2tunnel.internal".to_owned(),
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: charlie_noise.clone(),
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: charlie_member.clone(),
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::Quic)),
    })
    .await?;
    assert_eq!(charlie.assigned_debug_info().peer_name, "charlie-live");

    // Revoke Charlie live -> kicked AND subsequent reconnect must be rejected!
    assert!(server.revoke_peer_live(HubPeerId(3)).await?);
    charlie.close().await;
    let reconnect = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Quic {
            remote: quic_addr,
            config: client_quic,
            server_name: "hub.l2tunnel.internal".to_owned(),
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: charlie_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: charlie_member,
        handshake_timeout: Duration::from_secs(2),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::Quic)),
    })
    .await;
    assert!(reconnect.is_err(), "revoked peer must be denied reconnect");

    let snap = server.snapshot().await?;
    assert!(snap.peer_metrics.contains_key(&HubPeerId(1)));
    assert!(snap.peer_metrics.contains_key(&HubPeerId(2)));

    alice.close().await;
    bob.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hub_openvpn_like_mixed_udp_and_fake_tcp_packet_phase() -> io::Result<()> {
    let server_noise_secret = Zeroizing::new(random_bytes::<32>()?);
    let server_noise_pub = LocalSecret::new(server_noise_secret.clone()).public_key();
    let alice_noise = Zeroizing::new(random_bytes::<32>()?);
    let bob_noise = Zeroizing::new(random_bytes::<32>()?);
    let alice_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let bob_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );

    let ip_a = Ipv4Addr::new(10, 77, 0, 2);
    let ip_b = Ipv4Addr::new(10, 77, 0, 3);
    let mut registry = PeerRegistry::new(8).map_err(|e| io::Error::other(format!("{e:?}")))?;
    for (id, name, nsec, mpkcs, ip) in [
        (1u32, "ovpn-alice", &alice_noise, &alice_member, ip_a),
        (2u32, "udp-bob", &bob_noise, &bob_member, ip_b),
    ] {
        let npub = LocalSecret::new(nsec.clone()).public_key();
        let mpub = MemberKey::from_pkcs8(mpkcs)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .public_key();
        let prefix = IpPrefix::v4(ip, 32).map_err(|e| io::Error::other(format!("{e:?}")))?;
        registry
            .insert(PeerRecord {
                id: HubPeerId(id),
                name: name.to_owned(),
                noise_key: NoiseKey(npub.0),
                member_key: mpub,
                l2: None,
                l3: Some(PeerL3Policy {
                    allowed_ips: vec![prefix],
                    assigned_ipv4: Some(ip),
                    assigned_ipv6: None,
                    vrf_id: 0,
                    routing_link_local_allow: false,
                }),
                quotas: PeerQuotas::default(),
            })
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let fabric = HubFabric::new(HubFabricMode::L3SharedTun(
        ClientToClientMode::UserspaceHairpin,
    ))?;
    let server = HubServer::start(
        HubServerConfig {
            mode: HubFabricMode::L3SharedTun(ClientToClientMode::UserspaceHairpin),
            server_noise_secret,
            noise_profile: NoiseProfile::Ik,
            registry,
            peer_psks: BTreeMap::new(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            server_tls: None,
            quic_bind: None,
            quic_server_config: None,
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            max_sessions: 8,
            handshake_timeout: Duration::from_secs(5),
            transport_policy: HubServerTransportPolicy::default(),
        },
        fabric,
    )
    .await?;
    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("no udp"))?;

    // Alice connects via OpenVPN-like UDP; Bob connects via quic-like UDP on the EXACT SAME port!
    let mut alice = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::OpenVpnLike { remote: udp_addr },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: alice_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: alice_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::OpenVpnLike)),
    })
    .await?;
    let mut bob = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::Udp {
            remote: udp_addr,
            appearance: Appearance::QuicLike,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: bob_noise,
        server_noise_public: server_noise_pub,
        psk: None,
        member_pkcs8: bob_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::QuicLike)),
    })
    .await?;

    let p1 = ipv4_pkt(ip_a, ip_b, 17, 64, 7777);
    assert!(alice.send_packet(p1.clone()));
    let got1 = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed ovpn pkt"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got1, p1);

    // Roam OpenVPN-like client to a new local UDP port (NAT rebind) and verify instant continuity!
    alice
        .roam_udp_socket("127.0.0.1:0".parse().map_err(io::Error::other)?)
        .await?;
    let p2 = ipv4_pkt(ip_a, ip_b, 17, 64, 7778);
    assert!(alice.send_packet(p2.clone()));
    let got2 = tokio::time::timeout(Duration::from_secs(2), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed roamed ovpn pkt"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got2, p2);

    let p3 = ipv4_pkt(ip_b, ip_a, 17, 64, 7779);
    assert!(bob.send_packet(p3.clone()));
    let got3 = tokio::time::timeout(Duration::from_secs(2), alice.recv_packet())
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "alice missed return pkt after roam",
            )
        })?
        .ok_or_else(|| io::Error::other("alice closed"))?;
    assert_eq!(got3, p3);

    // In-band tunnel ping over OpenVPN-like P_DATA_V2!
    let ping = alice.tunnel_ping(3, Duration::from_secs(2)).await?;
    assert_eq!(ping.sent, 3);
    assert_eq!(ping.received, 3);

    alice.close().await;
    bob.close().await;
    server.shutdown().await;

    // 2. Fake TCP (`raw-packet`) packet-phase loopback with `tls-like` cover + Swift FEC!
    let binding = l2tunnel_security::SessionBinding {
        session: l2tunnel_security::SessionId([0x44; 16]),
        transcript: [0x33; 32],
    };
    let mut root_a = l2tunnel_security::SessionRoot::from_split_keys(
        Zeroizing::new([0x5a; 32]),
        Zeroizing::new([0xa5; 32]),
        binding,
        l2tunnel_security::Role::Initiator,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut root_b = l2tunnel_security::SessionRoot::from_split_keys(
        Zeroizing::new([0x5a; 32]),
        Zeroizing::new([0xa5; 32]),
        binding,
        l2tunnel_security::Role::Responder,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let neg = HubNegotiatedProfile::negotiate(
        Some(&HubClientOffer::for_carrier(ActiveCarrier::RawPacket)),
        &HubServerTransportPolicy::default(),
        0,
        ActiveCarrier::RawPacket,
        None,
    );
    let crypto_a = HubDataCrypto::from_root(&mut root_a, HubProtectionSuite::ChaCha20Poly1305)?;
    let crypto_b = HubDataCrypto::from_root(&mut root_b, HubProtectionSuite::ChaCha20Poly1305)?;
    let pipe_a = HubSessionPipeline::new(PacketLayer::Ip, neg, 0)?;
    let pipe_b = HubSessionPipeline::new(PacketLayer::Ip, neg, 0)?;

    let (vport_a, mut handle_a) = virtual_port_pair(PacketLayer::Ip, 64)?;
    let (vport_b, mut handle_b) = virtual_port_pair(PacketLayer::Ip, 64)?;
    let (wire_ab_tx, wire_ab_rx) = mpsc::channel::<Vec<u8>>(128);
    let (wire_ba_tx, wire_ba_rx) = mpsc::channel::<Vec<u8>>(128);
    let (sd_tx, sd_rx) = watch::channel(false);
    let addr_a: std::net::SocketAddrV4 = "10.0.0.1:41234".parse().map_err(io::Error::other)?;
    let addr_b: std::net::SocketAddrV4 = "10.0.0.2:443".parse().map_err(io::Error::other)?;
    let to_a = vport_a.to_fabric_sender();
    let to_b = vport_b.to_fabric_sender();

    let ta = tokio::spawn(session_runner::run_fake_tcp_packet_session(
        addr_a,
        addr_b,
        1000,
        2000,
        true,
        pipe_a,
        crypto_a,
        vport_a,
        wire_ba_rx,
        move |pkt| {
            let _ = wire_ab_tx.try_send(pkt.to_vec());
            Ok(())
        },
        move |pkt| {
            let _ = to_a.try_send(pkt);
        },
        SharedPeerTelemetry::new(neg),
        None,
        sd_rx.clone(),
        None,
        None,
    ));
    let tb = tokio::spawn(session_runner::run_fake_tcp_packet_session(
        addr_b,
        addr_a,
        2000,
        1000,
        true,
        pipe_b,
        crypto_b,
        vport_b,
        wire_ab_rx,
        move |pkt| {
            let _ = wire_ba_tx.try_send(pkt.to_vec());
            Ok(())
        },
        move |pkt| {
            let _ = to_b.try_send(pkt);
        },
        SharedPeerTelemetry::new(neg),
        None,
        sd_rx,
        None,
        None,
    ));

    let fake_pkt = ipv4_pkt(ip_a, ip_b, 6, 64, 8080);
    assert!(handle_a.try_send_to_client(fake_pkt.clone()));
    let got_fake = tokio::time::timeout(Duration::from_secs(2), handle_b.recv_from_client())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fake tcp peer b missed pkt"))?
        .ok_or_else(|| io::Error::other("fake tcp peer b closed"))?;
    assert_eq!(got_fake, fake_pkt);

    let fake_reply = ipv4_pkt(ip_b, ip_a, 6, 64, 8081);
    assert!(handle_b.try_send_to_client(fake_reply.clone()));
    let got_reply = tokio::time::timeout(Duration::from_secs(2), handle_a.recv_from_client())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fake tcp peer a missed reply"))?
        .ok_or_else(|| io::Error::other("fake tcp peer a closed"))?;
    assert_eq!(got_reply, fake_reply);

    let _ = sd_tx.send(true);
    let _ = ta.await;
    let _ = tb.await;
    Ok(())
}

#[tokio::test]
async fn hub_udp_blocks_cross_ip_replay_stale_m1_timestamp_and_honors_capsule_off() -> io::Result<()>
{
    // 1. Verify SeenM1Cache rejects stale (>120 s), duplicate, and missing-when-required timestamps.
    let mut cache = SeenM1Cache::default();
    let now_ts: u64 = 1_750_000_500;
    let mut fresh_offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
    fresh_offer.timestamp_secs = now_ts;
    fresh_offer.handshake_salt = [7; 8];
    let encoded_v2 = fresh_offer
        .encode_v2()
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let decoded_v2 =
        HubClientOffer::decode(&encoded_v2).map_err(|e| io::Error::other(format!("{e:?}")))?;
    assert_eq!(decoded_v2, fresh_offer);

    let pid = HubPeerId(1);
    let d1 = [0x11; 32];
    assert!(cache.check_and_record(pid, Some(&fresh_offer), d1, 120, true, now_ts));
    // Exact replay within skew window rejected.
    assert!(!cache.check_and_record(pid, Some(&fresh_offer), d1, 120, true, now_ts + 31));
    // Stale (>120 s) and long-delayed (570 h) replays are rejected even with a fresh cache.
    let mut stale_offer = fresh_offer;
    stale_offer.timestamp_secs = now_ts - 121;
    assert!(!cache.check_and_record(pid, Some(&stale_offer), [0x22; 32], 120, true, now_ts));
    assert!(!SeenM1Cache::default().check_and_record(
        pid,
        Some(&fresh_offer),
        d1,
        120,
        true,
        now_ts + 570 * 3600,
    ));
    // Untimestamped v1 offer rejected when require_timestamp == true, accepted when false.
    let legacy_offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
    assert!(!cache.check_and_record(pid, Some(&legacy_offer), [0x33; 32], 120, true, now_ts));
    assert!(cache.check_and_record(pid, Some(&legacy_offer), [0x33; 32], 120, false, now_ts));

    // 2. Verify TcpRawCapsuleMode::Off clears TCP_RAW_CAPSULE even when client offers it.
    let off_policy = HubServerTransportPolicy {
        tcp_raw_capsule: TcpRawCapsuleMode::Off,
        ..Default::default()
    };
    let tcp_offer = HubClientOffer::for_carrier(ActiveCarrier::TcpTls);
    let neg = HubNegotiatedProfile::negotiate(
        Some(&tcp_offer),
        &off_policy,
        0,
        ActiveCarrier::TcpTls,
        None,
    )
    .ok_or_else(|| io::Error::other("expected negotiated TCP profile"))?;
    assert_eq!(
        neg.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE,
        0
    );
    assert_eq!(neg.mode, l2tunnel_hub::HubDataPlaneMode::Direct);

    // 3. Live HubServer UDP cross-IP replay test: a second UDP endpoint replaying a captured M1
    // must receive zero M2 bytes.
    let server_secret = Zeroizing::new([0x31u8; 32]);
    let server_pub = LocalSecret::new(server_secret.clone()).public_key();
    let client_secret = Zeroizing::new([0x32u8; 32]);
    let client_pub = LocalSecret::new(client_secret.clone()).public_key();
    let member_pkcs8 = Zeroizing::new(
        l2tunnel_auth::MemberKey::generate_pkcs8()
            .map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let id_key =
        IdentityKey::from_pkcs8(&member_pkcs8).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut reg = PeerRegistry::new(16).map_err(|e| io::Error::other(format!("{e:?}")))?;
    reg.insert(PeerRecord {
        id: HubPeerId(1),
        name: "replay-peer".to_string(),
        noise_key: NoiseKey(client_pub.0),
        member_key: id_key.public_key(),
        l2: None,
        l3: Some(PeerL3Policy {
            vrf_id: 0,
            assigned_ipv4: Some(Ipv4Addr::new(10, 88, 0, 2)),
            assigned_ipv6: None,
            allowed_ips: vec![
                IpPrefix::v4(Ipv4Addr::new(10, 88, 0, 2), 32)
                    .map_err(|e| io::Error::other(format!("{e:?}")))?,
            ],
            routing_link_local_allow: false,
        }),
        quotas: PeerQuotas::default(),
    })
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let policy = HubServerTransportPolicy {
        require_m1_timestamp: true,
        udp_replay_window_secs: 120,
        ..Default::default()
    };
    let mode = HubFabricMode::L3SharedTun(ClientToClientMode::Disabled);
    let mut fabric = HubFabric::new(mode)?;
    let (host_dev, _, _) = MockDevice::new(PacketLayer::Ip);
    fabric.attach_host_tun(0, Box::new(host_dev))?;
    let server = HubServer::start(
        HubServerConfig {
            mode,
            server_noise_secret: server_secret,
            noise_profile: NoiseProfile::Ik,
            registry: reg,
            peer_psks: BTreeMap::new(),
            udp_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            tcp_bind: None,
            server_tls: None,
            quic_bind: None,
            quic_server_config: None,
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            max_sessions: 16,
            handshake_timeout: Duration::from_secs(5),
            transport_policy: policy,
        },
        fabric,
    )
    .await?;
    let udp_addr = server
        .udp_addr()
        .ok_or_else(|| io::Error::other("missing udp_addr"))?;

    // Build a valid timestamped M1 datagram and send from client socket A.
    let session_id = SessionId([0x77; 16]);
    let client_cid = 0x1122_3344_5566_7788u64;
    let client_ssrc = 0x1234_5678u32;
    let transcript = member_transcript(session_id, client_pub, server_pub);
    let sig = id_key
        .sign(&transcript)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut offer = HubClientOffer::for_carrier(ActiveCarrier::QuicLike);
    offer.timestamp_secs = unix_now_secs();
    offer.handshake_salt = [0x99; 8];
    let mut init_payload = Vec::with_capacity(96 + HUB_CLIENT_OFFER_V2_BYTES);
    init_payload.extend_from_slice(&id_key.public_key().0);
    init_payload.extend_from_slice(&sig);
    init_payload.extend_from_slice(
        &offer
            .encode_v2()
            .map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let mut rng = RingEntropy(SystemRandom::new());
    let mut initiator = HubInitiator::new(
        HubConfig {
            profile: NoiseProfile::Ik,
            binding: HubBinding {
                session: session_id,
                configuration: [0x42; 32],
                carrier: [Appearance::QuicLike as u8; 32],
                outer: [0x24; 32],
            },
            deadline: Time(10_000_000),
        },
        LocalSecret::new(client_secret),
        server_pub,
        None,
        Time(100),
        &mut rng,
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    initiator
        .set_initiation_payload(&init_payload)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut m1_buf = [0u8; MAX_INITIATION_BYTES];
    let f1 = initiator
        .write_initiation(Time(110), &mut m1_buf)
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    let mut m1_body = Vec::with_capacity(21 + 12 + f1.bytes);
    m1_body.extend_from_slice(&HUB_UDP_HANDSHAKE_MAGIC);
    m1_body.push(HUB_MSG_M1);
    m1_body.extend_from_slice(&session_id.0);
    m1_body.extend_from_slice(&client_cid.to_be_bytes());
    m1_body.extend_from_slice(&client_ssrc.to_be_bytes());
    m1_body.extend_from_slice(&m1_buf[..f1.bytes]);
    let cover = cover_for_session(Appearance::QuicLike, client_cid, 0, client_ssrc, 0)?;
    let mut m1_wire = vec![0u8; 2048];
    let n1 = cover
        .encode(
            PacketMeta {
                phase: CoverPhase::Handshake,
                packet_number: CoverPacketNumber(1),
                media_timestamp: MediaTimestamp(1),
            },
            &m1_body,
            &mut m1_wire,
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    m1_wire.truncate(n1);

    let sock_a = UdpSocket::bind("127.0.0.1:0").await?;
    let sock_prober = UdpSocket::bind("127.0.0.1:0").await?;
    let _ = sock_a.send_to(&m1_wire, udp_addr).await?;
    let mut rx = [0u8; 2048];
    let (m2_len, _) = tokio::time::timeout(Duration::from_secs(2), sock_a.recv_from(&mut rx))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "expected M2 on sock_a"))??;
    assert!(m2_len > 0);

    // Replaying exact M1 from a different UDP endpoint (active prober) MUST receive zero reply.
    let _ = sock_prober.send_to(&m1_wire, udp_addr).await?;
    let probe_res =
        tokio::time::timeout(Duration::from_millis(250), sock_prober.recv_from(&mut rx)).await;
    assert!(
        probe_res.is_err(),
        "cross-IP M1 replay must not elicit cached M2"
    );

    // Same-endpoint retry from sock_a still receives cached M2 idempotently.
    let _ = sock_a.send_to(&m1_wire, udp_addr).await?;
    let (m2_retry, _) = tokio::time::timeout(Duration::from_secs(2), sock_a.recv_from(&mut rx))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "expected idempotent M2 retry"))??;
    assert_eq!(m2_retry, m2_len);

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hub_udp_obfs_masks_wire_drops_active_probes_and_forwards_packets() -> io::Result<()> {
    let server_secret = Zeroizing::new([0x41u8; 32]);
    let server_pub = LocalSecret::new(server_secret.clone()).public_key();
    let client_a_secret = Zeroizing::new([0x42u8; 32]);
    let client_a_pub = LocalSecret::new(client_a_secret.clone()).public_key();
    let client_b_secret = Zeroizing::new([0x43u8; 32]);
    let client_b_pub = LocalSecret::new(client_b_secret.clone()).public_key();
    let member_a_pkcs8 = Zeroizing::new(
        l2tunnel_auth::MemberKey::generate_pkcs8()
            .map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let member_b_pkcs8 = Zeroizing::new(
        l2tunnel_auth::MemberKey::generate_pkcs8()
            .map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let id_a =
        IdentityKey::from_pkcs8(&member_a_pkcs8).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let id_b =
        IdentityKey::from_pkcs8(&member_b_pkcs8).map_err(|e| io::Error::other(format!("{e:?}")))?;

    let mut reg = PeerRegistry::new(16).map_err(|e| io::Error::other(format!("{e:?}")))?;
    reg.insert(PeerRecord {
        id: HubPeerId(1),
        name: "obfs-a".to_string(),
        noise_key: NoiseKey(client_a_pub.0),
        member_key: id_a.public_key(),
        l2: None,
        l3: Some(PeerL3Policy {
            vrf_id: 0,
            assigned_ipv4: Some(Ipv4Addr::new(10, 99, 0, 2)),
            assigned_ipv6: None,
            allowed_ips: vec![
                IpPrefix::v4(Ipv4Addr::new(10, 99, 0, 2), 32)
                    .map_err(|e| io::Error::other(format!("{e:?}")))?,
            ],
            routing_link_local_allow: false,
        }),
        quotas: PeerQuotas::default(),
    })
    .map_err(|e| io::Error::other(format!("{e:?}")))?;
    reg.insert(PeerRecord {
        id: HubPeerId(2),
        name: "obfs-b".to_string(),
        noise_key: NoiseKey(client_b_pub.0),
        member_key: id_b.public_key(),
        l2: None,
        l3: Some(PeerL3Policy {
            vrf_id: 0,
            assigned_ipv4: Some(Ipv4Addr::new(10, 99, 0, 3)),
            assigned_ipv6: None,
            allowed_ips: vec![
                IpPrefix::v4(Ipv4Addr::new(10, 99, 0, 3), 32)
                    .map_err(|e| io::Error::other(format!("{e:?}")))?,
            ],
            routing_link_local_allow: false,
        }),
        quotas: PeerQuotas::default(),
    })
    .map_err(|e| io::Error::other(format!("{e:?}")))?;

    let obfs_key = Zeroizing::new([0x7Au8; 32]);
    let mode = HubFabricMode::L3SharedTun(ClientToClientMode::UserspaceHairpin);
    let mut fabric = HubFabric::new(mode)?;
    let (host_dev, _, _) = MockDevice::new(PacketLayer::Ip);
    fabric.attach_host_tun(0, Box::new(host_dev))?;
    let policy = HubServerTransportPolicy {
        require_m1_timestamp: true,
        ..Default::default()
    };
    let server = HubServer::start(
        HubServerConfig {
            mode,
            server_noise_secret: server_secret,
            noise_profile: NoiseProfile::Ik,
            registry: reg,
            peer_psks: BTreeMap::new(),
            udp_bind: None,
            tcp_bind: None,
            server_tls: None,
            quic_bind: None,
            quic_server_config: None,
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            udp_obfs_key: Some(obfs_key.clone()),
            https_bind: None,
            https_server_tls: None,
            https_authority: String::new(),
            https_path: String::new(),
            max_sessions: 16,
            handshake_timeout: Duration::from_secs(5),
            transport_policy: policy,
        },
        fabric,
    )
    .await?;
    let obfs_addr = server
        .udp_obfs_addr()
        .ok_or_else(|| io::Error::other("missing udp_obfs_addr"))?;

    // 1. Active probing: random 16/64/256 B packets, cleartext L2H2, and fake QUIC Initial
    // MUST receive zero bytes from the udp-obfs listener.
    let prober = UdpSocket::bind("127.0.0.1:0").await?;
    let mut rx = [0u8; 2048];
    for probe in [
        vec![0x5Au8; 16],
        vec![0xA5u8; 64],
        vec![0x33u8; 256],
        b"L2H2\x010123456789abcdef".to_vec(),
        vec![0xC0, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8],
    ] {
        let _ = prober.send_to(&probe, obfs_addr).await?;
        let got = tokio::time::timeout(Duration::from_millis(80), prober.recv_from(&mut rx)).await;
        assert!(got.is_err(), "udp-obfs must silently drop active probe");
    }

    // 2. Capture wire datagrams via an in-memory UDP relay for client A.
    let relay_front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let relay_back = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let relay_addr = relay_front.local_addr()?;
    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let client_addr_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let (relay_stop_tx, mut relay_stop_rx) = watch::channel(false);
    let cap_clone = Arc::clone(&captured);
    let slot_clone = Arc::clone(&client_addr_slot);
    let rf = Arc::clone(&relay_front);
    let rb = Arc::clone(&relay_back);
    let relay_task = tokio::spawn(async move {
        let mut fbuf = vec![0u8; 4096];
        let mut bbuf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = relay_stop_rx.changed() => {
                    if *relay_stop_rx.borrow() {
                        break;
                    }
                }
                res = rf.recv_from(&mut fbuf) => {
                    if let Ok((n, src)) = res {
                        if let Ok(mut g) = slot_clone.lock() {
                            *g = Some(src);
                        }
                        if let Ok(mut c) = cap_clone.lock() {
                            c.push(fbuf[..n].to_vec());
                        }
                        let _ = rb.send_to(&fbuf[..n], obfs_addr).await;
                    }
                }
                res = rb.recv_from(&mut bbuf) => {
                    if let Ok((n, _)) = res {
                        if let Ok(mut c) = cap_clone.lock() {
                            c.push(bbuf[..n].to_vec());
                        }
                        let dst = slot_clone.lock().ok().and_then(|g| *g);
                        if let Some(dst) = dst {
                            let _ = rf.send_to(&bbuf[..n], dst).await;
                        }
                    }
                }
            }
        }
    });

    // 3. Connect two udp-obfs peers (peer A through relay, peer B direct) and forward IPv4 packets.
    let mut client_a = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::UdpObfs {
            remote: relay_addr,
            key: obfs_key.clone(),
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: client_a_secret,
        server_noise_public: server_pub,
        psk: None,
        member_pkcs8: member_a_pkcs8,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::UdpObfs)),
    })
    .await?;
    let mut client_b = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::UdpObfs {
            remote: obfs_addr,
            key: obfs_key,
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: client_b_secret,
        server_noise_public: server_pub,
        psk: None,
        member_pkcs8: member_b_pkcs8,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::UdpObfs)),
    })
    .await?;

    let pkt_ab = ipv4_pkt(
        Ipv4Addr::new(10, 99, 0, 2),
        Ipv4Addr::new(10, 99, 0, 3),
        17,
        64,
        5555,
    );
    let pkt_ba = ipv4_pkt(
        Ipv4Addr::new(10, 99, 0, 3),
        Ipv4Addr::new(10, 99, 0, 2),
        17,
        64,
        5556,
    );
    assert!(client_a.send_packet(pkt_ab.clone()));
    let got_b = tokio::time::timeout(Duration::from_secs(3), client_b.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer B missed udp-obfs packet"))?
        .ok_or_else(|| io::Error::other("peer B closed"))?;
    assert_eq!(got_b, pkt_ab);

    assert!(client_b.send_packet(pkt_ba.clone()));
    let got_a = tokio::time::timeout(Duration::from_secs(3), client_a.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer A missed udp-obfs packet"))?
        .ok_or_else(|| io::Error::other("peer A closed"))?;
    assert_eq!(got_a, pkt_ba);

    // 4. Inspect captured wire packets: zero cleartext L2H2, unique 8-byte salts, and replaying
    // captured M1 from an active-prober socket elicits zero reply.
    let pkts = captured
        .lock()
        .map_err(|_| io::Error::other("capture lock poisoned"))?
        .clone();
    assert!(pkts.len() >= 6, "expected handshake + data wire datagrams");
    let mut salts = std::collections::HashSet::new();
    for p in &pkts {
        assert!(p.len() >= 10);
        assert!(
            !p.windows(4).any(|w| w == b"L2H2"),
            "cleartext L2H2 leaked on udp-obfs wire!"
        );
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&p[..8]);
        assert!(salts.insert(salt), "duplicate udp-obfs salt on wire!");
    }
    let _ = prober.send_to(&pkts[0], obfs_addr).await?;
    let replay_res =
        tokio::time::timeout(Duration::from_millis(150), prober.recv_from(&mut rx)).await;
    assert!(
        replay_res.is_err(),
        "replaying captured udp-obfs M1 from another socket must receive zero reply"
    );

    let _ = relay_stop_tx.send(true);
    let _ = relay_task.await;
    client_a.close().await;
    client_b.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hub_https_h2_forwards_packets_fragments_client_hello_and_serves_decoy() -> io::Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["hub.l2tunnel.internal".to_owned()])
        .map_err(io::Error::other)?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.signing_key.serialize_der();
    let mut pin_bytes = [0u8; 32];
    pin_bytes.copy_from_slice(digest(&SHA256, &cert_der).as_ref());

    let https_server_tls =
        l2tunnel_https::ServerTls::from_der(std::slice::from_ref(&cert_der), &key_der)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .with_window_size(1024 * 1024)?
            .with_decoy(l2tunnel_https::DecoyPolicy::Static {
                status: 404,
                content_type: "text/plain; charset=utf-8".to_owned(),
                body: b"hub decoy not found\n".to_vec(),
            })?;
    let https_client_tls = l2tunnel_https::ClientTls::from_der_roots_with_policy(
        std::slice::from_ref(&cert_der),
        ClientSni::named("allowed.example").map_err(|e| io::Error::other(format!("{e:?}")))?,
        Some(ServerIdentity(pin_bytes)),
        true, // exercise ClientHello SNI fragmentation on the wire
    )
    .map_err(|e| io::Error::other(format!("{e:?}")))?
    .with_window_size(1024 * 1024)?;

    let server_secret = Zeroizing::new([0x51u8; 32]);
    let server_pub = LocalSecret::new(server_secret.clone()).public_key();
    let alice_secret = Zeroizing::new([0x52u8; 32]);
    let alice_pub = LocalSecret::new(alice_secret.clone()).public_key();
    let bob_secret = Zeroizing::new([0x53u8; 32]);
    let bob_pub = LocalSecret::new(bob_secret.clone()).public_key();
    let alice_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let bob_member = Zeroizing::new(
        MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    let alice_id =
        IdentityKey::from_pkcs8(&alice_member).map_err(|e| io::Error::other(format!("{e:?}")))?;
    let bob_id =
        IdentityKey::from_pkcs8(&bob_member).map_err(|e| io::Error::other(format!("{e:?}")))?;

    let ip_a = Ipv4Addr::new(10, 108, 0, 2);
    let ip_b = Ipv4Addr::new(10, 108, 0, 3);
    let mut reg = PeerRegistry::new(16).map_err(|e| io::Error::other(format!("{e:?}")))?;
    for (id, name, npub, mpub, ip) in [
        (1u32, "https-alice", alice_pub, alice_id.public_key(), ip_a),
        (2u32, "https-bob", bob_pub, bob_id.public_key(), ip_b),
    ] {
        reg.insert(PeerRecord {
            id: HubPeerId(id),
            name: name.to_owned(),
            noise_key: NoiseKey(npub.0),
            member_key: mpub,
            l2: None,
            l3: Some(PeerL3Policy {
                vrf_id: 0,
                assigned_ipv4: Some(ip),
                assigned_ipv6: None,
                allowed_ips: vec![
                    IpPrefix::v4(ip, 32).map_err(|e| io::Error::other(format!("{e:?}")))?,
                ],
                routing_link_local_allow: false,
            }),
            quotas: PeerQuotas::default(),
        })
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    }

    let mode = HubFabricMode::L3SharedTun(ClientToClientMode::UserspaceHairpin);
    let mut fabric = HubFabric::new(mode)?;
    let (host_dev, _, _) = MockDevice::new(PacketLayer::Ip);
    fabric.attach_host_tun(0, Box::new(host_dev))?;
    let server = HubServer::start(
        HubServerConfig {
            mode,
            server_noise_secret: server_secret,
            noise_profile: NoiseProfile::Ik,
            registry: reg,
            peer_psks: BTreeMap::new(),
            udp_bind: None,
            tcp_bind: None,
            server_tls: None,
            quic_bind: None,
            quic_server_config: None,
            raw_bind: None,
            raw_mark: DEFAULT_HUB_RAW_MARK,
            raw_tls_like_cover: false,
            udp_obfs_bind: None,
            udp_obfs_key: None,
            https_bind: Some("127.0.0.1:0".parse().map_err(io::Error::other)?),
            https_server_tls: Some(https_server_tls),
            https_authority: "allowed.example".to_owned(),
            https_path: "/api/v1/stream".to_owned(),
            max_sessions: 16,
            handshake_timeout: Duration::from_secs(5),
            transport_policy: HubServerTransportPolicy::default(),
        },
        fabric,
    )
    .await?;
    let https_addr = server
        .https_addr()
        .ok_or_else(|| io::Error::other("missing https_addr"))?;

    // 1. Unauthenticated HTTP/2 prober receives genuine 404 decoy response.
    let h2_probe_tcp = TcpStream::connect(https_addr).await?;
    let probe_name = l2tunnel_https::ServerName::try_from("hub.l2tunnel.internal".to_owned())
        .map_err(|_| io::Error::other("invalid server name"))?;
    let (status, decoy_bytes) = l2tunnel_https::probe_http2_get(
        h2_probe_tcp,
        &https_client_tls,
        probe_name,
        "allowed.example",
        "/",
        tokio::time::Instant::now() + Duration::from_secs(3),
    )
    .await?;
    assert_eq!(status, 404);
    assert_eq!(decoy_bytes, b"hub decoy not found\n");

    // 2. Two authenticated HTTPS/H2 clients connect with fragmented ClientHello and exchange IPv4 packets.
    let mut alice = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::HttpsH2 {
            remote: https_addr,
            tls: https_client_tls.clone(),
            server_name: "hub.l2tunnel.internal".to_owned(),
            authority: "allowed.example".to_owned(),
            path: "/api/v1/stream".to_owned(),
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: alice_secret,
        server_noise_public: server_pub,
        psk: None,
        member_pkcs8: alice_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::HttpsH2)),
    })
    .await?;
    let mut bob = HubClient::connect(HubClientConfig {
        layer: PacketLayer::Ip,
        carrier: HubClientCarrier::HttpsH2 {
            remote: https_addr,
            tls: https_client_tls,
            server_name: "hub.l2tunnel.internal".to_owned(),
            authority: "allowed.example".to_owned(),
            path: "/api/v1/stream".to_owned(),
        },
        noise_profile: NoiseProfile::Ik,
        client_noise_secret: bob_secret,
        server_noise_public: server_pub,
        psk: None,
        member_pkcs8: bob_member,
        handshake_timeout: Duration::from_secs(5),
        transport_offer: Some(HubClientOffer::for_carrier(ActiveCarrier::HttpsH2)),
    })
    .await?;

    let alice_neg = alice
        .negotiated_profile()
        .ok_or_else(|| io::Error::other("missing alice https negotiated profile"))?;
    assert_eq!(alice_neg.protection, HubProtectionSuite::OuterTransportOnly);
    assert_eq!(
        alice_neg.capabilities & l2tunnel_hub::capabilities::TCP_RAW_CAPSULE,
        0,
        "HTTPS/H2 must never negotiate TCP_RAW_CAPSULE"
    );

    let pkt_ab = ipv4_pkt(ip_a, ip_b, 17, 64, 9001);
    let pkt_ba = ipv4_pkt(ip_b, ip_a, 17, 64, 9002);
    assert!(alice.send_packet(pkt_ab.clone()));
    let got_b = tokio::time::timeout(Duration::from_secs(3), bob.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bob missed https packet"))?
        .ok_or_else(|| io::Error::other("bob closed"))?;
    assert_eq!(got_b, pkt_ab);

    assert!(bob.send_packet(pkt_ba.clone()));
    let got_a = tokio::time::timeout(Duration::from_secs(3), alice.recv_packet())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "alice missed https packet"))?
        .ok_or_else(|| io::Error::other("alice closed"))?;
    assert_eq!(got_a, pkt_ba);

    alice.close().await;
    bob.close().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn hub_stream_session_delivers_inbound_while_outbound_writer_blocks() -> io::Result<()> {
    use crate::hub::SharedPeerTelemetry;
    use crate::hub::session_pipeline::{HubDataCrypto, HubSessionPipeline, TAG_DIRECT_RAW};
    use crate::hub::session_runner::{run_stream_session, stage_stream_frame};
    use crate::hub::virtual_port::virtual_port_pair;
    use l2tunnel_device::PacketLayer;
    use l2tunnel_hub::{
        ActiveCarrier, HubClientOffer, HubDataPlaneMode, HubNegotiatedProfile,
        HubServerTransportPolicy,
    };
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncWrite, AsyncWriteExt};

    struct BlockingWriter;
    impl AsyncWrite for BlockingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let offer = HubClientOffer::for_carrier(ActiveCarrier::HttpsH2);
    let policy = HubServerTransportPolicy::default();
    let neg =
        HubNegotiatedProfile::negotiate(Some(&offer), &policy, 0, ActiveCarrier::HttpsH2, None)
            .ok_or_else(|| io::Error::other("negotiate failed"))?;
    assert_eq!(neg.mode, HubDataPlaneMode::Direct);

    let pipeline = HubSessionPipeline::new(PacketLayer::Ethernet, Some(neg), 0)?;
    let (vport, fabric_handle) = virtual_port_pair(PacketLayer::Ethernet, 128)?;
    let (mut peer_tx, session_rx) = tokio::io::duplex(64 * 1024);
    let (delivered_tx, mut delivered_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let telemetry = SharedPeerTelemetry::new(Some(neg));

    let runner = tokio::spawn(run_stream_session(
        session_rx,
        BlockingWriter,
        pipeline,
        HubDataCrypto::OuterTransportOnly,
        vport,
        move |pkt| {
            let _ = delivered_tx.try_send(pkt);
        },
        telemetry,
        None,
        shutdown_rx,
        None,
    ));

    // Saturate outbound fabric queue against the permanently stalled writer.
    for i in 0u16..200 {
        let mut frame = vec![0xaa; 1000];
        frame[..2].copy_from_slice(&i.to_be_bytes());
        let _ = fabric_handle.try_send_to_client(frame);
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Inbound frames must still be read and delivered immediately without writer blocking.
    let mut staged = Vec::new();
    let payload = b"reverse-packet-while-writer-stalled";
    let mut direct_frame = Vec::with_capacity(1 + payload.len());
    direct_frame.push(TAG_DIRECT_RAW);
    direct_frame.extend_from_slice(payload);
    stage_stream_frame(&mut staged, &direct_frame)?;
    peer_tx.write_all(&staged).await?;
    peer_tx.flush().await?;

    let got = tokio::time::timeout(Duration::from_secs(2), delivered_rx.recv())
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "inbound stalled behind blocked writer",
            )
        })?
        .ok_or_else(|| io::Error::other("delivered channel closed"))?;
    assert_eq!(&got[..], payload);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), runner).await;
    Ok(())
}

#[test]
fn hub_raw_packet_bootstrap_advertises_nonzero_window_scale() -> io::Result<()> {
    let cfg = l2tunnel_raw_tcp::Config {
        local: "192.0.2.2:41234".parse().map_err(io::Error::other)?,
        peer: "192.0.2.1:44760".parse().map_err(io::Error::other)?,
        mtu: 1400,
        send_bytes: 65_535,
        receive_bytes: 2_097_152,
        packet_slots: 64,
        random_seed: 42,
        ack_delay_millis: 0,
        keepalive_millis: 5000,
        idle_timeout_millis: 30_000,
    };
    let mut engine = l2tunnel_raw_tcp::TcpEngine::new(
        cfg,
        l2tunnel_raw_tcp::Role::Client,
        l2tunnel_raw_tcp::Millis(0),
    )
    .map_err(io::Error::other)?;
    let _ = engine.poll(l2tunnel_raw_tcp::Millis(0), 16);
    let syn = engine
        .pop_packet()
        .ok_or_else(|| io::Error::other("missing SYN"))?;
    let ihl = usize::from(syn[0] & 0x0f) * 4;
    let tcp = &syn[ihl..];
    let doff = usize::from(tcp[12] >> 4) * 4;
    let opts = &tcp[20..doff];
    let mut i = 0;
    let mut wscale = None;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            3 if i + 2 < opts.len() && opts[i + 1] == 3 => {
                wscale = Some(opts[i + 2]);
                break;
            }
            _ => {
                if i + 1 >= opts.len() || opts[i + 1] < 2 {
                    break;
                }
                i += usize::from(opts[i + 1]);
            }
        }
    }
    assert!(
        wscale.is_some_and(|shift| shift >= 5),
        "expected RFC 7323 wscale >= 5 on SYN, got {wscale:?}"
    );
    Ok(())
}
