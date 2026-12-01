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
    // Alice = UDP quic-like (forced VNI 10010)
    // Bob   = TCP/TLS 1.3 + SNI google.com (forced VNI 10010)
    // Carol = UDP tls-like (forced VNI 20020)
    // Dave  = Genuine Quinn QUIC TLS 1.3 (forced VNI 10010)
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
    })
    .await?;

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
