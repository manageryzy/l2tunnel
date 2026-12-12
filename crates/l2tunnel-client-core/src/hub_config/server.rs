//! Server policy validation, registry construction and fabric setup.
use super::files::{read_bounded, resolve_path};
use super::parse::{
    decode_hex_32, parse_c2c, parse_cidr, parse_fabric_mode, parse_mac, parse_noise_profile,
    parse_quic_cc, parse_quic_disguise, parse_quic_wire_defense, parse_stp_policy,
    parse_tcp_raw_capsule,
};
use super::schema::{HubPeerPlacementConfig, HubServerFileConfig};
use super::{HUB_CONFIG_VERSION, MAX_CERT_DER_BYTES, MAX_CONFIG_FILE_BYTES, invalid};
use l2tunnel_auth::ServerTls;
use l2tunnel_device::PacketLayer;
use l2tunnel_handshake::Profile as NoiseProfile;
use l2tunnel_hub::{
    HubPeerId, HubServerTransportPolicy, NoiseKey, PeerL2Policy, PeerL3Policy, PeerQuotas,
    PeerRecord, PeerRegistry, PeerVxlanPlacement, StpPortMode,
};
use l2tunnel_identity::MemberPublicKey;
use l2tunnel_platform_vxlan::MultiVniVtepHost;
use l2tunnel_quic::ServerConfig as QuicServerConfig;
use l2tunnel_runtime::hub::{
    HubFabric, HubFabricMode, HubServerConfig, hub_quic_limits, hub_quic_profile,
    hub_quic_transport_tuning,
};
use l2tunnel_switch::SwitchDomainConfig;
use l2tunnel_vxlan::Vni;
use l2tunnel_vxlan::vtep::{
    BumPolicy, DomainId, FdbConfig, PeerId as VtepPeerId, UnknownUnicastPolicy, VlanPolicy,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

impl HubServerFileConfig {
    /// Load and parse a `hub-server.json` file with bounded size checking.
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = read_bounded(path, MAX_CONFIG_FILE_BYTES)?;
        let cfg: Self = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(format!("invalid hub server JSON: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse fabric mode, Noise profile, registry, and domain mappings strictly (no I/O).
    pub fn validate(&self) -> io::Result<(HubFabricMode, NoiseProfile, PeerRegistry)> {
        if self.version != HUB_CONFIG_VERSION {
            return Err(invalid(format!(
                "unsupported hub config version {} (expected {HUB_CONFIG_VERSION})",
                self.version
            )));
        }
        if self.udp_bind.is_none()
            && self.udp_obfs_bind.is_none()
            && self.tcp_bind.is_none()
            && self.https_bind.is_none()
            && self.quic_bind.is_none()
            && self.raw_bind.is_none()
        {
            return Err(invalid(
                "hub requires at least one of udp_bind, udp_obfs_bind, tcp_bind, https_bind, quic_bind, or raw_bind",
            ));
        }
        if (self.tcp_bind.is_some()
            || self.https_bind.is_some()
            || self.quic_bind.is_some()
            || self.raw_bind.is_some())
            && (self.tls_cert_der.is_none() || self.tls_key_der.is_none())
        {
            return Err(invalid(
                "tcp_bind, https_bind, quic_bind, and raw_bind require both tls_cert_der and tls_key_der",
            ));
        }
        if self.udp_obfs_bind.is_some() {
            let key_hex = self
                .udp_obfs_key_hex
                .as_deref()
                .ok_or_else(|| invalid("udp_obfs_bind requires udp_obfs_key_hex (64 hex chars)"))?;
            let key = decode_hex_32(key_hex, "udp_obfs_key_hex")?;
            if key == [0u8; 32] {
                return Err(invalid("udp_obfs_key_hex must not be all-zero"));
            }
        }
        let _ = parse_quic_cc(&self.quic_cc)?;
        let _ = parse_tcp_raw_capsule(&self.tcp_raw_capsule)?;
        let _ = parse_quic_disguise(
            &self.quic_disguise,
            Some(&self.https_authority),
            Some(&self.https_path),
        )?;
        let _ = parse_quic_wire_defense(
            &self.quic_wire_defense,
            self.quic_obfs_key_hex
                .as_deref()
                .or(self.udp_obfs_key_hex.as_deref()),
        )?;
        if self.https_bind.is_some() {
            l2tunnel_auth::https_request::Request::new(
                &self.https_authority,
                &self.https_path,
                l2tunnel_core::ConfigDigest([0; 32]),
            )
            .map_err(|e| invalid(format!("invalid https_authority/https_path: {e:?}")))?;
        }
        if !(1280..=9000).contains(&self.max_device_mtu) {
            return Err(invalid("max_device_mtu must be 1280..=9000"));
        }
        if !(1200..=1500).contains(&self.max_path_mtu) {
            return Err(invalid("max_path_mtu must be 1200..=1500"));
        }
        if self.max_sessions == 0 || self.max_sessions > 1024 {
            return Err(invalid("max_sessions must be 1..=1024"));
        }
        if self.handshake_timeout_secs == 0 || self.handshake_timeout_secs > 120 {
            return Err(invalid("handshake_timeout_secs must be 1..=120"));
        }
        let c2c = parse_c2c(&self.client_to_client)?;
        let mode = parse_fabric_mode(&self.mode, c2c)?;
        let profile = parse_noise_profile(&self.noise_profile)?;
        let _server_sec = decode_hex_32(&self.server_noise_secret_hex, "server_noise_secret_hex")?;

        let mut domain_vnis: BTreeMap<u32, Option<Vni>> = BTreeMap::new();
        let mut seen_vnis = std::collections::BTreeSet::new();
        for dom in &self.domains {
            let _ = parse_stp_policy(&dom.stp)?;
            let vni = match dom.vni {
                Some(raw) => {
                    let v =
                        Vni::new(raw).map_err(|e| invalid(format!("invalid VNI {raw}: {e:?}")))?;
                    if !seen_vnis.insert(v.get()) {
                        return Err(invalid(format!("duplicate VNI {}", v.get())));
                    }
                    Some(v)
                }
                None => None,
            };
            if domain_vnis.insert(dom.domain_id, vni).is_some() {
                return Err(invalid(format!("duplicate domain_id {}", dom.domain_id)));
            }
        }

        let mut registry = PeerRegistry::new(self.max_sessions.max(self.peers.len()).max(1))
            .map_err(|e| invalid(format!("peer registry: {e:?}")))?;
        for peer in &self.peers {
            let noise_pub = decode_hex_32(&peer.noise_public_hex, "noise_public_hex")?;
            let member_pub = decode_hex_32(&peer.member_public_hex, "member_public_hex")?;
            if matches!(profile, NoiseProfile::IkPsk2) {
                let psk_raw = peer.psk_hex.as_deref().ok_or_else(|| {
                    invalid(format!("peer '{}' missing psk_hex for ikpsk2", peer.name))
                })?;
                let _ = decode_hex_32(psk_raw, "psk_hex")?;
            } else if let Some(psk_raw) = &peer.psk_hex {
                let _ = decode_hex_32(psk_raw, "psk_hex")?;
            }

            let l2 = match &peer.l2 {
                Some(cfg) => {
                    let placement = match &cfg.placement {
                        HubPeerPlacementConfig::BridgeDomain { domain_id } => {
                            if !domain_vnis.contains_key(domain_id)
                                && matches!(mode, HubFabricMode::L2Switch | HubFabricMode::L2Vxlan)
                            {
                                return Err(invalid(format!(
                                    "peer '{}' references unknown domain_id {domain_id}",
                                    peer.name
                                )));
                            }
                            PeerVxlanPlacement::BridgeDomain(DomainId(*domain_id))
                        }
                        HubPeerPlacementConfig::ForcedVni { domain_id, vni } => {
                            let parsed_vni = Vni::new(*vni)
                                .map_err(|e| invalid(format!("invalid forced_vni {vni}: {e:?}")))?;
                            if matches!(mode, HubFabricMode::L2Switch | HubFabricMode::L2Vxlan) {
                                match domain_vnis.get(domain_id) {
                                    Some(Some(dv)) if *dv == parsed_vni => {}
                                    _ => {
                                        return Err(invalid(format!(
                                            "peer '{}' forced_vni {vni} does not match configured domain_id {domain_id}",
                                            peer.name
                                        )));
                                    }
                                }
                            }
                            PeerVxlanPlacement::ForcedVni {
                                domain: DomainId(*domain_id),
                                vni: parsed_vni,
                            }
                        }
                        HubPeerPlacementConfig::VlanTrunkToVni {
                            vlan_map,
                            strip_outer_vlan,
                        } => {
                            if vlan_map.is_empty() {
                                return Err(invalid(format!(
                                    "peer '{}' vlan_map must not be empty",
                                    peer.name
                                )));
                            }
                            let mut mapped = BTreeMap::new();
                            for (&vid, &(dom_id, raw_vni)) in vlan_map {
                                if vid == 0 || vid >= 4095 {
                                    return Err(invalid(format!(
                                        "peer '{}' invalid VLAN ID {vid} (expected 1..=4094)",
                                        peer.name
                                    )));
                                }
                                let v = Vni::new(raw_vni).map_err(|e| {
                                    invalid(format!("invalid trunk VNI {raw_vni}: {e:?}"))
                                })?;
                                if matches!(mode, HubFabricMode::L2Switch | HubFabricMode::L2Vxlan)
                                {
                                    match domain_vnis.get(&dom_id) {
                                        Some(Some(dv)) if *dv == v => {}
                                        _ => {
                                            return Err(invalid(format!(
                                                "peer '{}' trunk VLAN {vid} -> (domain {dom_id}, vni {raw_vni}) does not match configured domain",
                                                peer.name
                                            )));
                                        }
                                    }
                                }
                                mapped.insert(vid, (DomainId(dom_id), v));
                            }
                            PeerVxlanPlacement::VlanTrunkToVni {
                                vlan_map: mapped,
                                strip_outer_vlan: *strip_outer_vlan,
                            }
                        }
                    };
                    let allowed_macs = if cfg.allowed_macs.is_empty() {
                        None
                    } else {
                        let mut set = BTreeSet::new();
                        for m in &cfg.allowed_macs {
                            set.insert(parse_mac(m)?);
                        }
                        Some(set)
                    };
                    Some(PeerL2Policy {
                        placement,
                        stp_mode: StpPortMode::BpduGuard,
                        client_isolation: cfg.client_isolation,
                        max_macs: cfg.max_macs,
                        allowed_macs,
                    })
                }
                None => None,
            };

            let l3 = match &peer.l3 {
                Some(cfg) => {
                    let mut prefixes = Vec::with_capacity(cfg.allowed_ips.len());
                    for cidr in &cfg.allowed_ips {
                        prefixes.push(parse_cidr(cidr)?);
                    }
                    Some(PeerL3Policy {
                        allowed_ips: prefixes,
                        assigned_ipv4: cfg.assigned_ipv4,
                        assigned_ipv6: cfg.assigned_ipv6,
                        vrf_id: cfg.vrf_id,
                        routing_link_local_allow: cfg.routing_link_local_allow,
                    })
                }
                None => None,
            };

            match mode {
                HubFabricMode::L2Switch | HubFabricMode::L2Vxlan if l2.is_none() => {
                    return Err(invalid(format!(
                        "peer '{}' requires l2 policy for mode '{}'",
                        peer.name, self.mode
                    )));
                }
                HubFabricMode::L3SharedTun(_) if l3.is_none() => {
                    return Err(invalid(format!(
                        "peer '{}' requires l3 policy for mode '{}'",
                        peer.name, self.mode
                    )));
                }
                _ => {}
            }

            let mut quotas = PeerQuotas::default();
            if let Some(cap) = peer.max_bps
                && cap > 0
            {
                quotas.max_bps = cap;
            }
            registry
                .insert(PeerRecord {
                    id: HubPeerId(peer.id),
                    name: peer.name.clone(),
                    noise_key: NoiseKey(noise_pub),
                    member_key: MemberPublicKey(member_pub),
                    l2,
                    l3,
                    quotas,
                })
                .map_err(|e| invalid(format!("peer '{}': {e:?}", peer.name)))?;
        }

        Ok((mode, profile, registry))
    }

    /// Build a live [`HubServerConfig`] and [`HubFabric`], attaching configured Linux TUN/TAP
    /// devices and shared multi-VNI VXLAN host socket.
    pub fn build_runtime(&self, base_dir: &Path) -> io::Result<(HubServerConfig, HubFabric)> {
        let (mode, noise_profile, registry) = self.validate()?;
        let server_noise_secret = Zeroizing::new(decode_hex_32(
            &self.server_noise_secret_hex,
            "server_noise_secret_hex",
        )?);
        let mut peer_psks = BTreeMap::new();
        for peer in &self.peers {
            if let Some(hex) = &peer.psk_hex {
                peer_psks.insert(
                    HubPeerId(peer.id),
                    Zeroizing::new(decode_hex_32(hex, "psk_hex")?),
                );
            }
        }
        let (server_tls, quic_server_config, https_server_tls) = if self.tcp_bind.is_some()
            || self.https_bind.is_some()
            || self.quic_bind.is_some()
            || self.raw_bind.is_some()
        {
            let cert_path = resolve_path(
                base_dir,
                self.tls_cert_der
                    .as_deref()
                    .ok_or_else(|| invalid("missing tls_cert_der"))?,
            );
            let key_path = resolve_path(
                base_dir,
                self.tls_key_der
                    .as_deref()
                    .ok_or_else(|| invalid("missing tls_key_der"))?,
            );
            let cert_der = read_bounded(&cert_path, MAX_CERT_DER_BYTES)?;
            let key_der = read_bounded(&key_path, MAX_CERT_DER_BYTES)?;
            let tls = if self.tcp_bind.is_some() || self.raw_bind.is_some() {
                Some(
                    ServerTls::from_der(std::slice::from_ref(&cert_der), &key_der)
                        .map_err(|e| invalid(format!("server TLS credentials: {e:?}")))?,
                )
            } else {
                None
            };
            let quic = if self.quic_bind.is_some() {
                let mut tuning = hub_quic_transport_tuning();
                tuning.congestion_control = parse_quic_cc(&self.quic_cc)?;
                let disguise = parse_quic_disguise(
                    &self.quic_disguise,
                    Some(&self.https_authority),
                    Some(&self.https_path),
                )?;
                let defense = parse_quic_wire_defense(
                    &self.quic_wire_defense,
                    self.quic_obfs_key_hex
                        .as_deref()
                        .or(self.udp_obfs_key_hex.as_deref()),
                )?;
                Some(
                    QuicServerConfig::from_der(
                        std::slice::from_ref(&cert_der),
                        &key_der,
                        hub_quic_profile(),
                        hub_quic_limits(
                            self.max_sessions,
                            Duration::from_secs(self.handshake_timeout_secs),
                        ),
                    )
                    .map_err(|e| invalid(format!("server QUIC credentials: {e}")))?
                    .with_transport_tuning(tuning)
                    .map_err(|e| invalid(format!("server QUIC transport tuning: {e}")))?
                    .with_disguise(disguise)
                    .map_err(|e| invalid(format!("server QUIC disguise: {e}")))?
                    .with_wire_defense(defense)
                    .map_err(|e| invalid(format!("server QUIC wire defense: {e}")))?,
                )
            } else {
                None
            };
            let https_tls = if self.https_bind.is_some() {
                let decoy = if let Some(target) = self.https_decoy_upstream {
                    l2tunnel_https::DecoyPolicy::UpstreamHttp { target }
                } else {
                    l2tunnel_https::DecoyPolicy::Static {
                        status: self.https_decoy_status,
                        content_type: "text/plain; charset=utf-8".to_owned(),
                        body: self
                            .https_decoy_body
                            .as_deref()
                            .unwrap_or("not found\n")
                            .as_bytes()
                            .to_vec(),
                    }
                };
                Some(
                    l2tunnel_https::ServerTls::from_der(std::slice::from_ref(&cert_der), &key_der)
                        .map_err(|e| invalid(format!("server HTTPS credentials: {e:?}")))?
                        .with_window_size(4 * 1024 * 1024)?
                        .with_decoy(decoy)?,
                )
            } else {
                None
            };
            (tls, quic, https_tls)
        } else {
            (None, None, None)
        };
        let udp_obfs_key = if self.udp_obfs_bind.is_some() {
            let hex = self
                .udp_obfs_key_hex
                .as_deref()
                .ok_or_else(|| invalid("missing udp_obfs_key_hex"))?;
            Some(Zeroizing::new(decode_hex_32(hex, "udp_obfs_key_hex")?))
        } else {
            None
        };

        let mut fabric = HubFabric::new(mode)?;
        if let Some(vxlan_bind) = self.vxlan_bind {
            let max_frame = self
                .domains
                .iter()
                .map(|d| d.max_frame_bytes)
                .max()
                .unwrap_or(1518);
            let host = MultiVniVtepHost::bind(vxlan_bind, max_frame)?;
            fabric.set_vxlan_host(host)?;
        }

        if matches!(mode, HubFabricMode::L2Switch | HubFabricMode::L2Vxlan) {
            for dom in &self.domains {
                let vni = dom
                    .vni
                    .map(|raw| Vni::new(raw).map_err(|e| invalid(format!("vni {raw}: {e:?}"))))
                    .transpose()?;
                fabric.add_l2_domain(SwitchDomainConfig {
                    domain: DomainId(dom.domain_id),
                    vni,
                    vlan: VlanPolicy::PreserveAll,
                    unknown_unicast: UnknownUnicastPolicy::Flood,
                    fdb: FdbConfig {
                        max_entries: 4096,
                        aging_ttl_micros: 300_000_000,
                        move_window_micros: 1_000_000,
                        max_moves_per_window: 8,
                    },
                    bum: BumPolicy {
                        bytes_per_sec: 50_000_000,
                        burst_bytes: 2_000_000,
                        packets_per_sec: 50_000,
                        burst_packets: 2_000,
                        max_replicas_per_frame: 128,
                        per_peer_packets_per_sec: 5_000,
                    },
                    max_frame_bytes: dom.max_frame_bytes,
                    stp: parse_stp_policy(&dom.stp)?,
                    reject_recursive_vxlan: dom.reject_recursive_vxlan,
                    igmp_mld_snooping: dom.igmp_mld_snooping,
                })?;
                for ext in &dom.external_vteps {
                    fabric.add_vxlan_peer(
                        DomainId(dom.domain_id),
                        VtepPeerId(ext.peer_id),
                        ext.addr,
                    )?;
                }
                if let Some(tap_name) = &dom.host_tap {
                    attach_os_host_tap(&mut fabric, DomainId(dom.domain_id), tap_name)?;
                }
            }
        }

        if matches!(mode, HubFabricMode::L3SharedTun(_)) {
            for tun in &self.host_tuns {
                attach_os_host_tun(&mut fabric, tun.vrf_id, &tun.device)?;
            }
        }

        if matches!(
            mode,
            HubFabricMode::L2PerPeerTap | HubFabricMode::L3PerPeerTun
        ) {
            for peer in &self.peers {
                if let Some(dev_name) = &peer.per_peer_device {
                    attach_os_per_peer(
                        &mut fabric,
                        HubPeerId(peer.id),
                        dev_name,
                        mode.packet_layer(),
                    )?;
                }
            }
        }

        let transport_policy = HubServerTransportPolicy {
            allow_quic_datagram: self.allow_quic_datagram,
            allow_swift: self.allow_swift,
            allow_outer_aead_only: self.allow_outer_aead_only,
            allow_lz4: self.allow_lz4,
            allow_paired_lanes: self.allow_paired_lanes,
            allow_record_catalog: self.allow_record_catalog,
            max_device_mtu: self.max_device_mtu,
            max_path_mtu: self.max_path_mtu,
            default_rate_budget_bps: self.default_rate_budget_bps,
            udp_replay_window_secs: self.udp_replay_window_secs,
            require_m1_timestamp: self.require_m1_timestamp,
            tcp_raw_capsule: parse_tcp_raw_capsule(&self.tcp_raw_capsule)?,
            ..HubServerTransportPolicy::default()
        };
        let server_cfg = HubServerConfig {
            mode,
            server_noise_secret,
            noise_profile,
            registry,
            peer_psks,
            udp_bind: self.udp_bind,
            tcp_bind: self.tcp_bind,
            server_tls,
            quic_bind: self.quic_bind,
            quic_server_config,
            raw_bind: self.raw_bind,
            raw_mark: self.raw_mark,
            raw_tls_like_cover: self.raw_tls_like_cover,
            udp_obfs_bind: self.udp_obfs_bind,
            udp_obfs_key,
            https_bind: self.https_bind,
            https_server_tls,
            https_authority: self.https_authority.clone(),
            https_path: self.https_path.clone(),
            max_sessions: self.max_sessions,
            handshake_timeout: Duration::from_secs(self.handshake_timeout_secs),
            transport_policy,
        };
        Ok((server_cfg, fabric))
    }
}

#[cfg(target_os = "linux")]
fn attach_os_host_tap(fabric: &mut HubFabric, domain: DomainId, name: &str) -> io::Result<()> {
    let dev = l2tunnel_platform_linux::TunTap::attach(name, PacketLayer::Ethernet)?;
    fabric.attach_host_tap(domain, Box::new(dev))
}

#[cfg(not(target_os = "linux"))]
fn attach_os_host_tap(_fabric: &mut HubFabric, _domain: DomainId, _name: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS TAP attachment is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn attach_os_host_tun(fabric: &mut HubFabric, vrf_id: u32, name: &str) -> io::Result<()> {
    let dev = l2tunnel_platform_linux::TunTap::attach(name, PacketLayer::Ip)?;
    fabric.attach_host_tun(vrf_id, Box::new(dev))
}

#[cfg(not(target_os = "linux"))]
fn attach_os_host_tun(_fabric: &mut HubFabric, _vrf_id: u32, _name: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS TUN attachment is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn attach_os_per_peer(
    fabric: &mut HubFabric,
    peer_id: HubPeerId,
    name: &str,
    layer: PacketLayer,
) -> io::Result<()> {
    let dev = l2tunnel_platform_linux::TunTap::attach(name, layer)?;
    fabric.attach_per_peer_device(peer_id, Box::new(dev))
}

#[cfg(not(target_os = "linux"))]
fn attach_os_per_peer(
    _fabric: &mut HubFabric,
    _peer_id: HubPeerId,
    _name: &str,
    _layer: PacketLayer,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "per-peer OS TAP/TUN attachment is only supported on Linux",
    ))
}
