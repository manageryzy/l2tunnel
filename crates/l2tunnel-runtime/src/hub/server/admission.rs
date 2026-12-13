//! Bind the outer identity to Noise and negotiate exactly once per connection.
//! The carrier still owns framing and sends its final response after registration.

use super::*;

#[derive(Clone)]
pub(in crate::hub) struct Admission {
    pub mode: HubFabricMode,
    pub profile: NoiseProfile,
    pub policy: HubServerTransportPolicy,
    pub secret: Arc<Zeroizing<[u8; 32]>>,
    pub public: PeerKey,
    pub registry: SharedRegistry,
    pub psks: SharedPeerPsks,
    pub fabric_tx: mpsc::Sender<FabricCommand>,
    pub timeout: Duration,
}

#[derive(Clone, Copy)]
pub(in crate::hub) enum Stream {
    Tcp,
    Quic(Option<usize>),
    Https,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Raw,
}

#[derive(Clone, Copy)]
pub(super) enum Datagram {
    Bare(Appearance),
    OpenVpn(SessionSsrc),
    Obfs,
}

enum Origin<'a> {
    Stream(Stream, MemberPublicKey),
    Datagram(Datagram, HandshakeRequest, &'a mut SeenM1Cache),
}

impl Origin<'_> {
    // Binding tags are deployed transcript inputs, including the common
    // historical 0x88 for HTTPS and QUIC. Keep carrier policy distinct.
    fn binding(&self) -> (u8, ActiveCarrier) {
        match self {
            Self::Stream(Stream::Tcp, _) => (0x77, ActiveCarrier::TcpTls),
            Self::Stream(Stream::Quic(_), _) => (0x88, ActiveCarrier::Quic),
            Self::Stream(Stream::Https, _) => (0x88, ActiveCarrier::HttpsH2),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Stream(Stream::Raw, _) => (0x99, ActiveCarrier::RawPacket),
            Self::Datagram(Datagram::Bare(appearance), ..) => (
                *appearance as u8,
                active_carrier_for_appearance(*appearance),
            ),
            Self::Datagram(Datagram::OpenVpn(_), ..) => (0x55, ActiveCarrier::OpenVpnLike),
            Self::Datagram(Datagram::Obfs, ..) => (0x66, ActiveCarrier::UdpObfs),
        }
    }
}

pub(super) struct Challenge {
    responder: HubResponder,
    pub record: PeerRecord,
    pub carrier: ActiveCarrier,
    pub cid: SessionCid,
    pub ssrc: SessionSsrc,
    negotiated: Option<HubNegotiatedProfile>,
}

pub(super) struct Confirmed {
    pub pipeline: HubSessionPipeline,
    pub crypto: HubDataCrypto,
    pub record: PeerRecord,
    pub confirmation: Confirmation,
}

pub(in crate::hub) struct StreamLane {
    pub pipeline: HubSessionPipeline,
    pub crypto: HubDataCrypto,
    pub vport: VirtualPort,
    pub registered: RegisteredLane,
    pub confirmation: Confirmation,
}

impl Admission {
    pub fn clamp_path_mtu(&mut self, mtu: u16) {
        self.policy.max_path_mtu = self
            .policy
            .max_path_mtu
            .min(mtu)
            .max(l2tunnel_hub::MIN_HUB_MTU);
    }

    fn initiate(
        &self,
        session: SessionId,
        origin: Origin<'_>,
        ssrc: SessionSsrc,
        now: u64,
        m1: &[u8],
        response: &mut [u8; 512],
    ) -> io::Result<(Challenge, usize)> {
        let (tag, carrier) = origin.binding();
        let cfg = HubConfig {
            profile: self.profile,
            binding: HubBinding {
                session,
                configuration: [0x42; 32],
                carrier: [tag; 32],
                outer: [0x24; 32],
            },
            deadline: Time(
                now.saturating_add(u64::try_from(self.timeout.as_micros()).unwrap_or(u64::MAX)),
            ),
        };
        let mut responder = HubResponder::new(
            cfg,
            LocalSecret::new(Zeroizing::new(**self.secret)),
            Time(now),
            &mut RingEntropy(SystemRandom::new()),
        )
        .map_err(|_| io::ErrorKind::InvalidData)?;
        let cid = SessionCid(u64::from_be_bytes(random_bytes::<8>()?).max(1));
        let mut resolved = None;
        responder
            .read_initiation(Time(now), m1, |noise, payload| {
                let (member, offer) = match &origin {
                    Origin::Stream(_, member) => {
                        let offer = if payload.is_empty() {
                            None
                        } else {
                            Some(HubClientOffer::decode(payload).ok()?)
                        };
                        (*member, offer)
                    }
                    Origin::Datagram(..) => {
                        let offer = decode_udp_offer(payload)?;
                        (MemberPublicKey(payload.get(..32)?.try_into().ok()?), offer)
                    }
                };
                let registry = self.registry.read().ok()?;
                let record = registry.lookup_by_noise(NoiseKey(noise.0))?;
                if !registry.verify_member_binding(record.id, member) {
                    return None;
                }
                if matches!(origin, Origin::Datagram(..)) {
                    let transcript = member_transcript(session, noise, self.public);
                    verify_signature(member, &transcript, payload.get(32..96)?).ok()?;
                }
                let psk = if matches!(self.profile, NoiseProfile::IkPsk2) {
                    let psks = self.psks.read().ok()?;
                    Some(Psk::new(Zeroizing::new(**psks.get(&record.id)?)))
                } else {
                    None
                };
                let mut policy = self.policy;
                // A route query belongs after member verification, on bare UDP only.
                if let Origin::Datagram(Datagram::Bare(_), req, _) = &origin
                    && let Some(mtu) = observed_ipv4_route_mtu(req.source)
                {
                    policy.max_path_mtu =
                        policy.max_path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
                }
                let max_dg = match &origin {
                    Origin::Stream(Stream::Quic(size), _) => *size,
                    _ => None,
                };
                let negotiated = if let Some(ref offer) = offer {
                    Some(HubNegotiatedProfile::negotiate(
                        Some(offer),
                        &policy,
                        record.quotas.max_bps,
                        carrier,
                        max_dg,
                    )?)
                } else {
                    None
                };
                let meta = make_assigned_debug_info(record, cid, ssrc, negotiated)
                    .encode()
                    .ok()?;
                resolved = Some((record.clone(), offer, negotiated));
                Some(PeerAdmission {
                    psk,
                    policy_digest: policy_digest_from_metadata(&meta),
                    response_metadata: meta,
                })
            })
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let (record, offer, negotiated) = resolved.ok_or(io::ErrorKind::PermissionDenied)?;
        if let Origin::Datagram(_, req, seen) = origin
            && !seen.check_and_record(
                record.id,
                offer.as_ref(),
                req.digest,
                self.policy.udp_replay_window_secs,
                self.policy.require_m1_timestamp,
                unix_now_secs(),
            )
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let n = responder
            .write_response(Time(now), response)
            .map_err(|_| io::ErrorKind::InvalidData)?
            .bytes;
        Ok((
            Challenge {
                responder,
                record,
                carrier,
                cid,
                ssrc,
                negotiated,
            },
            n,
        ))
    }

    pub(super) fn datagram(
        &self,
        kind: Datagram,
        req: HandshakeRequest,
        seen: &mut SeenM1Cache,
        now: u64,
        m1: &[u8],
    ) -> io::Result<(Challenge, Vec<u8>)> {
        let mut buf = [0u8; 512];
        let ssrc = match kind {
            Datagram::OpenVpn(id) => id,
            Datagram::Bare(_) | Datagram::Obfs => random_ssrc()?,
        };
        let (challenge, n) = self.initiate(
            req.session(),
            Origin::Datagram(kind, req, seen),
            ssrc,
            now,
            m1,
            &mut buf,
        )?;
        Ok((challenge, req.response(HUB_MSG_M2, &buf[..n])))
    }

    pub async fn stream<S: AsyncReadExt + AsyncWriteExt + Unpin>(
        &self,
        io: &mut S,
        kind: Stream,
        member: MemberPublicKey,
        session: SessionId,
        remote_addr: SocketAddr,
    ) -> io::Result<StreamLane> {
        let origin = Origin::Stream(kind, member);

        // The accepting listener bounds the whole exchange, including outer authentication.
        let started = Instant::now();
        let elapsed = || u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let m1 = read_framed(io, MAX_INITIATION_BYTES + 64).await?;
        let mut buf = [0u8; 512];
        let (challenge, n) =
            self.initiate(session, origin, random_ssrc()?, elapsed(), &m1, &mut buf)?;
        write_framed(io, &buf[..n]).await?;
        let c_conf = read_framed(io, 256).await?;
        let endpoint = LaneEndpoint {
            cid: challenge.cid,
            ssrc: challenge.ssrc,
            carrier: challenge.carrier,
            remote_addr,
            now_micros: elapsed(),
        };
        let Confirmed {
            mut pipeline,
            crypto,
            record,
            confirmation,
        } = self.confirm(challenge, &c_conf, endpoint.now_micros, 0)?;
        let (vport, registered) =
            register_lane(&self.fabric_tx, record, &mut pipeline, endpoint).await?;
        Ok(StreamLane {
            pipeline,
            crypto,
            vport,
            registered,
            confirmation,
        })
    }

    pub(super) fn confirm(
        &self,
        challenge: Challenge,
        payload: &[u8],
        now: u64,
        pipeline_start: u64,
    ) -> io::Result<Confirmed> {
        let Challenge {
            mut responder,
            record,
            carrier,
            negotiated,
            ..
        } = challenge;
        let time = Time(now);
        responder
            .read_confirmation(time, payload)
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let mut bytes = [0u8; 256];
        let len = responder
            .write_confirmation(time, &mut bytes)
            .map_err(|_| io::ErrorKind::InvalidData)?
            .bytes;
        let mut root = responder
            .finish_with_confirmation(time)
            .map_err(|_| io::ErrorKind::InvalidData)?
            .root;
        let legacy = if carrier == ActiveCarrier::HttpsH2 {
            HubProtectionSuite::OuterTransportOnly
        } else {
            HubProtectionSuite::ChaCha20Poly1305
        };
        let crypto =
            HubDataCrypto::from_root(&mut root, negotiated.map_or(legacy, |n| n.protection))?;
        let pipeline = HubSessionPipeline::new_with_role(
            self.mode.packet_layer(),
            negotiated,
            pipeline_start,
            false,
            record.quotas.max_bps,
        )?;
        Ok(Confirmed {
            pipeline,
            crypto,
            record,
            confirmation: Confirmation { bytes, len },
        })
    }
}

pub(in crate::hub) struct Confirmation {
    bytes: [u8; 256],
    len: usize,
}

impl Confirmation {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn random_ssrc() -> io::Result<SessionSsrc> {
    Ok(SessionSsrc(u32::from_be_bytes(random_bytes::<4>()?).max(1)))
}
