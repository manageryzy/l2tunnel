//! One initiator per outer lane. Stream authentication binds the outer member.
//! Datagram carriers put a signed member proof before the optional wire offer.

use super::*;

pub(in crate::hub) struct ClientSetup {
    pub layer: PacketLayer,
    pub budget: Budget,
    #[cfg(unix)]
    pub protector: MaybeProtector,
    pub offer: Option<HubClientOffer>,
    pub(super) require_bundle_offer: bool,
    carrier: ActiveCarrier,
    remote: SocketAddr,
    profile: NoiseProfile,
    secret: LocalSecret,
    public: PeerKey,
    psk: Option<Psk>,
    member: Zeroizing<Vec<u8>>,
}

pub(in crate::hub) struct Established {
    pub(super) layer: PacketLayer,
    pub(super) remote: SocketAddr,
    pub(super) carrier: ActiveCarrier,
    pub assigned: AssignedDebugInfo,
    pub pipeline: HubSessionPipeline,
    pub crypto: HubDataCrypto,
}

pub(super) struct Exchange {
    initiator: HubInitiator,
    budget: Budget,
    layer: PacketLayer,
    carrier: ActiveCarrier,
    remote: SocketAddr,
    session: SessionId,
}

impl ClientSetup {
    pub fn split(
        config: HubClientConfig,
        protector: MaybeProtector,
        budget: Budget,
    ) -> (HubClientCarrier, Self) {
        #[cfg(not(unix))]
        let () = protector;
        let setup = Self {
            layer: config.layer,
            budget,
            #[cfg(unix)]
            protector,
            offer: config.transport_offer,
            require_bundle_offer: matches!(
                &config.carrier,
                HubClientCarrier::TcpTls {
                    tcp_bundle: Some(_),
                    ..
                }
            ),
            carrier: config.carrier.active_carrier(),
            remote: config.carrier.remote_addr(),
            profile: config.noise_profile,
            secret: LocalSecret::new(config.client_noise_secret),
            public: config.server_noise_public,
            psk: config.psk.map(Psk::new),
            member: config.member_pkcs8,
        };
        (config.carrier, setup)
    }

    pub fn member(&self) -> io::Result<MemberKey> {
        MemberKey::from_pkcs8(&self.member)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))
    }

    pub fn session_config(&self) -> SessionConfig {
        SessionConfig {
            layer: self.layer,
            digest: ConfigDigest([0x42; 32]),
        }
    }

    pub fn clamp_mtu(&mut self, mtu: Option<u16>) {
        if let (Some(offer), Some(mtu)) = (&mut self.offer, mtu) {
            offer.path_mtu = offer.path_mtu.min(mtu).max(l2tunnel_hub::MIN_HUB_MTU);
        }
    }

    pub fn disable_capsule(&mut self) {
        if let Some(offer) = &mut self.offer {
            offer.capabilities &= !l2tunnel_hub::capabilities::TCP_RAW_CAPSULE;
        }
    }

    fn initiate(
        self,
        session: SessionId,
        payload: &[u8],
        m1: &mut [u8],
    ) -> io::Result<(Exchange, usize)> {
        let cfg = transcript::config(
            self.profile,
            session,
            self.carrier,
            self.budget.protocol_end(),
        );
        let mut initiator = HubInitiator::new(
            cfg,
            self.secret,
            self.public,
            self.psk,
            self.budget.now()?,
            &mut RingEntropy(SystemRandom::new()),
        )
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
        if !payload.is_empty() {
            initiator
                .set_initiation_payload(payload)
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
        }
        let len = initiator
            .write_initiation(self.budget.now()?, m1)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .bytes;
        Ok((
            Exchange {
                initiator,
                budget: self.budget,
                layer: self.layer,
                carrier: self.carrier,
                remote: self.remote,
                session,
            },
            len,
        ))
    }

    pub async fn stream<S: AsyncReadExt + AsyncWriteExt + Unpin>(
        self,
        io: &mut S,
        session: SessionId,
    ) -> io::Result<Established> {
        let require_bundle_offer = self.require_bundle_offer;
        let offer = self.offer.map(|o| o.encode()).transpose().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
        })?;
        let mut m1 = [0u8; MAX_INITIATION_BYTES];
        let (mut exchange, len) = self.initiate(
            session,
            offer.as_ref().map_or(&[][..], |o| o.as_slice()),
            &mut m1,
        )?;
        write_framed(io, &m1[..len])
            .await
            .map_err(deadline::handshake_error)?;
        let m2 = read_framed(io, 512)
            .await
            .map_err(deadline::handshake_error)?;
        let mut confirm = [0u8; 256];
        let (assigned, len) = exchange.response(&m2, &mut confirm)?;
        if require_bundle_offer {
            validate_bundle_assignment(assigned.negotiated)?;
        }
        write_framed(io, &confirm[..len])
            .await
            .map_err(deadline::handshake_error)?;
        let sconf = read_framed(io, 256)
            .await
            .map_err(deadline::handshake_error)?;
        exchange.finish(assigned, &sconf)
    }

    pub(super) fn datagram(
        mut self,
        identifiers: Option<[u8; 12]>,
    ) -> io::Result<(Exchange, Vec<u8>)> {
        let session = SessionId(random_bytes::<16>()?);
        let id_key = IdentityKey::from_pkcs8(&self.member)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        let proof = member_transcript(session, self.secret.public_key(), self.public);
        let sig = id_key
            .sign(&proof)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let mut payload = Vec::with_capacity(96 + HUB_CLIENT_OFFER_V2_BYTES);
        payload.extend_from_slice(&id_key.public_key().0);
        payload.extend_from_slice(&sig);
        if self.offer.is_some() {
            self.clamp_mtu(observed_ipv4_route_mtu(self.remote));
        }
        if let Some(mut offer) = self.offer {
            if offer.timestamp_secs == 0 {
                offer.timestamp_secs = unix_now_secs();
                if offer.timestamp_secs != 0 {
                    offer.handshake_salt = random_bytes::<8>()?;
                }
            }
            let encoded = offer.encode_wire().map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("hub offer: {e:?}"))
            })?;
            payload.extend_from_slice(&encoded);
        }
        let mut m1 = [0u8; MAX_INITIATION_BYTES + 12];
        let identifiers = identifiers.as_slice().as_flattened();
        let prefix = identifiers.len();
        m1[..prefix].copy_from_slice(identifiers);
        let (exchange, len) =
            self.initiate(session, &payload, &mut m1[prefix..][..MAX_INITIATION_BYTES])?;
        Ok((
            exchange,
            transcript::datagram(session, HUB_MSG_M1, &m1[..prefix + len]),
        ))
    }
}

impl Exchange {
    fn response(
        &mut self,
        m2: &[u8],
        confirm: &mut [u8],
    ) -> io::Result<(AssignedDebugInfo, usize)> {
        self.initiator
            .read_response(self.budget.now()?, m2)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "hub {:?} handshake failed at stage=m2_auth (remote={}): {e:?}",
                        self.carrier, self.remote
                    ),
                )
            })?;
        let metadata = self.initiator.response_metadata();
        let assigned = AssignedDebugInfo::decode(metadata).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("hub handshake failed at stage=m2_metadata: {e:?}"),
            )
        })?;
        self.initiator
            .set_policy_digest(policy_digest_from_metadata(metadata))
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let len = self
            .initiator
            .write_confirmation(self.budget.now()?, confirm)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .bytes;
        Ok((assigned, len))
    }

    pub fn reply<'a>(&self, tag: u8, body: &'a [u8]) -> Option<&'a [u8]> {
        let (header, payload) = body.split_at_checked(21)?;
        (header[..4] == HUB_UDP_HANDSHAKE_MAGIC
            && header[4] == tag
            && header[5..] == self.session.0)
            .then_some(payload)
    }

    pub fn datagram_response(&mut self, m2: &[u8]) -> io::Result<(AssignedDebugInfo, Vec<u8>)> {
        let mut confirm = [0u8; 256];
        let (assigned, len) = self.response(m2, &mut confirm)?;
        Ok((
            assigned,
            transcript::datagram(self.session, HUB_MSG_C_CONF, &confirm[..len]),
        ))
    }

    pub fn finish(mut self, assigned: AssignedDebugInfo, sconf: &[u8]) -> io::Result<Established> {
        self.initiator
            .read_confirmation(self.budget.now()?, sconf)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "hub {:?} handshake failed at stage=s_conf_auth (remote={}): {e:?}",
                        self.carrier, self.remote
                    ),
                )
            })?;
        let mut root = self
            .initiator
            .finish_with_confirmation(self.budget.now()?)
            .map_err(|e| io::Error::other(format!("{e:?}")))?
            .root;
        let negotiated = assigned.negotiated;
        let crypto =
            HubDataCrypto::from_root(&mut root, transcript::protection(self.carrier, negotiated))?;
        let pipeline = HubSessionPipeline::new_with_role(self.layer, negotiated, 0, true, 0)?;
        Ok(Established {
            layer: self.layer,
            remote: self.remote,
            carrier: self.carrier,
            assigned,
            pipeline,
            crypto,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unrelated_datagram_headers_do_not_advance_the_initiator() -> io::Result<()> {
        let member = MemberKey::generate_pkcs8().map_err(|e| io::Error::other(format!("{e:?}")))?;
        let budget = Budget::new(Duration::from_secs(5))?;
        let config = HubClientConfig {
            layer: PacketLayer::Ip,
            carrier: HubClientCarrier::OpenVpnLike {
                remote: SocketAddr::from(([127, 0, 0, 1], 1234)),
            },
            noise_profile: NoiseProfile::Ik,
            client_noise_secret: Zeroizing::new([0x12; 32]),
            server_noise_public: LocalSecret::new(Zeroizing::new([0x34; 32])).public_key(),
            psk: None,
            member_pkcs8: Zeroizing::new(member),
            handshake_timeout: Duration::from_secs(5),
            transport_offer: None,
        };
        let (_, setup) = ClientSetup::split(config, NO_PROTECTOR, budget);
        let (exchange, m1) = setup.datagram(None)?;
        assert_eq!(&m1[..4], b"L2H2");
        assert_eq!(m1[4], HUB_MSG_M1);
        assert_eq!(&m1[5..21], &exchange.session.0);
        let mut response = transcript::datagram(exchange.session, HUB_MSG_M2, b"payload");
        for len in 0..21 {
            assert!(exchange.reply(HUB_MSG_M2, &response[..len]).is_none());
        }
        for index in 0..21 {
            response[index] ^= 1;
            assert!(exchange.reply(HUB_MSG_M2, &response).is_none());
            response[index] ^= 1;
        }
        assert!(exchange.reply(HUB_MSG_S_CONF, &response).is_none());
        assert_eq!(
            exchange.reply(HUB_MSG_M2, &response),
            Some(b"payload".as_slice())
        );
        Ok(())
    }
}
