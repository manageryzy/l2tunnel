//! Multi-client hub Noise IK / IKpsk2 v2 handshake.
//!
//! Unlike the point-to-point v1 [`crate::Handshake`], which requires the responder
//! to know the single initiator's [`PeerKey`] before receiving Message 1, the v2
//! hub responder binds only the server's own static key in the pre-M1 prologue,
//! decrypts the client's encrypted static key from Message 1, looks up the peer's
//! policy and optional per-peer PSK, and carries read-only server-assigned debug
//! metadata encrypted inside Message 2.
//!
//! Pure protocol state machine: no sockets, clocks, RNGs, or async runtime.

use crate::crypto::{CheckedX25519, UnavailableRandom};
use crate::{
    CONFIRM_DOMAIN, CONTEXT_CONFIRM_BYTES, CONTEXT_CONFIRM_DOMAIN, ConfirmationCache, Entropy,
    Error, Established, Flight, FlightKind, INITIATION_BYTES, LocalSecret, MAX_INITIATION_BYTES,
    MAX_INITIATION_PAYLOAD, PeerKey, Profile, Psk, RESPONSE_BYTES, ReadOutcome, Role,
    SessionBinding, SessionId, SessionRoot, Time,
};
use clatter::bytearray::{ByteArray, SensitiveByteArray};
use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::hash::Sha256;
use clatter::handshakepattern::{noise_ik, noise_ik_psk2};
use clatter::traits::{Dh, Handshaker};
use clatter::transportstate::TransportState;
use clatter::{KeyPair, NqHandshakeCore};
use zeroize::{Zeroize, Zeroizing};

type Noise = NqHandshakeCore<CheckedX25519, ChaChaPoly, Sha256, UnavailableRandom>;
type Transport = TransportState<ChaChaPoly, Sha256>;

/// Versioned multi-client hub prologue domain, distinct from point-to-point v1.
pub const HUB_PROLOGUE_DOMAIN_V2: &[u8] = b"l2tunnel/noise-hub/v2\0";

/// Maximum server-assigned read-only debug + negotiated transport metadata bytes
/// carried encrypted inside Message 2.
pub const MAX_HUB_RESPONSE_METADATA: usize = 320;

const HUB_MAX_RESPONSE_BYTES: usize = RESPONSE_BYTES + MAX_HUB_RESPONSE_METADATA;
const HUB_CONFIRM_BODY: usize = 8 + 1 + 16 + 32 + 32;
const HUB_CONFIRM_BYTES: usize = HUB_CONFIRM_BODY + 16;

/// Public server-side context bound into the hub v2 prologue (independent of client key).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubBinding {
    /// Fresh logical session identity agreed by the enclosing bootstrap protocol.
    pub session: SessionId,
    /// Server configuration/capability digest.
    pub configuration: [u8; 32],
    /// Selected carrier/appearance digest.
    pub carrier: [u8; 32],
    /// Outer handshake or transport binding digest.
    pub outer: [u8; 32],
}

/// Immutable hub handshake configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubConfig {
    /// Required Noise pattern (`Ik` or `IkPsk2`); never downgraded by peer bytes.
    pub profile: Profile,
    /// Shared session/carrier binding.
    pub binding: HubBinding,
    /// Original absolute handshake deadline.
    pub deadline: Time,
}

/// Per-peer trust & policy material resolved by the responder after decrypting M1.
pub struct PeerAdmission {
    /// Per-peer optional PSK (required when `HubConfig.profile == Profile::IkPsk2`).
    pub psk: Option<Psk>,
    /// Server-enforced policy digest bound into both confirmations.
    pub policy_digest: [u8; 32],
    /// Optional read-only server-assigned debug metadata encrypted inside M2.
    pub response_metadata: Vec<u8>,
}

fn build_hub_prologue(profile: Profile, binding: HubBinding, responder_public: PeerKey) -> Vec<u8> {
    let mut prologue = Vec::with_capacity(HUB_PROLOGUE_DOMAIN_V2.len() + 1 + 16 + 4 * 32);
    prologue.extend_from_slice(HUB_PROLOGUE_DOMAIN_V2);
    prologue.push(match profile {
        Profile::Ik => 1,
        Profile::IkPsk2 => 2,
    });
    prologue.extend_from_slice(&binding.session.0);
    for field in [
        binding.configuration,
        binding.carrier,
        binding.outer,
        responder_public.0,
    ] {
        prologue.extend_from_slice(&field);
    }
    prologue
}

fn confirmation_plaintext(
    sender: Role,
    session: SessionId,
    transcript: [u8; 32],
    policy_digest: [u8; 32],
) -> [u8; HUB_CONFIRM_BODY] {
    let mut body = [0u8; HUB_CONFIRM_BODY];
    body[..8].copy_from_slice(CONTEXT_CONFIRM_DOMAIN);
    body[8] = if sender == Role::Initiator { 1 } else { 2 };
    body[9..25].copy_from_slice(&session.0);
    body[25..57].copy_from_slice(&transcript);
    body[57..89].copy_from_slice(&policy_digest);
    let _ = CONFIRM_DOMAIN;
    body
}

/// Multi-client hub initiator (client connecting to a multi-client server).
pub struct HubInitiator {
    config: HubConfig,
    server_key: PeerKey,
    now: Time,
    noise: Option<Noise>,
    transport: Option<Transport>,
    transcript: [u8; 32],
    policy_digest: Option<[u8; 32]>,
    initiation_payload: Vec<u8>,
    response_metadata: Vec<u8>,
    sent_initiation: Option<Vec<u8>>,
    received_response: Option<Vec<u8>>,
    sent_confirmation: Option<Vec<u8>>,
    verified_confirmation: bool,
    retired: bool,
}

impl HubInitiator {
    /// Construct a hub v2 client handshake targeting `server_key`.
    pub fn new(
        config: HubConfig,
        local: LocalSecret,
        server_key: PeerKey,
        psk: Option<Psk>,
        now: Time,
        entropy: &mut impl Entropy,
    ) -> Result<Self, Error> {
        if now >= config.deadline {
            return Err(Error::Deadline);
        }
        if matches!(config.profile, Profile::IkPsk2) != psk.is_some() {
            return Err(Error::Configuration);
        }
        let local_public = local.public_key();
        if local_public == server_key {
            return Err(Error::Configuration);
        }
        let static_secret = SensitiveByteArray::new(*local.0);
        CheckedX25519::dh(&static_secret, &server_key.0).map_err(|_| Error::Authentication)?;
        let mut ephemeral = Zeroizing::new([0u8; 32]);
        entropy.fill(&mut ephemeral).map_err(|_| Error::Entropy)?;
        let ephemeral_secret = SensitiveByteArray::new(*ephemeral);
        let ephemeral_public = CheckedX25519::pubkey(&ephemeral_secret);

        let prologue = build_hub_prologue(config.profile, config.binding, server_key);
        let pattern = match config.profile {
            Profile::Ik => noise_ik(),
            Profile::IkPsk2 => noise_ik_psk2(),
        };
        let mut noise = Noise::new(
            pattern,
            &prologue,
            true,
            Some(KeyPair::new(local_public.0, static_secret)),
            Some(KeyPair::new(ephemeral_public, ephemeral_secret)),
            Some(server_key.0),
            None,
        )
        .map_err(|_| Error::Crypto)?;
        if let Some(psk) = psk {
            noise.push_psk(&psk.0[..]);
        }
        Ok(Self {
            config,
            server_key,
            now,
            noise: Some(noise),
            transport: None,
            transcript: [0u8; 32],
            policy_digest: None,
            initiation_payload: Vec::new(),
            response_metadata: Vec::new(),
            sent_initiation: None,
            received_response: None,
            sent_confirmation: None,
            verified_confirmation: false,
            retired: false,
        })
    }

    /// Attach an optional encrypted initiation payload before writing Message 1.
    pub fn set_initiation_payload(&mut self, payload: &[u8]) -> Result<(), Error> {
        if self.retired || self.sent_initiation.is_some() || payload.len() > MAX_INITIATION_PAYLOAD
        {
            return Err(Error::Configuration);
        }
        self.initiation_payload = payload.to_vec();
        Ok(())
    }

    /// Server-assigned read-only debug metadata received encrypted inside Message 2.
    pub fn response_metadata(&self) -> &[u8] {
        &self.response_metadata
    }

    /// Bind the policy digest derived from the received server metadata before writing/reading confirmation.
    pub fn set_policy_digest(&mut self, digest: [u8; 32]) -> Result<(), Error> {
        if self.retired
            || self.policy_digest.is_some()
            || self.sent_confirmation.is_some()
            || self.received_response.is_none()
        {
            return Err(Error::State);
        }
        self.policy_digest = Some(digest);
        Ok(())
    }

    /// Authenticated Noise handshake hash once Message 2 has been accepted.
    pub fn transcript(&self) -> Option<[u8; 32]> {
        self.transport.as_ref().map(|_| self.transcript)
    }

    /// Whether both directions of confirmation have completed.
    pub fn is_complete(&self) -> bool {
        !self.retired && self.sent_confirmation.is_some() && self.verified_confirmation
    }

    fn check(&mut self, now: Time) -> Result<(), Error> {
        if self.retired {
            return Err(Error::State);
        }
        if now < self.now || now >= self.config.deadline {
            return self.fail(Error::Deadline);
        }
        self.now = now;
        Ok(())
    }

    fn fail<T>(&mut self, error: Error) -> Result<T, Error> {
        self.retired = true;
        self.noise = None;
        self.transport = None;
        Err(error)
    }

    /// Emit Message 1 (`Initiation`).
    pub fn write_initiation(&mut self, now: Time, output: &mut [u8]) -> Result<Flight, Error> {
        self.check(now)?;
        if let Some(saved) = &self.sent_initiation {
            let dst = output.get_mut(..saved.len()).ok_or(Error::OutputTooSmall)?;
            dst.copy_from_slice(saved);
            return Ok(Flight {
                kind: FlightKind::Initiation,
                bytes: saved.len(),
            });
        }
        let expected = INITIATION_BYTES + self.initiation_payload.len();
        let dst = output.get_mut(..expected).ok_or(Error::OutputTooSmall)?;
        let written = match self
            .noise
            .as_mut()
            .ok_or(Error::State)?
            .write_message(&self.initiation_payload, dst)
        {
            Ok(n) if n == expected => n,
            _ => return self.fail(Error::Crypto),
        };
        self.sent_initiation = Some(dst[..written].to_vec());
        Ok(Flight {
            kind: FlightKind::Initiation,
            bytes: written,
        })
    }

    /// Process Message 2 (`Response`) from the server and extract read-only debug metadata.
    pub fn read_response(&mut self, now: Time, bytes: &[u8]) -> Result<ReadOutcome, Error> {
        self.check(now)?;
        if !(RESPONSE_BYTES..=HUB_MAX_RESPONSE_BYTES).contains(&bytes.len()) {
            return self.fail(Error::Length);
        }
        if let Some(saved) = &self.received_response {
            return if saved.as_slice() == bytes {
                Ok(ReadOutcome::Duplicate)
            } else {
                self.fail(Error::Conflict)
            };
        }
        if self.sent_initiation.is_none() {
            return self.fail(Error::State);
        }
        let meta_len = bytes.len() - RESPONSE_BYTES;
        let mut metadata = vec![0u8; meta_len];
        let read_res = match self.noise.as_mut() {
            Some(noise) => noise.read_message(bytes, &mut metadata),
            None => return self.fail(Error::State),
        };
        match read_res {
            Ok(n) if n == meta_len => {}
            _ => return self.fail(Error::Authentication),
        }
        let noise = self.noise.take().ok_or(Error::State)?;
        if !noise.is_finished() || noise.get_remote_static() != Some(self.server_key.0) {
            return self.fail(Error::Authentication);
        }
        let transport = match noise.finalize() {
            Ok(t) => t,
            Err(_) => return self.fail(Error::Crypto),
        };
        self.transcript
            .copy_from_slice(transport.get_handshake_hash().as_slice());
        self.transport = Some(transport);
        self.response_metadata = metadata;
        self.received_response = Some(bytes.to_vec());
        Ok(ReadOutcome::Accepted)
    }

    /// Emit encrypted client confirmation binding `(session, transcript, policy_digest)`.
    pub fn write_confirmation(&mut self, now: Time, output: &mut [u8]) -> Result<Flight, Error> {
        self.check(now)?;
        if let Some(saved) = &self.sent_confirmation {
            let dst = output.get_mut(..saved.len()).ok_or(Error::OutputTooSmall)?;
            dst.copy_from_slice(saved);
            return Ok(Flight {
                kind: FlightKind::Confirmation,
                bytes: saved.len(),
            });
        }
        let policy_digest = self.policy_digest.unwrap_or([0u8; 32]);
        let dst = output
            .get_mut(..HUB_CONFIRM_BYTES)
            .ok_or(Error::OutputTooSmall)?;
        let body = confirmation_plaintext(
            Role::Initiator,
            self.config.binding.session,
            self.transcript,
            policy_digest,
        );
        let written = match self
            .transport
            .as_mut()
            .ok_or(Error::State)?
            .send(&body, dst)
        {
            Ok(n) if n == HUB_CONFIRM_BYTES => n,
            _ => return self.fail(Error::Crypto),
        };
        self.sent_confirmation = Some(dst[..written].to_vec());
        Ok(Flight {
            kind: FlightKind::Confirmation,
            bytes: written,
        })
    }

    /// Verify encrypted server confirmation.
    pub fn read_confirmation(&mut self, now: Time, bytes: &[u8]) -> Result<ReadOutcome, Error> {
        self.check(now)?;
        if bytes.len() != HUB_CONFIRM_BYTES {
            return self.fail(Error::Length);
        }
        if self.verified_confirmation {
            return Ok(ReadOutcome::Duplicate);
        }
        let policy_digest = self.policy_digest.unwrap_or([0u8; 32]);
        let expected = confirmation_plaintext(
            Role::Responder,
            self.config.binding.session,
            self.transcript,
            policy_digest,
        );
        let mut plain = [0u8; HUB_CONFIRM_BODY];
        let ok = match self.transport.as_mut() {
            Some(transport) => matches!(
                transport.receive(bytes, &mut plain),
                Ok(n) if n == HUB_CONFIRM_BODY && plain == expected
            ),
            None => return self.fail(Error::State),
        };
        if !ok {
            return self.fail(Error::Authentication);
        }
        self.verified_confirmation = true;
        Ok(ReadOutcome::Accepted)
    }

    /// Consume the completed handshake and emit split session keys + confirmation cache.
    pub fn finish_with_confirmation(mut self, now: Time) -> Result<Established, Error> {
        self.check(now)?;
        if !self.is_complete() {
            return Err(Error::State);
        }
        let saved = self.sent_confirmation.take().ok_or(Error::State)?;
        let confirmation = build_confirmation_cache(&saved, self.config.deadline, self.now)?;
        let root = finalize_root(
            self.transport.take().ok_or(Error::State)?,
            self.config.binding.session,
            self.transcript,
            Role::Initiator,
        )?;
        Ok(Established { root, confirmation })
    }
}

impl Drop for HubInitiator {
    fn drop(&mut self) {
        self.noise = None;
        self.transport = None;
        if let Some(v) = &mut self.sent_initiation {
            v.zeroize();
        }
        if let Some(v) = &mut self.received_response {
            v.zeroize();
        }
        if let Some(v) = &mut self.sent_confirmation {
            v.zeroize();
        }
    }
}

/// Multi-client hub responder (server accepting arbitrary allowlisted peers on one listener).
pub struct HubResponder {
    config: HubConfig,
    local_public: PeerKey,
    now: Time,
    noise: Option<Noise>,
    transport: Option<Transport>,
    authenticated_peer: Option<PeerKey>,
    policy_digest: [u8; 32],
    transcript: [u8; 32],
    initiation_payload: Vec<u8>,
    response_metadata: Vec<u8>,
    received_initiation: Option<Vec<u8>>,
    sent_response: Option<Vec<u8>>,
    sent_confirmation: Option<Vec<u8>>,
    verified_confirmation: bool,
    retired: bool,
}

impl HubResponder {
    /// Construct a hub v2 responder without knowing which client is connecting yet.
    pub fn new(
        config: HubConfig,
        local: LocalSecret,
        now: Time,
        entropy: &mut impl Entropy,
    ) -> Result<Self, Error> {
        if now >= config.deadline {
            return Err(Error::Deadline);
        }
        let local_public = local.public_key();
        let static_secret = SensitiveByteArray::new(*local.0);
        let mut ephemeral = Zeroizing::new([0u8; 32]);
        entropy.fill(&mut ephemeral).map_err(|_| Error::Entropy)?;
        let ephemeral_secret = SensitiveByteArray::new(*ephemeral);
        let ephemeral_public = CheckedX25519::pubkey(&ephemeral_secret);

        let prologue = build_hub_prologue(config.profile, config.binding, local_public);
        let pattern = match config.profile {
            Profile::Ik => noise_ik(),
            Profile::IkPsk2 => noise_ik_psk2(),
        };
        let noise = Noise::new(
            pattern,
            &prologue,
            false,
            Some(KeyPair::new(local_public.0, static_secret)),
            Some(KeyPair::new(ephemeral_public, ephemeral_secret)),
            None,
            None,
        )
        .map_err(|_| Error::Crypto)?;
        Ok(Self {
            config,
            local_public,
            now,
            noise: Some(noise),
            transport: None,
            authenticated_peer: None,
            policy_digest: [0u8; 32],
            transcript: [0u8; 32],
            initiation_payload: Vec::new(),
            response_metadata: Vec::new(),
            received_initiation: None,
            sent_response: None,
            sent_confirmation: None,
            verified_confirmation: false,
            retired: false,
        })
    }

    /// Decrypt Message 1, discover the initiator's static [`PeerKey`], and resolve peer trust/policy.
    ///
    /// If `lookup` returns `None` (unknown/unauthorized peer), state is retired immediately with
    /// [`Error::Authentication`].
    pub fn read_initiation(
        &mut self,
        now: Time,
        bytes: &[u8],
        lookup: impl FnOnce(PeerKey, &[u8]) -> Option<PeerAdmission>,
    ) -> Result<(ReadOutcome, PeerKey), Error> {
        self.check(now)?;
        if !(INITIATION_BYTES..=MAX_INITIATION_BYTES).contains(&bytes.len()) {
            return self.fail(Error::Length);
        }
        if let Some(saved) = &self.received_initiation {
            return if saved.as_slice() == bytes {
                let peer = self.authenticated_peer.ok_or(Error::State)?;
                Ok((ReadOutcome::Duplicate, peer))
            } else {
                self.fail(Error::Conflict)
            };
        }
        let payload_len = bytes.len() - INITIATION_BYTES;
        let mut payload = vec![0u8; payload_len];
        let noise = match self.noise.as_mut() {
            Some(n) => n,
            None => return self.fail(Error::State),
        };
        match noise.read_message(bytes, &mut payload) {
            Ok(n) if n == payload_len => {}
            _ => return self.fail(Error::Authentication),
        }
        let Some(remote_static) = noise.get_remote_static() else {
            return self.fail(Error::Authentication);
        };
        let peer_key = PeerKey(remote_static);
        if peer_key == self.local_public {
            return self.fail(Error::Authentication);
        }
        let Some(admission) = lookup(peer_key, &payload) else {
            return self.fail(Error::Authentication);
        };
        if matches!(self.config.profile, Profile::IkPsk2) != admission.psk.is_some() {
            return self.fail(Error::Configuration);
        }
        if admission.response_metadata.len() > MAX_HUB_RESPONSE_METADATA {
            return self.fail(Error::Configuration);
        }
        if let Some(psk) = admission.psk {
            noise.push_psk(&psk.0[..]);
        }
        self.authenticated_peer = Some(peer_key);
        self.policy_digest = admission.policy_digest;
        self.initiation_payload = payload;
        self.response_metadata = admission.response_metadata;
        self.received_initiation = Some(bytes.to_vec());
        Ok((ReadOutcome::Accepted, peer_key))
    }

    /// Authenticated initiator X25519 key once Message 1 succeeded.
    pub fn peer_key(&self) -> Option<PeerKey> {
        self.authenticated_peer
    }

    /// Decrypted initiation payload received in Message 1.
    pub fn initiation_payload(&self) -> &[u8] {
        &self.initiation_payload
    }

    /// Handshake transcript hash once Message 2 has been emitted.
    pub fn transcript(&self) -> Option<[u8; 32]> {
        self.transport.as_ref().map(|_| self.transcript)
    }

    /// Whether both confirmation flights have completed.
    pub fn is_complete(&self) -> bool {
        !self.retired && self.sent_confirmation.is_some() && self.verified_confirmation
    }

    fn check(&mut self, now: Time) -> Result<(), Error> {
        if self.retired {
            return Err(Error::State);
        }
        if now < self.now || now >= self.config.deadline {
            return self.fail(Error::Deadline);
        }
        self.now = now;
        Ok(())
    }

    fn fail<T>(&mut self, error: Error) -> Result<T, Error> {
        self.retired = true;
        self.noise = None;
        self.transport = None;
        Err(error)
    }

    /// Emit Message 2 (`Response`) carrying encrypted read-only server-assigned debug metadata.
    pub fn write_response(&mut self, now: Time, output: &mut [u8]) -> Result<Flight, Error> {
        self.check(now)?;
        if let Some(saved) = &self.sent_response {
            let dst = output.get_mut(..saved.len()).ok_or(Error::OutputTooSmall)?;
            dst.copy_from_slice(saved);
            return Ok(Flight {
                kind: FlightKind::Response,
                bytes: saved.len(),
            });
        }
        if self.authenticated_peer.is_none() {
            return Err(Error::State);
        }
        let expected = RESPONSE_BYTES + self.response_metadata.len();
        let dst = output.get_mut(..expected).ok_or(Error::OutputTooSmall)?;
        let written = match self
            .noise
            .as_mut()
            .ok_or(Error::State)?
            .write_message(&self.response_metadata, dst)
        {
            Ok(n) if n == expected => n,
            _ => return self.fail(Error::Crypto),
        };
        let noise = self.noise.take().ok_or(Error::State)?;
        if !noise.is_finished() {
            return self.fail(Error::Crypto);
        }
        let transport = match noise.finalize() {
            Ok(t) => t,
            Err(_) => return self.fail(Error::Crypto),
        };
        self.transcript
            .copy_from_slice(transport.get_handshake_hash().as_slice());
        self.transport = Some(transport);
        self.sent_response = Some(dst[..written].to_vec());
        Ok(Flight {
            kind: FlightKind::Response,
            bytes: written,
        })
    }

    /// Emit server confirmation flight.
    pub fn write_confirmation(&mut self, now: Time, output: &mut [u8]) -> Result<Flight, Error> {
        self.check(now)?;
        if let Some(saved) = &self.sent_confirmation {
            let dst = output.get_mut(..saved.len()).ok_or(Error::OutputTooSmall)?;
            dst.copy_from_slice(saved);
            return Ok(Flight {
                kind: FlightKind::Confirmation,
                bytes: saved.len(),
            });
        }
        let dst = output
            .get_mut(..HUB_CONFIRM_BYTES)
            .ok_or(Error::OutputTooSmall)?;
        let body = confirmation_plaintext(
            Role::Responder,
            self.config.binding.session,
            self.transcript,
            self.policy_digest,
        );
        let written = match self
            .transport
            .as_mut()
            .ok_or(Error::State)?
            .send(&body, dst)
        {
            Ok(n) if n == HUB_CONFIRM_BYTES => n,
            _ => return self.fail(Error::Crypto),
        };
        self.sent_confirmation = Some(dst[..written].to_vec());
        Ok(Flight {
            kind: FlightKind::Confirmation,
            bytes: written,
        })
    }

    /// Verify client confirmation flight.
    pub fn read_confirmation(&mut self, now: Time, bytes: &[u8]) -> Result<ReadOutcome, Error> {
        self.check(now)?;
        if bytes.len() != HUB_CONFIRM_BYTES {
            return self.fail(Error::Length);
        }
        if self.verified_confirmation {
            return Ok(ReadOutcome::Duplicate);
        }
        let expected = confirmation_plaintext(
            Role::Initiator,
            self.config.binding.session,
            self.transcript,
            self.policy_digest,
        );
        let mut plain = [0u8; HUB_CONFIRM_BODY];
        let ok = match self.transport.as_mut() {
            Some(transport) => matches!(
                transport.receive(bytes, &mut plain),
                Ok(n) if n == HUB_CONFIRM_BODY && plain == expected
            ),
            None => return self.fail(Error::State),
        };
        if !ok {
            return self.fail(Error::Authentication);
        }
        self.verified_confirmation = true;
        Ok(ReadOutcome::Accepted)
    }

    /// Consume the completed handshake and emit split session keys + confirmation cache.
    pub fn finish_with_confirmation(mut self, now: Time) -> Result<Established, Error> {
        self.check(now)?;
        if !self.is_complete() {
            return Err(Error::State);
        }
        let saved = self.sent_confirmation.take().ok_or(Error::State)?;
        let confirmation = build_confirmation_cache(&saved, self.config.deadline, self.now)?;
        let root = finalize_root(
            self.transport.take().ok_or(Error::State)?,
            self.config.binding.session,
            self.transcript,
            Role::Responder,
        )?;
        Ok(Established { root, confirmation })
    }
}

impl Drop for HubResponder {
    fn drop(&mut self) {
        self.noise = None;
        self.transport = None;
        if let Some(v) = &mut self.received_initiation {
            v.zeroize();
        }
        if let Some(v) = &mut self.sent_response {
            v.zeroize();
        }
        if let Some(v) = &mut self.sent_confirmation {
            v.zeroize();
        }
    }
}

fn build_confirmation_cache(
    saved: &[u8],
    deadline: Time,
    now: Time,
) -> Result<ConfirmationCache, Error> {
    if saved.len() != HUB_CONFIRM_BYTES || saved.len() > CONTEXT_CONFIRM_BYTES {
        return Err(Error::Crypto);
    }
    let mut ciphertext = Zeroizing::new([0u8; CONTEXT_CONFIRM_BYTES]);
    ciphertext[..saved.len()].copy_from_slice(saved);
    Ok(ConfirmationCache {
        ciphertext,
        length: saved.len(),
        deadline,
        now,
        retired: false,
    })
}

fn finalize_root(
    transport: Transport,
    session: SessionId,
    transcript: [u8; 32],
    role: Role,
) -> Result<SessionRoot, Error> {
    let states = transport.take();
    let (forward, forward_nonce) = states.initiator_to_responder.take();
    let (reverse, reverse_nonce) = states.responder_to_initiator.take();
    if forward_nonce != 1 || reverse_nonce != 1 {
        return Err(Error::Crypto);
    }
    let mut forward_owned = Zeroizing::new([0u8; 32]);
    let mut reverse_owned = Zeroizing::new([0u8; 32]);
    forward_owned.copy_from_slice(forward.as_slice());
    reverse_owned.copy_from_slice(reverse.as_slice());
    drop((forward, reverse));
    SessionRoot::from_split_keys(
        forward_owned,
        reverse_owned,
        SessionBinding {
            session,
            transcript,
        },
        role,
    )
    .map_err(|_| Error::Protection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EntropyError;

    struct FixedEntropy(u8);
    impl Entropy for FixedEntropy {
        fn fill(&mut self, dst: &mut [u8; 32]) -> Result<(), EntropyError> {
            dst.fill(self.0);
            self.0 = self.0.wrapping_add(17);
            Ok(())
        }
    }

    fn hub_config(profile: Profile, session_byte: u8) -> HubConfig {
        HubConfig {
            profile,
            binding: HubBinding {
                session: SessionId([session_byte; 16]),
                configuration: [0x11; 32],
                carrier: [0x22; 32],
                outer: [0x33; 32],
            },
            deadline: Time(10_000_000),
        }
    }

    #[test]
    fn single_responder_authenticates_multiple_distinct_ik_and_ikpsk2_peers() -> Result<(), Error> {
        let server_secret_bytes = [0x41u8; 32];
        let server_pub = LocalSecret::new(Zeroizing::new(server_secret_bytes)).public_key();
        let clients = [
            (
                [0x10u8; 32],
                [0xa1u8; 32],
                [0x01u8; 32],
                b"vni=10010".as_slice(),
            ),
            (
                [0x20u8; 32],
                [0xb2u8; 32],
                [0x02u8; 32],
                b"vni=20020".as_slice(),
            ),
            (
                [0x30u8; 32],
                [0xc3u8; 32],
                [0x03u8; 32],
                b"l3=10.231.0.10".as_slice(),
            ),
        ];

        for profile in [Profile::Ik, Profile::IkPsk2] {
            for (idx, &(cli_bytes, psk_bytes, policy_digest, meta)) in clients.iter().enumerate() {
                let cfg = hub_config(profile, (idx + 1) as u8);
                let cli_secret = LocalSecret::new(Zeroizing::new(cli_bytes));
                let cli_pub = cli_secret.public_key();
                let srv_secret = LocalSecret::new(Zeroizing::new(server_secret_bytes));
                let mut cli_rng = FixedEntropy(0x50 + idx as u8);
                let mut srv_rng = FixedEntropy(0x90 + idx as u8);

                let cli_psk =
                    matches!(profile, Profile::IkPsk2).then(|| Psk::new(Zeroizing::new(psk_bytes)));
                let mut client = HubInitiator::new(
                    cfg,
                    cli_secret,
                    server_pub,
                    cli_psk,
                    Time(100),
                    &mut cli_rng,
                )?;
                let mut server = HubResponder::new(cfg, srv_secret, Time(100), &mut srv_rng)?;

                let mut m1 = [0u8; MAX_INITIATION_BYTES];
                let f1 = client.write_initiation(Time(110), &mut m1)?;
                let (outcome, learned_key) =
                    server.read_initiation(Time(120), &m1[..f1.bytes], |k, _| {
                        if k == cli_pub {
                            Some(PeerAdmission {
                                psk: matches!(profile, Profile::IkPsk2)
                                    .then(|| Psk::new(Zeroizing::new(psk_bytes))),
                                policy_digest,
                                response_metadata: meta.to_vec(),
                            })
                        } else {
                            None
                        }
                    })?;
                assert_eq!(outcome, ReadOutcome::Accepted);
                assert_eq!(learned_key, cli_pub);

                let mut m2 = [0u8; HUB_MAX_RESPONSE_BYTES];
                let f2 = server.write_response(Time(130), &mut m2)?;
                assert_eq!(
                    client.read_response(Time(140), &m2[..f2.bytes])?,
                    ReadOutcome::Accepted
                );
                assert_eq!(client.response_metadata(), meta);
                client.set_policy_digest(policy_digest)?;

                let mut c_conf = [0u8; HUB_CONFIRM_BYTES];
                let mut s_conf = [0u8; HUB_CONFIRM_BYTES];
                let fc = client.write_confirmation(Time(150), &mut c_conf)?;
                let fs = server.write_confirmation(Time(155), &mut s_conf)?;
                assert_eq!(
                    server.read_confirmation(Time(160), &c_conf[..fc.bytes])?,
                    ReadOutcome::Accepted
                );
                assert_eq!(
                    client.read_confirmation(Time(165), &s_conf[..fs.bytes])?,
                    ReadOutcome::Accepted
                );
                assert!(client.is_complete() && server.is_complete());
                assert_eq!(client.transcript(), server.transcript());
                let _ = client.finish_with_confirmation(Time(170))?;
                let _ = server.finish_with_confirmation(Time(170))?;
            }
        }
        Ok(())
    }

    #[test]
    fn responder_rejects_unknown_peer_and_wrong_psk() -> Result<(), Error> {
        let server_secret_bytes = [0x41u8; 32];
        let server_pub = LocalSecret::new(Zeroizing::new(server_secret_bytes)).public_key();
        let cfg = hub_config(Profile::IkPsk2, 9);
        let mut cli_rng = FixedEntropy(0x12);
        let mut srv_rng = FixedEntropy(0x34);

        let cli_secret = LocalSecret::new(Zeroizing::new([0x77u8; 32]));
        let mut client = HubInitiator::new(
            cfg,
            cli_secret,
            server_pub,
            Some(Psk::new(Zeroizing::new([0xaa; 32]))),
            Time(10),
            &mut cli_rng,
        )?;
        let mut server = HubResponder::new(
            cfg,
            LocalSecret::new(Zeroizing::new(server_secret_bytes)),
            Time(10),
            &mut srv_rng,
        )?;
        let mut m1 = [0u8; MAX_INITIATION_BYTES];
        let f1 = client.write_initiation(Time(20), &mut m1)?;
        // Unknown peer rejected immediately on M1.
        assert_eq!(
            server.read_initiation(Time(30), &m1[..f1.bytes], |_, _| None),
            Err(Error::Authentication)
        );

        // Wrong per-peer PSK fails M2 authentication on client.
        let mut server2 = HubResponder::new(
            cfg,
            LocalSecret::new(Zeroizing::new(server_secret_bytes)),
            Time(10),
            &mut srv_rng,
        )?;
        let _ = server2.read_initiation(Time(30), &m1[..f1.bytes], |_, _| {
            Some(PeerAdmission {
                psk: Some(Psk::new(Zeroizing::new([0xbb; 32]))),
                policy_digest: [0x55; 32],
                response_metadata: Vec::new(),
            })
        })?;
        let mut m2 = [0u8; HUB_MAX_RESPONSE_BYTES];
        let f2 = server2.write_response(Time(40), &mut m2)?;
        assert_eq!(
            client.read_response(Time(50), &m2[..f2.bytes]),
            Err(Error::Authentication)
        );
        Ok(())
    }
}
