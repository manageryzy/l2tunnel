use super::*;
use std::collections::{BTreeMap, VecDeque};

const ADMISSION_DOMAIN: &[u8] = b"l2tunnel/openvpn-like/admission/v1\0";
const COOKIE_DOMAIN: &[u8] = b"l2tunnel/openvpn-like/cookie/v1\0";
const HELLO_V1_TYPE: u8 = 1;
const RETRY_TYPE: u8 = 2;
const ECHO_TYPE: u8 = 3;
const HELLO_V2_TYPE: u8 = 5;
const MAX_IDEMPOTENT_HELLO_RETRIES: u8 = 4;

/// Bounded wall-clock replay window for timestamped `HelloV2` frames.
///
/// Rejects legacy untimestamped `Hello` frames, cross-IP replays, delayed replays
/// (e.g. multi-minute to multi-day replays), and post-restart replays outside
/// `±max_skew_secs`. Pure library: callers inject UTC seconds at the runtime boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelloReplayPolicy {
    /// Maximum allowed absolute wall-clock skew in seconds (`1..=3600`).
    pub max_skew_secs: u64,
    /// Maximum distinct validated client nonces retained over the `2 * max_skew_secs` window (`1..=65536`).
    pub seen_capacity: usize,
}

impl HelloReplayPolicy {
    /// Default hardened replay policy (`±120 s` skew window, `2048` nonce memory).
    pub const fn default_hardened() -> Self {
        Self {
            max_skew_secs: 120,
            seen_capacity: 2048,
        }
    }

    fn validate(self) -> Result<(), Error> {
        if !(1..=3600).contains(&self.max_skew_secs) || !(1..=65536).contains(&self.seen_capacity) {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct SeenHello {
    peer: SocketAddr,
    client_ts: u64,
    first_seen_mono: Duration,
    retries: u8,
}

/// Bounded admission counters; no secret material or untrusted payloads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GateStatistics {
    /// Exact valid request bytes eligible for a stateless response.
    pub validated_request_bytes: u64,
    /// Actual Retry payload bytes emitted, always at most eligible request bytes.
    pub response_bytes: u64,
    /// Pending or quarantined cookie count.
    pub retained_sessions: usize,
}

/// Opaque one-use proof of admission and return-path validation, NOT TLS membership.
pub struct PathTicket {
    pub(super) config: Config,
    pub(super) session: [u8; 16],
    pub(super) role: u8,
    pub(super) send_key: Secret,
    pub(super) receive_key: Secret,
    pub(super) deadline: Duration,
}
impl PathTicket {
    /// Public, domain-separated bootstrap identifier; not the final TLS session ID.
    pub fn session(&self) -> [u8; 16] {
        self.session
    }
    /// Original local bootstrap deadline, never renewed by a replay.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }
}

/// Server result; only Retry requests output and only Accepted allocates an engine.
// The bounded 424-byte ticket stays inline; do not heap-allocate gate results.
#[allow(clippy::large_enum_variant)]
pub enum GateEvent {
    /// Malformed, unauthenticated, stale, over-budget or wrong-context input.
    Ignored,
    /// One fixed-size stateless response, no larger than its valid request.
    Retry(GateFrame),
    /// First successfully verified Echo for this pending session.
    Accepted(PathTicket),
    /// Exact duplicate Echo for an existing pending session; no new ticket/deadline.
    Duplicate([u8; 16]),
}

struct Entry {
    session: [u8; 16],
    echo: GateFrame,
    deadline: Duration,
    expires: Duration,
    finished: bool,
}

/// Fixed-peer stateless cookie gate with bounded live/quarantined state.
pub struct ServerGate {
    config: Config,
    profile: [u8; 32],
    admission: Secret,
    cookie: Secret,
    entries: BTreeMap<[u8; 16], Entry>,
    replay_policy: Option<HelloReplayPolicy>,
    seen_hellos: BTreeMap<[u8; 16], SeenHello>,
    seen_order: VecDeque<([u8; 16], u64)>,
    last_now: Duration,
    interval_at: Duration,
    responses_left: u32,
    statistics: GateStatistics,
}

impl ServerGate {
    /// Create one fixed-key/tuple gate; a listener must separately bound all such gates.
    pub fn new(
        config: Config,
        admission: Secret,
        cookie: Secret,
        now: Duration,
    ) -> Result<Self, Error> {
        let profile = config.profile_digest()?;
        micros(now)?;
        Ok(Self {
            config,
            profile,
            admission,
            cookie,
            entries: BTreeMap::new(),
            replay_policy: None,
            seen_hellos: BTreeMap::new(),
            seen_order: VecDeque::new(),
            last_now: now,
            interval_at: now,
            responses_left: config.gate_responses,
            statistics: GateStatistics::default(),
        })
    }

    /// Create a server gate enforcing a bounded timestamped `HelloV2` replay policy.
    pub fn with_replay_policy(
        config: Config,
        admission: Secret,
        cookie: Secret,
        now: Duration,
        policy: HelloReplayPolicy,
    ) -> Result<Self, Error> {
        policy.validate()?;
        let mut gate = Self::new(config, admission, cookie, now)?;
        gate.replay_policy = Some(policy);
        Ok(gate)
    }

    /// Enable or disable the bounded `HelloV2` wall-clock replay policy.
    pub fn set_replay_policy(&mut self, policy: Option<HelloReplayPolicy>) -> Result<(), Error> {
        if let Some(p) = policy {
            p.validate()?;
        }
        self.replay_policy = policy;
        Ok(())
    }

    /// Active `HelloV2` wall-clock replay policy, if configured.
    pub fn replay_policy(&self) -> Option<HelloReplayPolicy> {
        self.replay_policy
    }

    /// Validate one exact record before creating pending state. Invalid peer input is silent.
    /// `server_nonce` must be fresh unpredictable nonzero bytes when producing a Retry.
    pub fn receive(
        &mut self,
        peer: SocketAddr,
        bytes: &[u8],
        server_nonce: [u8; 16],
        now: Duration,
    ) -> Result<GateEvent, Error> {
        self.receive_with_wall_time(peer, bytes, server_nonce, now, None)
    }

    /// Validate one exact record with an injected UTC wall-clock timestamp (`wall_time_secs`)
    /// for `HelloV2` replay filtering.
    ///
    /// When [`HelloReplayPolicy`] is active, untimestamped `Hello` v1 frames, out-of-window
    /// timestamps, cross-IP replays, and post-handshake delayed replays are silently ignored.
    pub fn receive_with_wall_time(
        &mut self,
        peer: SocketAddr,
        bytes: &[u8],
        server_nonce: [u8; 16],
        now: Duration,
        wall_time_secs: Option<u64>,
    ) -> Result<GateEvent, Error> {
        self.check_time(now)?;
        let Some(frame) = parse(bytes, &self.admission, self.config, self.profile) else {
            return Ok(GateEvent::Ignored);
        };
        let peer_ok = if self.config.path.is_dynamic_client() {
            peer.is_ipv4() == self.config.path.server.is_ipv4()
                && peer.port() != 0
                && !peer.ip().is_unspecified()
                && !peer.ip().is_multicast()
        } else {
            peer == self.config.path.client
        };
        if !peer_ok || !matches!(frame[2], HELLO_V1_TYPE | ECHO_TYPE | HELLO_V2_TYPE) {
            return Ok(GateEvent::Ignored);
        }
        // Bind the stateless return-path cookie to the observed source endpoint so
        // dynamic NAT clients still prove return-path reachability at their actual (ip, port).
        let cookie_path = Path {
            client: peer,
            server: self.config.path.server,
        };
        self.last_now = now;
        self.prune(now);
        let nonce = array16(&frame[8..24]);
        if matches!(frame[2], HELLO_V1_TYPE | HELLO_V2_TYPE) {
            let is_v2 = frame[2] == HELLO_V2_TYPE;
            let reserved_ok = if is_v2 {
                frame[24..40] == [0; 16]
            } else {
                frame[24..48] == [0; 24]
            };
            if !reserved_ok
                || frame[80..112] != [0; 32]
                || self.entries.contains_key(&nonce)
                || self.entries.len() >= self.config.pending_sessions
            {
                return Ok(GateEvent::Ignored);
            }
            if let Some(policy) = self.replay_policy {
                if !is_v2 {
                    return Ok(GateEvent::Ignored);
                }
                let server_ts = wall_time_secs.ok_or(Error::Configuration)?;
                let client_ts = u64::from_be_bytes(array8(&frame[40..48]));
                if client_ts == 0 || server_ts.abs_diff(client_ts) > policy.max_skew_secs {
                    return Ok(GateEvent::Ignored);
                }
                self.prune_seen_hellos(server_ts, policy.max_skew_secs);
                if let Some(seen) = self.seen_hellos.get_mut(&nonce) {
                    let within_handshake = now
                        .checked_sub(seen.first_seen_mono)
                        .is_some_and(|dt| dt < self.config.handshake_timeout);
                    if seen.peer != peer
                        || seen.client_ts != client_ts
                        || !within_handshake
                        || seen.retries >= MAX_IDEMPOTENT_HELLO_RETRIES
                    {
                        return Ok(GateEvent::Ignored);
                    }
                    seen.retries = seen.retries.saturating_add(1);
                } else {
                    if self.seen_hellos.len() >= policy.seen_capacity
                        && let Some((evict_nonce, _)) = self.seen_order.pop_front()
                    {
                        self.seen_hellos.remove(&evict_nonce);
                    }
                    self.seen_hellos.insert(
                        nonce,
                        SeenHello {
                            peer,
                            client_ts,
                            first_seen_mono: now,
                            retries: 1,
                        },
                    );
                    self.seen_order.push_back((nonce, server_ts));
                }
            }
            if server_nonce == [0; 16] {
                return Err(Error::Nonce);
            }
            let expires = add(now, self.config.cookie_ttl)?;
            let eligible = self
                .statistics
                .validated_request_bytes
                .checked_add(GATE_BYTES as u64)
                .ok_or(Error::CounterExhausted)?;
            if now
                .checked_sub(self.interval_at)
                .is_some_and(|elapsed| elapsed >= self.config.interval)
            {
                self.interval_at = now;
                self.responses_left = self.config.gate_responses;
            }
            self.statistics.validated_request_bytes = eligible;
            self.last_now = now;
            if self.responses_left == 0 {
                return Ok(GateEvent::Ignored);
            }
            let response_bytes = self
                .statistics
                .response_bytes
                .checked_add(GATE_BYTES as u64)
                .ok_or(Error::CounterExhausted)?;
            let mut retry = frame;
            retry[0] = 8 << 3;
            retry[2] = RETRY_TYPE;
            retry[24..40].copy_from_slice(&server_nonce);
            retry[40..48].copy_from_slice(&micros(expires)?.to_be_bytes());
            let cookie = mac(&self.cookie, COOKIE_DOMAIN, &retry[..80], cookie_path);
            retry[80..112].copy_from_slice(&cookie);
            sign(&mut retry, &self.admission, self.config.path);
            self.responses_left -= 1;
            self.statistics.response_bytes = response_bytes;
            return Ok(GateEvent::Retry(retry));
        }
        if frame[24..40] == [0; 16] {
            return Ok(GateEvent::Ignored);
        }
        let expires = Duration::from_micros(u64::from_be_bytes(array8(&frame[40..48])));
        let Some(issued) = expires.checked_sub(self.config.cookie_ttl) else {
            return Ok(GateEvent::Ignored);
        };
        if issued > now || now >= expires {
            return Ok(GateEvent::Ignored);
        }
        let mut retry = frame;
        retry[0] = 8 << 3;
        retry[2] = RETRY_TYPE;
        if !verify_mac(
            &self.cookie,
            COOKIE_DOMAIN,
            &retry[..80],
            cookie_path,
            &frame[80..112],
        ) {
            return Ok(GateEvent::Ignored);
        }
        if let Some(entry) = self.entries.get(&nonce) {
            return Ok(if entry.echo == frame && !entry.finished {
                GateEvent::Duplicate(entry.session)
            } else {
                GateEvent::Ignored
            });
        }
        if self.entries.len() >= self.config.pending_sessions {
            return Ok(GateEvent::Ignored);
        }
        let deadline = add(issued, self.config.handshake_timeout)?;
        let ticket = ticket(self.config, &self.admission, &frame, 1, deadline)?;
        if let Some(seen) = self.seen_hellos.get_mut(&nonce) {
            // Once Echo is accepted, replaying its HelloV2 never triggers another Retry.
            seen.retries = u8::MAX;
        }
        self.entries.insert(
            nonce,
            Entry {
                session: ticket.session,
                echo: frame,
                deadline,
                expires,
                finished: false,
            },
        );
        self.statistics.retained_sessions = self.entries.len();
        self.last_now = now;
        Ok(GateEvent::Accepted(ticket))
    }

    /// Mark the caller-owned pending engine finished; retain replay quarantine until expiry.
    pub fn finish(&mut self, session: [u8; 16], now: Duration) -> Result<(), Error> {
        self.check_time(now)?;
        for entry in self.entries.values_mut() {
            if entry.session == session {
                entry.finished = true;
            }
        }
        self.prune(now);
        self.last_now = now;
        Ok(())
    }

    /// Remove only expired deadlines/quarantine; scans at most configured pending count.
    pub fn expire(&mut self, now: Duration) -> Result<(), Error> {
        self.check_time(now)?;
        self.prune(now);
        self.last_now = now;
        Ok(())
    }
    /// Exact anti-amplification and bounded-retention observations.
    pub fn statistics(&self) -> GateStatistics {
        self.statistics
    }
    fn check_time(&self, now: Duration) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::TimeRegression);
        }
        micros(now)?;
        Ok(())
    }
    fn prune(&mut self, now: Duration) {
        self.entries
            .retain(|_, entry| now < entry.deadline && (!entry.finished || now < entry.expires));
        self.statistics.retained_sessions = self.entries.len();
    }
    fn prune_seen_hellos(&mut self, server_ts: u64, max_skew_secs: u64) {
        let retain_window = max_skew_secs.saturating_mul(2);
        while let Some(&(nonce, inserted_ts)) = self.seen_order.front() {
            if server_ts.abs_diff(inserted_ts) > retain_window {
                self.seen_order.pop_front();
                self.seen_hellos.remove(&nonce);
            } else {
                break;
            }
        }
    }
}

/// Finite Hello/Echo retry owner. It never restarts its original deadline.
pub struct ClientGate {
    config: Config,
    profile: [u8; 32],
    admission: Secret,
    frame: GateFrame,
    accepted: bool,
    confirmed: bool,
    attempts: u32,
    retry_at: Duration,
    rto: Duration,
    last_now: Duration,
    deadline: Duration,
}
impl ClientGate {
    /// Start with a fresh caller-supplied unpredictable nonzero client nonce (legacy `Hello` v1).
    pub fn new(
        config: Config,
        admission: Secret,
        nonce: [u8; 16],
        now: Duration,
    ) -> Result<Self, Error> {
        Self::build(config, admission, nonce, now, None)
    }

    /// Start with a fresh nonzero client nonce and an injected UTC wall-clock timestamp (`HelloV2`).
    pub fn new_timestamped(
        config: Config,
        admission: Secret,
        nonce: [u8; 16],
        now: Duration,
        wall_time_secs: u64,
    ) -> Result<Self, Error> {
        if wall_time_secs == 0 {
            return Err(Error::Configuration);
        }
        Self::build(config, admission, nonce, now, Some(wall_time_secs))
    }

    fn build(
        config: Config,
        admission: Secret,
        nonce: [u8; 16],
        now: Duration,
        wall_time_secs: Option<u64>,
    ) -> Result<Self, Error> {
        if nonce == [0; 16] {
            return Err(Error::Nonce);
        }
        let profile = config.profile_digest()?;
        let deadline = add(now, config.handshake_timeout)?;
        let mut frame = [0; GATE_BYTES];
        let msg_type = if wall_time_secs.is_some() {
            HELLO_V2_TYPE
        } else {
            HELLO_V1_TYPE
        };
        frame[..4].copy_from_slice(&[7 << 3, 1, msg_type, 0]);
        frame[4..8].copy_from_slice(&config.key_id.to_be_bytes());
        frame[8..24].copy_from_slice(&nonce);
        if let Some(ts) = wall_time_secs {
            frame[40..48].copy_from_slice(&ts.to_be_bytes());
        }
        frame[48..80].copy_from_slice(&profile);
        sign(&mut frame, &admission, config.path);
        Ok(Self {
            config,
            profile,
            admission,
            frame,
            accepted: false,
            confirmed: false,
            attempts: 0,
            retry_at: now,
            rto: config.initial_rto,
            last_now: now,
            deadline,
        })
    }
    /// Emit one due Hello/Echo; retries consume a shared total attempt bound.
    pub fn poll(&mut self, now: Duration) -> Result<Option<GateFrame>, Error> {
        now_check(now, self.last_now, self.deadline)?;
        if self.confirmed || now < self.retry_at {
            self.last_now = now;
            return Ok(None);
        }
        if self.attempts >= self.config.gate_attempts {
            return Err(Error::RetryExhausted);
        }
        let next = add(now, self.rto)?;
        self.rto = self
            .rto
            .checked_mul(2)
            .unwrap_or(self.config.maximum_rto)
            .min(self.config.maximum_rto);
        self.retry_at = next;
        self.attempts += 1;
        self.last_now = now;
        Ok(Some(self.frame))
    }
    /// Accept one authenticated Retry and create exactly one client path ticket.
    /// Server-local expiry remains opaque; the client's original deadline governs it.
    pub fn receive_retry(
        &mut self,
        peer: SocketAddr,
        bytes: &[u8],
        now: Duration,
    ) -> Result<Option<PathTicket>, Error> {
        now_check(now, self.last_now, self.deadline)?;
        let Some(mut frame) = parse(bytes, &self.admission, self.config, self.profile) else {
            return Ok(None);
        };
        if peer != self.config.path.server
            || frame[2] != 2
            || frame[8..24] != self.frame[8..24]
            || frame[24..40] == [0; 16]
            || frame[40..48] == [0; 8]
        {
            return Ok(None);
        }
        if self.accepted {
            return Err(Error::AlreadyAccepted);
        }
        frame[0] = 7 << 3;
        frame[2] = 3;
        sign(&mut frame, &self.admission, self.config.path);
        let ticket = ticket(self.config, &self.admission, &frame, 0, self.deadline)?;
        self.frame = frame;
        self.accepted = true;
        self.retry_at = now;
        self.last_now = now;
        Ok(Some(ticket))
    }
    /// Stop Echo retries only after this ticket's control engine authenticates peer input.
    /// The embedding owner must not call this merely because any UDP packet arrived.
    pub fn confirm_peer_control(&mut self, now: Duration) -> Result<(), Error> {
        now_check(now, self.last_now, self.deadline)?;
        if !self.accepted {
            return Err(Error::Configuration);
        }
        self.confirmed = true;
        self.last_now = now;
        Ok(())
    }
    /// The unchanged bootstrap deadline.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }
}

fn parse(bytes: &[u8], key: &Secret, config: Config, profile: [u8; 32]) -> Option<GateFrame> {
    let frame: GateFrame = bytes.try_into().ok()?;
    let opcode = match frame[2] {
        HELLO_V1_TYPE | ECHO_TYPE | HELLO_V2_TYPE => 7 << 3,
        RETRY_TYPE => 8 << 3,
        _ => return None,
    };
    if frame[0] != opcode
        || frame[1] != 1
        || frame[3] != 0
        || frame[4..8] != config.key_id.to_be_bytes()
        || frame[8..24] == [0; 16]
        || frame[48..80] != profile
        || !verify_mac_family(
            key,
            ADMISSION_DOMAIN,
            &frame[..112],
            config.path,
            &frame[112..],
        )
    {
        return None;
    }
    Some(frame)
}
fn sign(frame: &mut GateFrame, key: &Secret, path: Path) {
    let value = mac_family(key, ADMISSION_DOMAIN, &frame[..112], path);
    frame[112..].copy_from_slice(&value);
}
fn ticket(
    config: Config,
    admission: &Secret,
    frame: &GateFrame,
    role: u8,
    deadline: Duration,
) -> Result<PathTicket, Error> {
    let mut context = Vec::with_capacity(110);
    context.extend_from_slice(&frame[4..112]);
    context.extend_from_slice(&path_family_bytes(config.path));
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(b"l2tunnel/openvpn-like/control-session/v1\0");
    hash.update(&context);
    let value = hash.finish();
    let mut session = [0; 16];
    session.copy_from_slice(&value.as_ref()[..16]);
    Ok(PathTicket {
        config,
        session,
        role,
        send_key: derive(admission, &context, role)?,
        receive_key: derive(admission, &context, 1 - role)?,
        deadline,
    })
}
fn array16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(bytes);
    out
}
fn array8(bytes: &[u8]) -> [u8; 8] {
    let mut out = [0; 8];
    out.copy_from_slice(bytes);
    out
}
