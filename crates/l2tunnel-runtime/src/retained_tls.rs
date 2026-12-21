//! Bounded record I/O on the original authenticated retained TCP/TLS owners.
//!
//! TLS protection remains additional to the selected inner Common protection.
//! A receipt observes the whole framed record flushed through the maintained
//! TLS stream; it does not assert an IP packet write, TCP acknowledgment or peer
//! delivery. This adapter owns no recovery algorithm, timer task or native I/O.

use crate::buffer_metrics::{
    Class as MetricClass, Collector, Extent, Key, Lane as MetricLane, Observer, Occupancy, Reason,
    Site,
};
use l2tunnel_auth::{AuthenticatedConnection, SessionInfo, TlsIoProfile};
use l2tunnel_core::{ConfigDigest, Duplex};
use l2tunnel_security::Role;
use ring::digest;
use std::{
    alloc::Layout,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, timeout_at},
};

#[path = "retained_failure.rs"]
pub(crate) mod failure;
use failure::Failure;
#[path = "retained_tls_capsule.rs"]
mod capsule;
#[path = "retained_tls_observations.rs"]
mod observations;

pub use capsule::RawCapsuleConfig;
use capsule::{CAPSULE_DECLINE_FRAMING_BYTE, CAPSULE_READY_FRAMING_BYTE, RawCapsuleController};

/// Four-byte checked length and one explicit bootstrap/final discriminator.
pub const FRAMING_BYTES: usize = 5;
const MAX_RECORD_BYTES: usize = 65535;
const IO_STEPS: usize = 32;
static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

/// Framing is a parsing choice, never proof of inner authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Framing {
    /// Original Noise/member/bootstrap bytes, with their original setup cap.
    Bootstrap,
    /// Selected established Common Records bytes.
    Final,
}
impl Framing {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn as_u8(self) -> u8 {
        self.byte()
    }
    fn byte(self) -> u8 {
        match self {
            Self::Bootstrap => 0,
            Self::Final => 1,
        }
    }
    fn parse(byte: u8) -> io::Result<Self> {
        match byte {
            0 => Ok(Self::Bootstrap),
            1 => Ok(Self::Final),
            _ => Err(invalid("unknown retained TLS framing")),
        }
    }
}

/// Local bounded admission class; it grants no receive-side authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// One retained user-data or recovery output.
    User,
    /// One independently reserved management/bootstrap output.
    Control,
}
impl Class {
    fn index(self) -> usize {
        match self {
            Self::User => 0,
            Self::Control => 1,
        }
    }
}

/// Public observations copied from an actual original authenticated TCP stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneInfo {
    /// Original TLS/member authentication result, including its exact digest.
    pub session: SessionInfo,
    /// Actual retained TCP local endpoint.
    pub local_addr: SocketAddr,
    /// Actual retained TCP peer endpoint.
    pub peer_addr: SocketAddr,
    /// Actual local TCP unsent threshold readback, absent when unavailable.
    /// This is neither dynamic occupancy nor a hard byte bound on the queue.
    pub tcp_notsent_lowat_bytes: Option<u32>,
}
/// Full/paired identity in global First (C2S bulk), Second (S2C bulk) order.
/// Copying this value cannot construct an authenticated Link or Adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    /// The sole Full connection, or the First Half connection.
    pub first: LaneInfo,
    /// The independently authenticated Second Half connection, if selected.
    pub second: Option<LaneInfo>,
    /// Role observed from the actual TLS/member proof.
    pub role: Role,
    /// Actual original connection topology.
    pub duplex: Duplex,
}

// A record-capable link has one complete-frame reader and two separately
// submitted writers. The protected Common record stays opaque in this layer.
enum Connection {
    Stream(crate::Link),
    Records {
        reader: Pin<Box<dyn AsyncRead + Send>>,
        writers: Box<[crate::bundle::ClassWriter; 2]>,
    },
}

fn record_capable(limits: Limits) -> bool {
    limits.max_record_bytes <= crate::bundle::CHUNK - FRAMING_BYTES
}

/// Actual authenticated ownership, retaining the existing pairing implementation.
pub struct Link {
    inner: Connection,
    info: Info,
    setup_deadline: Instant,
    limits: Limits,
    capsule: Option<RawCapsuleConfig>,
    is_https: bool,
    bundle: Option<crate::bundle::Monitor>,
}
impl Link {
    /// Physical TLS sockets of this authenticated Common bundle, if selected.
    pub fn bundle_monitor(&self) -> Option<crate::bundle::Monitor> {
        self.bundle.clone()
    }

    /// Consume one already authenticated original TCP/TLS connection.
    pub fn full(
        connection: AuthenticatedConnection,
        setup_deadline: Instant,
        limits: Limits,
    ) -> io::Result<Self> {
        before(setup_deadline)?;
        let first = lane_info(&connection, limits)?;
        before(setup_deadline)?;
        let info = Info {
            first,
            second: None,
            role: role(first.session),
            duplex: Duplex::Full,
        };
        Ok(Self {
            inner: Connection::Stream(crate::Link::full(connection)),
            info,
            setup_deadline,
            limits,
            capsule: None,
            is_https: false,
            bundle: None,
        })
    }
    /// Keep the original authenticated identity for the inner Common session.
    /// The bundle owns the additional physical sockets and their generations.
    /// Only the full-duplex retained TLS profile supports this transport.
    pub fn full_bundle(
        bond: crate::bundle::Bond,
        tcp_notsent_lowat_bytes: Option<u32>,
        setup_deadline: Instant,
        limits: Limits,
    ) -> io::Result<Self> {
        before(setup_deadline)?;
        limits.validate()?;
        let session = *bond.info();
        let first = LaneInfo {
            session,
            local_addr: bond.local_addr()?,
            peer_addr: bond.peer_addr()?,
            tcp_notsent_lowat_bytes,
        };
        let bundle = Some(bond.monitor());
        // The negotiated limit is identical at both ends. Keep larger
        // profiles on one ordered stream for the entire session. A record
        // split across chunks must never be overtaken by another class.
        let records = record_capable(limits);
        let inner = if records {
            let (reader, writer) = bond.into_records();
            let (user, control) = writer.common();
            Connection::Records {
                reader: Box::pin(reader),
                writers: Box::new([user, control]),
            }
        } else {
            Connection::Stream(crate::Link::full_stream(bond, session.config.layer))
        };
        if std::env::var_os("LAB_BOND_METRICS").as_deref() == Some(std::ffi::OsStr::new("1")) {
            eprintln!("BOND_COMMON_RECORDS {}", u8::from(records));
            eprintln!("BOND_COMMON_CHANNELS {}", u8::from(records));
        }
        Ok(Self {
            bundle,
            inner,
            info: Info {
                first,
                second: None,
                role: role(session),
                duplex: Duplex::Full,
            },
            setup_deadline,
            limits,
            capsule: None,
            is_https: false,
        })
    }
    /// Consume one already authenticated generic full-duplex TLS stream (e.g. `FragmentingIo<TcpStream>`).
    pub fn full_generic<S>(
        connection: l2tunnel_auth::AuthenticatedIo<S>,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        tcp_notsent_lowat_bytes: Option<u32>,
        setup_deadline: Instant,
        limits: Limits,
    ) -> io::Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        before(setup_deadline)?;
        if connection.profile() != TlsIoProfile::TcpTls {
            return Err(input(
                "retained TLS requires the actual TCP authentication profile",
            ));
        }
        let session = *connection.info();
        let first = LaneInfo {
            session,
            local_addr,
            peer_addr,
            tcp_notsent_lowat_bytes,
        };
        let info = Info {
            first,
            second: None,
            role: role(session),
            duplex: Duplex::Full,
        };
        Ok(Self {
            inner: Connection::Stream(crate::Link::full(connection)),
            info,
            setup_deadline,
            limits,
            capsule: None,
            is_https: false,
            bundle: None,
        })
    }
    /// Consume one verified full-duplex HTTPS/HTTP2 stream (`l2tunnel_https::H2Stream`).
    /// Raw TCP capsule takeover is strictly disabled on HTTPS/H2 links.
    pub fn full_https(
        stream: l2tunnel_https::H2Stream,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        setup_deadline: Instant,
        limits: Limits,
    ) -> io::Result<Self> {
        before(setup_deadline)?;
        let session = *stream.info();
        let layer = session.config.layer;
        let first = LaneInfo {
            session,
            local_addr,
            peer_addr,
            tcp_notsent_lowat_bytes: None,
        };
        let info = Info {
            first,
            second: None,
            role: role(session),
            duplex: Duplex::Full,
        };
        Ok(Self {
            inner: Connection::Stream(crate::Link::full_stream(stream, layer)),
            info,
            setup_deadline,
            limits,
            capsule: None,
            is_https: true,
            bundle: None,
        })
    }
    /// Attach optional single-connection raw TCP capsule negotiation to a full-duplex link
    /// (always ignored on HTTPS/H2 links).
    pub fn with_raw_capsule(mut self, config: RawCapsuleConfig) -> Self {
        if self.info.duplex == Duplex::Full && !self.is_https && self.bundle.is_none() {
            self.capsule = Some(config);
        }
        self
    }
    /// Whether this retained link runs over verified HTTPS/HTTP2 rather than raw TLS/TCP.
    pub const fn is_https(&self) -> bool {
        self.is_https
    }
    /// Original authenticated public observations, not a construction capability.
    pub fn info(&self) -> Info {
        self.info
    }
    /// The original overall establishment cap supplied by the owning factory.
    pub fn setup_deadline(&self) -> Instant {
        self.setup_deadline
    }
    /// Commit framing limits and the actual observed TCP/TLS or HTTPS/H2 lane topology.
    pub fn policy_digest(&self, limits: Limits) -> io::Result<ConfigDigest> {
        if limits != self.limits {
            return Err(input("retained TLS limits differ from original owner"));
        }
        if self.is_https {
            policy_digest_https(self.info.duplex, limits)
        } else {
            transport_policy(
                self.info.duplex,
                limits,
                self.bundle.as_ref().map(crate::bundle::Monitor::width),
            )
        }
    }
}

/// Pair the original authenticated client streams within the unchanged setup cap.
pub async fn client_pair(
    first: AuthenticatedConnection,
    second: AuthenticatedConnection,
    setup_deadline: Instant,
    limits: Limits,
) -> io::Result<Link> {
    paired(first, second, setup_deadline, limits, Role::Initiator).await
}
/// Pair the original authenticated server streams within the unchanged setup cap.
pub async fn server_pair(
    first: AuthenticatedConnection,
    second: AuthenticatedConnection,
    setup_deadline: Instant,
    limits: Limits,
) -> io::Result<Link> {
    paired(first, second, setup_deadline, limits, Role::Responder).await
}
async fn paired(
    first: AuthenticatedConnection,
    second: AuthenticatedConnection,
    setup_deadline: Instant,
    limits: Limits,
    expected_role: Role,
) -> io::Result<Link> {
    before(setup_deadline)?;
    let first_info = lane_info(&first, limits)?;
    let second_info = lane_info(&second, limits)?;
    if role(first_info.session) != expected_role || role(second_info.session) != expected_role {
        return Err(input("retained TLS pair role mismatch"));
    }
    let inner = timeout_at(setup_deadline, async {
        match expected_role {
            Role::Initiator => crate::client_pair(first, second).await,
            Role::Responder => crate::server_pair(first, second).await,
        }
    })
    .await
    .map_err(|_| expired())??;
    before(setup_deadline)?;
    Ok(Link {
        inner: Connection::Stream(inner),
        info: Info {
            first: first_info,
            second: Some(second_info),
            role: expected_role,
            duplex: Duplex::Half,
        },
        setup_deadline,
        limits,
        capsule: None,
        is_https: false,
        bundle: None,
    })
}
fn lane_info(connection: &AuthenticatedConnection, limits: Limits) -> io::Result<LaneInfo> {
    if connection.profile() != TlsIoProfile::TcpTls {
        return Err(input(
            "retained TLS requires the actual TCP authentication profile",
        ));
    }
    Ok(LaneInfo {
        session: *connection.info(),
        local_addr: connection.local_addr()?,
        peer_addr: connection.peer_addr()?,
        tcp_notsent_lowat_bytes: connection
            .configure_tcp_notsent_lowat(limits.tcp_notsent_lowat_bytes()?)?,
    })
}
fn role(info: SessionInfo) -> Role {
    if info.peer_member.is_some() {
        Role::Responder
    } else {
        Role::Initiator
    }
}

/// Explicit finite framing limits, bound by the higher-level session contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum original record body, excluding the five framing bytes.
    pub max_record_bytes: usize,
    /// Maximum age of one partial input or admitted output; progress never renews it.
    pub record_timeout: Duration,
}
impl Limits {
    /// Local unsent-data threshold derived from two maximum framed records.
    /// Kernel buffering can overshoot this threshold; it is not an exact FIFO
    /// capacity, physical-byte charge or limit on unacknowledged TCP flight.
    pub fn tcp_notsent_lowat_bytes(self) -> io::Result<u32> {
        self.validate()?;
        tcp_notsent_lowat_bytes(self.max_record_bytes)
    }

    /// Validate bounds without allocating or accessing a connection.
    pub fn validate(self) -> io::Result<()> {
        if !(1..=MAX_RECORD_BYTES).contains(&self.max_record_bytes)
            || self.record_timeout.is_zero()
            || self.record_timeout > Duration::from_secs(120)
        {
            return Err(input("invalid retained TLS framing limits"));
        }
        Ok(())
    }
}

/// Derive the local TCP unsent threshold from the maximum framed record size.
/// This scheduling preference is independent of the wire policy commitment.
pub fn tcp_notsent_lowat_bytes(max_record_bytes: usize) -> io::Result<u32> {
    if !(1..=MAX_RECORD_BYTES).contains(&max_record_bytes) {
        return Err(input("invalid retained TLS record size for TCP threshold"));
    }
    max_record_bytes
        .checked_add(FRAMING_BYTES)
        .and_then(|bytes| bytes.checked_mul(2))
        .and_then(|bytes| u32::try_from(bytes).ok())
        .ok_or_else(exhausted)
}

/// Domain-separated canonical pre-authentication policy for retained HTTPS/HTTP2 streams.
pub fn policy_digest_https(duplex: Duplex, limits: Limits) -> io::Result<ConfigDigest> {
    limits.validate()?;
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(b"l2tunnel/retained-https-h2/common-framing/v1\0");
    hash.update(&[1, if duplex == Duplex::Full { 1 } else { 2 }]);
    hash.update(
        &u64::try_from(limits.max_record_bytes)
            .map_err(io::Error::other)?
            .to_be_bytes(),
    );
    hash.update(&limits.record_timeout.as_secs().to_be_bytes());
    hash.update(&limits.record_timeout.subsec_nanos().to_be_bytes());
    hash.update(&[FRAMING_BYTES as u8, 1, 1]);
    let mut bytes = [0; 32];
    bytes.copy_from_slice(hash.finish().as_ref());
    Ok(ConfigDigest(bytes))
}

/// Canonical pre-authentication policy for the retained TCP/TLS adapter.
/// Public Link construction verifies `TlsIoProfile::TcpTls` on every real lane;
/// this commitment cannot relabel an OpenVPN or raw-packet owner as a TLS stream.
pub fn policy_digest(duplex: Duplex, limits: Limits) -> io::Result<ConfigDigest> {
    limits.validate()?;
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(b"l2tunnel/retained-tls/common-framing/v1\0");
    hash.update(&[1, if duplex == Duplex::Full { 1 } else { 2 }]);
    hash.update(
        &u64::try_from(limits.max_record_bytes)
            .map_err(io::Error::other)?
            .to_be_bytes(),
    );
    hash.update(&limits.record_timeout.as_secs().to_be_bytes());
    hash.update(&limits.record_timeout.subsec_nanos().to_be_bytes());
    hash.update(&[FRAMING_BYTES as u8, 1, 1]);
    let mut bytes = [0; 32];
    bytes.copy_from_slice(hash.finish().as_ref());
    Ok(ConfigDigest(bytes))
}

/// Commit the requested (or actually installed) physical profile independently of
/// logical duplex and MUX geometry. An absent bundle preserves the legacy digest.
pub fn transport_policy(
    duplex: Duplex,
    limits: Limits,
    lanes: Option<usize>,
) -> io::Result<ConfigDigest> {
    let base = policy_digest(duplex, limits)?;
    let Some(n) = lanes else { return Ok(base) };
    if duplex != Duplex::Full || !matches!(n, 2 | 4) {
        return Err(input("invalid TLS bundle geometry"));
    }
    let mut h = digest::Context::new(&digest::SHA256);
    h.update(b"l2tunnel/common/retained-bundle/v4");
    h.update(&base.0);
    h.update(&[n as u8]);
    let mut bytes = [0; 32];
    bytes.copy_from_slice(h.finish().as_ref());
    Ok(ConfigDigest(bytes))
}

/// Exact new adapter storage; preexisting TLS/boxed-stream resources are separate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    info: Info,
    limits: Limits,
    lanes: usize,
    capacity: usize,
}
impl Plan {
    /// Pure framing/storage preflight on the actual original owner.
    pub fn new(link: &Link, limits: Limits) -> io::Result<Self> {
        limits.validate()?;
        if limits != link.limits {
            return Err(input("retained TLS plan differs from original limits"));
        }
        let lanes = if link.info.duplex == Duplex::Half {
            2
        } else {
            1
        };
        let outputs = limits
            .max_record_bytes
            .checked_add(FRAMING_BYTES)
            .and_then(|n| n.checked_mul(2))
            .ok_or_else(exhausted)?;
        let capacity = Layout::array::<Lane>(lanes)
            .map_err(io::Error::other)?
            .size()
            .checked_add(std::mem::size_of::<Adapter>())
            .and_then(|n| n.checked_add(limits.max_record_bytes.checked_mul(lanes)?))
            .and_then(|n| n.checked_add(outputs))
            .ok_or_else(exhausted)?;
        Ok(Self {
            info: link.info,
            limits,
            lanes,
            capacity,
        })
    }
    /// Adapter inline bytes and every newly allocated lane/input/output backing.
    pub fn capacity_bytes(self) -> usize {
        self.capacity
    }
    /// Lane vector, each lane input, and the two persistent class output buffers.
    pub fn allocations(self) -> usize {
        self.lanes + 3
    }
    /// Exact selected body bound and immutable record-age policy.
    pub fn limits(self) -> Limits {
        self.limits
    }
}

/// The only completion boundary this maintained stream adapter can observe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendBoundary {
    /// Whole application framing written and flushed through original TLS.
    TlsStreamFlushed,
}
/// Actual whole-stream flush fact, retained even if its original cap was crossed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    /// Original submitted record body bytes.
    pub record_bytes: usize,
    /// Exact application stream bytes including the five-byte framing.
    pub framed_bytes: usize,
    /// Original caller cap, also bounded by the setup cap for bootstrap records.
    pub deadline: Instant,
    /// Immutable minimum of the caller cap and local record-age limit.
    pub operation_deadline: Instant,
    /// Actual observation immediately after the successful whole flush.
    pub flushed_at: Instant,
    /// True when the successful whole flush crossed either immutable cap.
    pub late: bool,
    /// Maintained stream flush, never an invented physical datagram receipt.
    pub boundary: SendBoundary,
    /// Global original lane, zero for First or one for Second.
    pub lane: usize,
}
/// One retained completed input; the inner record verifier still owns authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Received {
    /// Original body copied to the caller's output.
    pub bytes: usize,
    /// Exact explicit outer framing discriminator.
    pub framing: Framing,
    /// Completion time of this whole original application frame.
    pub received_at: Instant,
    /// Global original physical lane.
    pub lane: usize,
}

/// Move-only submission identity tied to the issuing original adapter.
pub struct Token {
    owner: u64,
    serial: u64,
    class: Class,
    deadline: Instant,
    operation_deadline: Instant,
    consumed: bool,
}
impl Token {
    fn matches(&self, pending: &Pending) -> bool {
        self.serial == pending.serial
            && self.deadline == pending.deadline
            && self.operation_deadline == pending.operation_deadline
    }
    /// Original immutable cap, never renewed by a cancelled wait or retry.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    /// Immutable local I/O cap after bounding the caller's original deadline.
    pub fn operation_deadline(&self) -> Instant {
        self.operation_deadline
    }
    /// Original trusted local admission class.
    pub fn class(&self) -> Class {
        self.class
    }
}

struct Output {
    bytes: Vec<u8>,
    pending: Option<Pending>,
}
struct Pending {
    user_order: Option<crate::bundle::UserOrder>,
    alternate_flush: bool,
    serial: u64,
    lane: usize,
    length: usize,
    offset: usize,
    deadline: Instant,
    operation_deadline: Instant,
    receipt: Option<Receipt>,
}
enum Writer {
    Stream(Pin<Box<dyn AsyncWrite + Send>>),
    Records(Box<[crate::bundle::ClassWriter; 2]>),
}
struct Lane {
    reader: Pin<Box<dyn AsyncRead + Send>>,
    writer: Writer,
    input: Input,
    active: Option<Class>,
    prefer_control: bool,
}
struct Input {
    prefix: [u8; FRAMING_BYTES],
    prefix_used: usize,
    bytes: Vec<u8>,
    body_used: usize,
    length: Option<usize>,
    deadline: Option<Instant>,
    ready: Option<Received>,
}
impl Input {
    fn new(maximum: usize) -> io::Result<Self> {
        Ok(Self {
            prefix: [0; FRAMING_BYTES],
            prefix_used: 0,
            bytes: buffer(maximum)?,
            body_used: 0,
            length: None,
            deadline: None,
            ready: None,
        })
    }
    fn reset(&mut self) {
        self.prefix_used = 0;
        self.body_used = 0;
        self.length = None;
        self.deadline = None;
        self.ready = None;
    }
}

/// Sole reader/writer of the original authenticated Full/Half TLS connections.
/// Callers must wake no later than `next_deadline`; no independent timer is spawned.
pub struct Adapter {
    owner: u64,
    next: Option<u64>,
    info: Info,
    setup_deadline: Instant,
    plan: Plan,
    actual_policy: ConfigDigest,
    lanes: Vec<Lane>,
    output: [Output; 2],
    // The bundle owns the bytes once it accepts a whole record. Keep only
    // its completion debt here. Both writers retain their own flush cursor
    // across swaps for the entire lifetime of the connection.
    parked_user: Option<Pending>,
    spare_user: Option<crate::bundle::ClassWriter>,
    alternate_user: bool,
    control_lane: usize,
    receive_lane: usize,
    failed: Option<Failure>,
    metrics: Option<Observer>,
    capsule: Option<Box<RawCapsuleController>>,
}
impl Adapter {
    /// Allocate the preflighted new storage after the enclosing retained-budget check.
    pub fn new(link: Link, plan: Plan) -> io::Result<Self> {
        before(link.setup_deadline)?;
        if Plan::new(&link, plan.limits)? != plan {
            return Err(input("retained TLS plan differs from actual owner"));
        }
        let owner = NEXT_OWNER
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| exhausted())?;
        let actual_policy = link.policy_digest(plan.limits)?;
        let mut lanes = Vec::new();
        lanes
            .try_reserve_exact(plan.lanes)
            .map_err(io::Error::other)?;
        if lanes.capacity() != plan.lanes {
            return Err(input("retained TLS lane capacity differs from plan"));
        }
        let mut add_lane = |reader, writer| -> io::Result<()> {
            lanes.push(Lane {
                reader,
                writer,
                input: Input::new(plan.limits.max_record_bytes)?,
                active: None,
                prefer_control: true,
            });
            Ok(())
        };
        match (link.info.duplex, link.inner) {
            (Duplex::Full, Connection::Records { reader, writers }) => {
                add_lane(reader, Writer::Records(writers))?;
            }
            (duplex, Connection::Stream(original)) => {
                let crate::Link {
                    reader,
                    writer,
                    reverse_reader,
                    reverse_writer,
                    ..
                } = original;
                match (duplex, reverse_reader, reverse_writer) {
                    (Duplex::Full, None, None) => add_lane(reader, Writer::Stream(writer))?,
                    (Duplex::Half, Some(reverse_reader), Some(reverse_writer)) => {
                        match link.info.role {
                            Role::Initiator => {
                                add_lane(reverse_reader, Writer::Stream(writer))?;
                                add_lane(reader, Writer::Stream(reverse_writer))?;
                            }
                            Role::Responder => {
                                add_lane(reader, Writer::Stream(reverse_writer))?;
                                add_lane(reverse_reader, Writer::Stream(writer))?;
                            }
                        }
                    }
                    _ => return Err(input("retained TLS original lane topology differs")),
                }
            }
            _ => return Err(input("retained TLS bundle requires full duplex")),
        }
        let maximum = plan
            .limits
            .max_record_bytes
            .checked_add(FRAMING_BYTES)
            .ok_or_else(exhausted)?;
        let capsule = link.capsule.map(|cfg| {
            Box::new(RawCapsuleController::new(
                cfg,
                link.info.first.session.session_id,
                plan.limits.max_record_bytes,
            ))
        });
        let mut adapter = Self {
            owner,
            next: Some(0),
            info: link.info,
            setup_deadline: link.setup_deadline,
            plan,
            actual_policy,
            lanes,
            output: [
                Output {
                    bytes: buffer(maximum)?,
                    pending: None,
                },
                Output {
                    bytes: buffer(maximum)?,
                    pending: None,
                },
            ],
            parked_user: None,
            spare_user: None,
            alternate_user: false,
            control_lane: 0,
            receive_lane: 0,
            failed: None,
            metrics: Observer::from_environment("retained_tls")?,
            capsule,
        };
        for class in [Class::User, Class::Control] {
            metric_output(&mut adapter.metrics, class, &adapter.output[class.index()]);
        }
        for (index, lane) in adapter.lanes.iter().enumerate() {
            metric_input(&mut adapter.metrics, index, &lane.input, plan.limits);
        }
        Ok(adapter)
    }
    /// Public actual-session observations; this does not release the stream owners.
    pub fn info(&self) -> Info {
        self.info
    }
    /// Exact new storage admitted by the enclosing runtime.
    pub fn plan(&self) -> Plan {
        self.plan
    }
    /// Actual selected framing policy, matching the pre-authentication helper.
    pub fn policy_digest(&self) -> io::Result<ConfigDigest> {
        Ok(self.actual_policy)
    }
    /// Original overall setup cap; final stream traffic does not renew it.
    pub fn setup_deadline(&self) -> Instant {
        self.setup_deadline
    }
    /// Original First lane endpoints, with all Half endpoints available through info.
    pub fn addresses(&self) -> (SocketAddr, SocketAddr) {
        (self.info.first.local_addr, self.info.first.peer_addr)
    }
    /// Earliest immutable pending I/O cap; idle connections are governed by Common.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending_outputs()
            .filter(|pending| pending.receipt.is_none())
            .map(|pending| pending.operation_deadline)
            .chain(self.lanes.iter().filter_map(|lane| lane.input.deadline))
            .min()
    }
    /// Whether a complete bounded input already awaits the sole receiver.
    pub fn receive_ready(&self) -> bool {
        self.lanes.iter().any(|lane| lane.input.ready.is_some())
            || self
                .capsule
                .as_ref()
                .is_some_and(|capsule| capsule.has_rx_ready())
    }
    /// Earliest completed retained input observation, solely for causal ordering.
    /// This does not authenticate the inner record or advance any receive state.
    pub fn earliest_input_at(&self) -> Option<Instant> {
        self.lanes
            .iter()
            .filter_map(|lane| lane.input.ready.map(|received| received.received_at))
            .chain(
                self.capsule
                    .as_ref()
                    .and_then(|capsule| capsule.earliest_rx_at()),
            )
            .min()
    }
    /// Observe the first terminal failure without altering its cause or receipts.
    pub fn check_failure(&self) -> io::Result<()> {
        match &self.failed {
            Some(error) => Err(error.error()),
            None => Ok(()),
        }
    }
    /// Exact first read-side closure at a record boundary, never retirement proof.
    pub(crate) fn peer_close_error(&self, error: &io::Error) -> bool {
        self.failed
            .as_ref()
            .is_some_and(|failure| failure.is_peer_close(error))
    }
    #[cfg(any(unix, test))]
    pub(crate) fn retained_output_empty(&self) -> bool {
        self.pending_outputs().next().is_none()
    }
    fn pending_outputs(&self) -> impl Iterator<Item = &Pending> {
        self.output
            .iter()
            .filter_map(|output| output.pending.as_ref())
            .chain(self.parked_user.iter())
    }
    /// True when no TLS stream record is actively writing or queued to write.
    fn all_tls_outputs_flushed(&self) -> bool {
        self.lanes.first().is_none_or(|lane| lane.active.is_none())
            && self.pending_outputs().all(|p| p.receipt.is_some())
    }
    /// Notify the optional raw TCP capsule controller that `Framing::Bootstrap` is
    /// complete and `Framing::Final` records may now be negotiated once pending TLS
    /// bootstrap writes finish flushing.
    pub fn select_final_records(&mut self) {
        let can_activate = self.all_tls_outputs_flushed();
        if let Some(capsule) = self.capsule.as_mut() {
            capsule.begin_final_negotiation(can_activate);
        }
    }
    /// Reserve exactly one class slot and copy one complete immutable framed record.
    /// Busy admits nothing and never advances the local submission serial.
    pub fn try_send(
        &mut self,
        class: Class,
        bytes: &[u8],
        original_deadline: Instant,
        framing: Framing,
    ) -> io::Result<Token> {
        self.try_send_ordered(class, bytes, original_deadline, framing, None)
    }

    pub(crate) fn uses_record_bundle(&self) -> bool {
        self.lanes
            .first()
            .is_some_and(|lane| matches!(&lane.writer, Writer::Records(_)))
    }

    /// Only a fully admitted channel record can give up its framing slab
    /// before the owner has collected its physical flush receipt.
    pub(crate) fn can_park_user(&self, token: &Token) -> bool {
        let output = &self.output[Class::User.index()];
        token.owner == self.owner
            && token.class == Class::User
            && !token.consumed
            && self.failed.is_none()
            && self.parked_user.is_none()
            && self.capsule.is_none()
            && self.uses_record_bundle()
            && output.pending.as_ref().is_some_and(|p| {
                token.matches(p)
                    && p.lane == 0
                    && p.length > FRAMING_BYTES
                    && p.length <= output.bytes.len()
                    && p.offset == p.length
                    && p.receipt.is_none()
                    && matches!(p.user_order, Some(crate::bundle::UserOrder::Channel(_)))
                    && output.bytes[4] == Framing::Final.byte()
            })
    }

    pub(crate) fn park_user(
        &mut self,
        token: &Token,
        commit: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.check_failure()?;
        if !self.can_park_user(token) {
            return Err(input("retained TLS user flush cannot be parked"));
        }
        let Some(Lane {
            writer: Writer::Records(writers),
            ..
        }) = self.lanes.first_mut()
        else {
            return Err(invalid("retained TLS bundle writer missing"));
        };
        // Validate once at the custody boundary. A refused Swift transition
        // leaves every transport slot intact. No fallible work or clock
        // checks may intervene between its success and the matching swaps.
        if Instant::now() >= token.operation_deadline() {
            return Err(expired());
        }
        commit()?;
        let user = &mut writers[Class::User.index()];
        let spare = self.spare_user.get_or_insert_with(|| user.spare_user());
        std::mem::swap(user, spare);
        self.alternate_user = !self.alternate_user;
        let output = &mut self.output[Class::User.index()];
        self.parked_user = output.pending.take();
        metric_progress(
            &mut self.metrics,
            submission_key(Class::User),
            Reason::QueueFull,
        );
        metric_output(&mut self.metrics, Class::User, output);
        metric_parked_receipt(&mut self.metrics, false);
        Ok(())
    }

    // Only the local emission owner can supply channel metadata. The
    // channel follows the pending record through retries and partial polls.
    pub(crate) fn try_send_ordered(
        &mut self,
        class: Class,
        bytes: &[u8],
        original_deadline: Instant,
        framing: Framing,
        user_order: Option<crate::bundle::UserOrder>,
    ) -> io::Result<Token> {
        self.check_failure()?;
        if user_order.is_some_and(|c| {
            class != Class::User
                || framing != Framing::Final
                || matches!(c, crate::bundle::UserOrder::Channel(i) if usize::from(i) >= crate::bundle::CHANNELS)
        }) {
            return Err(input("invalid retained TLS ordering context"));
        }
        if bytes.is_empty() || bytes.len() > self.plan.limits.max_record_bytes {
            return Err(input("retained TLS record size"));
        }
        let deadline = match framing {
            Framing::Bootstrap => original_deadline.min(self.setup_deadline),
            Framing::Final => original_deadline,
        };
        before(deadline)?;
        let can_activate = self.all_tls_outputs_flushed();
        let output = &mut self.output[class.index()];
        if output.pending.is_some() {
            metric_blocked(&mut self.metrics, submission_key(class), Reason::QueueFull);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let serial = self.next.ok_or_else(exhausted)?;
        let now = Instant::now();
        let operation_deadline = now
            .checked_add(self.plan.limits.record_timeout)
            .ok_or_else(exhausted)?
            .min(deadline);
        let lane = match class {
            Class::User => {
                usize::from(self.info.duplex == Duplex::Half && self.info.role == Role::Responder)
            }
            Class::Control => self.control_lane,
        };
        let length = bytes
            .len()
            .checked_add(FRAMING_BYTES)
            .ok_or_else(exhausted)?;
        if let Some(capsule) = self.capsule.as_mut()
            && !capsule.is_fallback()
        {
            if framing == Framing::Final {
                capsule.begin_final_negotiation(can_activate);
            }
            if capsule.is_negotiating() {
                metric_blocked(&mut self.metrics, submission_key(class), Reason::QueueFull);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            if capsule.is_active() {
                match capsule.try_send_record(framing, bytes) {
                    Ok(()) => {
                        let receipt = Receipt {
                            record_bytes: bytes.len(),
                            framed_bytes: length,
                            deadline,
                            operation_deadline,
                            flushed_at: now,
                            late: now >= operation_deadline,
                            boundary: SendBoundary::TlsStreamFlushed,
                            lane,
                        };
                        output.pending = Some(Pending {
                            user_order,
                            alternate_flush: false,
                            serial,
                            lane,
                            length,
                            offset: length,
                            deadline,
                            operation_deadline,
                            receipt: Some(receipt),
                        });
                        metric_output(&mut self.metrics, class, output);
                        self.next = serial.checked_add(1);
                        if class == Class::Control {
                            self.control_lane = (lane + 1) % self.plan.lanes;
                        }
                        return Ok(Token {
                            owner: self.owner,
                            serial,
                            class,
                            deadline,
                            operation_deadline,
                            consumed: false,
                        });
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        metric_blocked(&mut self.metrics, submission_key(class), Reason::QueueFull);
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        let encoded_length = u32::try_from(bytes.len() + 1).map_err(io::Error::other)?;
        output.bytes[..4].copy_from_slice(&encoded_length.to_be_bytes());
        output.bytes[4] = framing.byte();
        output.bytes[FRAMING_BYTES..length].copy_from_slice(bytes);
        output.pending = Some(Pending {
            user_order,
            alternate_flush: class == Class::User && self.alternate_user,
            serial,
            lane,
            length,
            offset: 0,
            deadline,
            operation_deadline,
            receipt: None,
        });
        metric_output(&mut self.metrics, class, output);
        self.next = serial.checked_add(1);
        if class == Class::Control {
            self.control_lane = (lane + 1) % self.plan.lanes;
        }
        Ok(Token {
            owner: self.owner,
            serial,
            class,
            deadline,
            operation_deadline,
            consumed: false,
        })
    }
    fn parked_token(&self, token: &Token) -> bool {
        token.class == Class::User && self.parked_user.as_ref().is_some_and(|p| token.matches(p))
    }
    /// Inspect previously observed completion only. A cancelling owner can
    /// settle a bundle ticket without driving any sibling I/O.
    pub(crate) fn receipt_ready(&self, token: &Token) -> bool {
        if self.owner != token.owner || token.consumed {
            return false;
        }
        let slot = if self.parked_token(token) {
            &self.parked_user
        } else {
            &self.output[token.class.index()].pending
        };
        slot.as_ref()
            .is_some_and(|p| token.matches(p) && p.receipt.is_some())
    }
    /// Poll the original submitted bytes without rebuilding or restarting I/O.
    /// A completed late flush is returned as a fact with `late=true`; the owner
    /// is terminal and must not be treated as a successfully drained connection.
    pub fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        token: &mut Token,
    ) -> Poll<io::Result<Receipt>> {
        if token.owner != self.owner || token.consumed {
            return Poll::Ready(Err(input("retained TLS send token ownership")));
        }
        let index = token.class.index();
        let parked = self.parked_token(token);
        let pending = if parked {
            self.parked_user.as_ref()
        } else {
            self.output[index]
                .pending
                .as_ref()
                .filter(|p| token.matches(p))
        };
        let Some(pending) = pending else {
            return Poll::Ready(Err(input("retained TLS send token identity")));
        };
        if pending.receipt.is_none() || !self.uses_record_bundle() {
            let _ = self.poll_progress(cx);
        }
        let slot = if parked {
            &mut self.parked_user
        } else {
            &mut self.output[index].pending
        };
        let result = if let Some(receipt) = slot.as_ref().and_then(|p| p.receipt) {
            Ok(receipt)
        } else if let Some(failure) = &self.failed {
            Err(failure.error())
        } else {
            return Poll::Pending;
        };
        *slot = None;
        token.consumed = true;
        if parked {
            metric_parked_receipt(&mut self.metrics, false);
        } else {
            metric_progress(
                &mut self.metrics,
                submission_key(token.class),
                Reason::QueueFull,
            );
            metric_output(&mut self.metrics, token.class, &self.output[index]);
        }
        Poll::Ready(result)
    }
    /// Service both class outputs and both original readers with bounded work.
    /// The caller owns wake timing and must also poll by `next_deadline`.
    pub fn poll_progress(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.check_failure() {
            return Poll::Ready(Err(error));
        }
        if self
            .next_deadline()
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Poll::Ready(Err(self.fail(expired(), "pending-deadline")));
        }
        let mut progressed = false;
        if let Some(capsule) = self.capsule.as_mut() {
            capsule.register_wakers(cx);
            progressed |= capsule.drain_inbound();
        }
        if let Some(pending) = self.parked_user.as_mut().filter(|p| p.receipt.is_none()) {
            let Some(writer) = self.spare_user.as_mut() else {
                return Poll::Ready(Err(
                    self.fail(invalid("parked TLS writer missing"), "write-or-flush")
                ));
            };
            match poll_record_flush(
                Pin::new(writer),
                pending,
                Class::User,
                &mut self.metrics,
                cx,
            ) {
                Ok(true) => {
                    metric_parked_receipt(&mut self.metrics, true);
                    if pending.receipt.is_some_and(|r| r.late) {
                        return Poll::Ready(Err(self.fail(expired(), "late-flush")));
                    }
                    progressed = true;
                }
                Ok(false) => {}
                Err(error) => return Poll::Ready(Err(self.fail(error, "write-or-flush"))),
            }
        }
        for index in 0..self.lanes.len() {
            if index == 0
                && self
                    .capsule
                    .as_ref()
                    .is_some_and(|capsule| capsule.is_active())
            {
                continue;
            }
            match poll_write(
                &mut self.lanes[index],
                index,
                &mut self.output,
                &mut self.metrics,
                cx,
            ) {
                Ok(progress) => progressed |= progress,
                Err(error) => return Poll::Ready(Err(self.fail(error, "write-or-flush"))),
            }
            if self.output.iter().any(|output| {
                output
                    .pending
                    .as_ref()
                    .and_then(|pending| pending.receipt)
                    .is_some_and(|receipt| receipt.late)
            }) {
                return Poll::Ready(Err(self.fail(expired(), "late-flush")));
            }
            let can_activate = index == 0 && self.all_tls_outputs_flushed();
            if can_activate && let Some(capsule) = self.capsule.as_mut() {
                if capsule.has_pending_signal() {
                    let Writer::Stream(writer) = &mut self.lanes[0].writer else {
                        return Poll::Ready(Err(
                            self.fail(invalid("capsule on TLS bundle"), "write-or-flush")
                        ));
                    };
                    match capsule.poll_write_signal(writer.as_mut(), true, cx) {
                        Ok(progress) => progressed |= progress,
                        Err(error) => return Poll::Ready(Err(self.fail(error, "write-or-flush"))),
                    }
                }
                capsule.maybe_complete_transition(true);
            }
            if index == 0
                && self
                    .capsule
                    .as_ref()
                    .is_some_and(|capsule| capsule.is_active())
            {
                continue;
            }
            match poll_read(
                &mut self.lanes[index],
                index,
                self.plan.limits,
                &mut self.metrics,
                &mut self.capsule,
                can_activate,
                cx,
            ) {
                Ok(progress) => progressed |= progress,
                Err(error) => {
                    let peer_close = error.kind() == io::ErrorKind::UnexpectedEof
                        && self.lanes.iter().all(|lane| {
                            lane.input.prefix_used == 0
                                && lane.input.body_used == 0
                                && lane.input.ready.is_none()
                        });
                    return Poll::Ready(Err(self.fail_with_close(error, peer_close, "read")));
                }
            }
        }
        if progressed
            && (self
                .pending_outputs()
                .any(|pending| pending.receipt.is_none())
                || self
                    .capsule
                    .as_ref()
                    .is_some_and(|capsule| capsule.has_pending_signal()))
        {
            // A completed class or newly queued capsule reply can expose another queued
            // write on the same lane without a new socket edge. Polling must not stall.
            cx.waker().wake_by_ref();
        }
        if progressed || self.receive_ready() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
    /// Receive exactly one complete frame from the same retained stream owners.
    /// Cancelling this wait preserves every partial prefix/body byte and deadline.
    pub fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<io::Result<Received>> {
        if let Poll::Ready(Err(error)) = self.poll_progress(cx) {
            return Poll::Ready(Err(error));
        }
        for offset in 0..self.lanes.len() {
            let index = (self.receive_lane + offset) % self.lanes.len();
            let input = &mut self.lanes[index].input;
            if let Some(received) = input.ready {
                if output.len() < received.bytes {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "retained TLS receive output too small",
                    )));
                }
                output[..received.bytes].copy_from_slice(&input.bytes[..received.bytes]);
                input.reset();
                metric_input(&mut self.metrics, index, input, self.plan.limits);
                self.receive_lane = (index + 1) % self.lanes.len();
                return Poll::Ready(Ok(received));
            }
        }
        if let Some(capsule) = self.capsule.as_mut()
            && let Some(item) = capsule.pop_inbound()
        {
            if output.len() < item.bytes.len() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "retained TLS receive output too small",
                )));
            }
            output[..item.bytes.len()].copy_from_slice(&item.bytes);
            return Poll::Ready(Ok(Received {
                bytes: item.bytes.len(),
                framing: item.framing,
                received_at: item.received_at,
                lane: 0,
            }));
        }
        Poll::Pending
    }
    fn fail(&mut self, error: io::Error, site: &'static str) -> io::Error {
        self.fail_with_close(error, false, site)
    }
    fn fail_with_close(
        &mut self,
        error: io::Error,
        peer_close: bool,
        site: &'static str,
    ) -> io::Error {
        if self.failed.is_none() {
            let kind = error.kind();
            self.failed = Some(Failure::new(error, peer_close));
            if let Some(metrics) = self.metrics.as_mut() {
                metrics.finish_at(metrics.now());
            }
            observations::trace_failure(self, kind, site);
            // Both original Half connections fail together. Completed output facts
            // remain available through their original tokens after the I/O drops.
            self.lanes.clear();
            self.spare_user = None;
            self.capsule = None;
        }
        match &self.failed {
            Some(error) => error.error(),
            None => invalid("retained TLS terminal state missing"),
        }
    }
}

fn poll_write(
    lane: &mut Lane,
    index: usize,
    outputs: &mut [Output; 2],
    metrics: &mut Option<Observer>,
    cx: &mut Context<'_>,
) -> io::Result<bool> {
    if let Writer::Records(writers) = &mut lane.writer {
        return poll_records(writers.as_mut(), index, outputs, metrics, cx);
    }
    if lane.active.is_none() {
        let order = if lane.prefer_control {
            [Class::Control, Class::User]
        } else {
            [Class::User, Class::Control]
        };
        lane.active = order.into_iter().find(|class| {
            outputs[class.index()]
                .pending
                .as_ref()
                .is_some_and(|pending| pending.lane == index && pending.receipt.is_none())
        });
        if let Some(class) = lane.active {
            lane.prefer_control = class == Class::User;
        }
    }
    observations::writer_dependency(lane, index, outputs, metrics);
    let Some(class) = lane.active else {
        return Ok(false);
    };
    let Writer::Stream(writer) = &mut lane.writer else {
        return Err(invalid("retained TLS stream writer missing"));
    };
    let output = &mut outputs[class.index()];
    let progressed = poll_class(writer.as_mut(), false, class, index, output, metrics, cx)?;
    if output.pending.as_ref().is_some_and(|p| p.receipt.is_some()) {
        lane.active = None;
    }
    Ok(progressed)
}

trait WholeRecord: AsyncWrite + Unpin + Send {
    fn ordering(&mut self, bootstrap: bool, channel: Option<crate::bundle::UserOrder>);
}

impl WholeRecord for crate::bundle::ClassWriter {
    fn ordering(&mut self, bootstrap: bool, channel: Option<crate::bundle::UserOrder>) {
        self.set_fenced(bootstrap);
        self.set_channel(channel);
    }
}

fn poll_records<W: WholeRecord>(
    writers: &mut [W; 2],
    index: usize,
    outputs: &mut [Output; 2],
    metrics: &mut Option<Observer>,
    cx: &mut Context<'_>,
) -> io::Result<bool> {
    // Bootstrap records can arrive on either local class. Preserve their
    // original admission order across both classes, including when the
    // earlier submission is still waiting for its physical flush. Final
    // User and Control each own their own ordering and replay context.
    let unsent = |output: &Output| {
        output
            .pending
            .as_ref()
            .filter(|p| p.receipt.is_none())
            .map(|p| p.serial)
    };
    let bootstrap = |output: &Output| output.bytes[4] == Framing::Bootstrap.byte();
    let first_only = match (unsent(&outputs[0]), unsent(&outputs[1])) {
        (Some(a), Some(b)) if bootstrap(&outputs[0]) || bootstrap(&outputs[1]) => {
            Some(if a < b { Class::User } else { Class::Control })
        }
        _ => None,
    };
    let mut progressed = false;
    for class in [Class::Control, Class::User] {
        let output = &mut outputs[class.index()];
        if first_only.is_some_and(|first| first != class) || unsent(output).is_none() {
            continue;
        }
        let writer = &mut writers[class.index()];
        if let Some(pending) = output.pending.as_ref().filter(|p| p.offset == 0) {
            writer.ordering(bootstrap(output), pending.user_order);
        }
        progressed |= poll_class(Pin::new(writer), true, class, index, output, metrics, cx)?;
        if output
            .pending
            .as_ref()
            .and_then(|p| p.receipt)
            .is_some_and(|r| r.late)
        {
            break;
        }
    }
    Ok(progressed)
}

fn poll_class<W: AsyncWrite + Send + ?Sized>(
    mut writer: Pin<&mut W>,
    whole: bool,
    class: Class,
    index: usize,
    output: &mut Output,
    metrics: &mut Option<Observer>,
    cx: &mut Context<'_>,
) -> io::Result<bool> {
    let write_key = lane_key(Site::TlsWrite, index, metric_class(class));
    metric_resumed(metrics, write_key, Reason::WorkBudget);
    let Some(pending) = output.pending.as_mut() else {
        return Err(invalid("retained TLS active output missing"));
    };
    let mut progressed = false;
    for _ in 0..IO_STEPS {
        if pending.offset < pending.length {
            if Instant::now() >= pending.operation_deadline {
                return Err(expired());
            }
            match writer
                .as_mut()
                .poll_write(cx, &output.bytes[pending.offset..pending.length])
            {
                Poll::Pending => {
                    metric_blocked(metrics, write_key, Reason::IoPending);
                    return Ok(progressed);
                }
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(bytes)) => {
                    if whole && bytes != pending.length {
                        return Err(invalid("partial TLS bundle record submission"));
                    }
                    pending.offset = pending.offset.checked_add(bytes).ok_or_else(exhausted)?;
                    if pending.offset > pending.length {
                        return Err(invalid("retained TLS writer exceeded original record"));
                    }
                    metric_progress(metrics, write_key, Reason::IoPending);
                    progressed = true;
                }
            }
        } else {
            let finished = poll_record_flush(writer.as_mut(), pending, class, metrics, cx)?;
            if finished {
                metric_output(metrics, class, output);
            }
            return Ok(progressed || finished);
        }
    }
    metric_blocked(metrics, write_key, Reason::WorkBudget);
    cx.waker().wake_by_ref();
    Ok(progressed)
}
fn poll_record_flush<W: AsyncWrite + Send + ?Sized>(
    writer: Pin<&mut W>,
    pending: &mut Pending,
    class: Class,
    metrics: &mut Option<Observer>,
    cx: &mut Context<'_>,
) -> io::Result<bool> {
    // Follow the writer through a swap. The additional track shares the
    // bundle and must not resolve the other track's pending episode.
    let key = if pending.alternate_flush {
        Key {
            site: Site::TlsFlush,
            ..submission_key(class)
        }
    } else {
        lane_key(Site::TlsFlush, pending.lane, metric_class(class))
    };
    if Instant::now() >= pending.operation_deadline {
        return Err(expired());
    }
    match writer.poll_flush(cx) {
        Poll::Pending => {
            metric_blocked(metrics, key, Reason::FlushPending);
            Ok(false)
        }
        Poll::Ready(Err(error)) => Err(error),
        Poll::Ready(Ok(())) => {
            let flushed_at = Instant::now();
            pending.receipt = Some(Receipt {
                record_bytes: pending.length - FRAMING_BYTES,
                framed_bytes: pending.length,
                deadline: pending.deadline,
                operation_deadline: pending.operation_deadline,
                flushed_at,
                late: flushed_at >= pending.operation_deadline,
                boundary: SendBoundary::TlsStreamFlushed,
                lane: pending.lane,
            });
            metric_progress(metrics, key, Reason::FlushPending);
            Ok(true)
        }
    }
}
fn poll_read(
    lane: &mut Lane,
    index: usize,
    limits: Limits,
    metrics: &mut Option<Observer>,
    capsule: &mut Option<Box<RawCapsuleController>>,
    can_activate: bool,
    cx: &mut Context<'_>,
) -> io::Result<bool> {
    let input = &mut lane.input;
    let key = lane_key(Site::TlsInput, index, MetricClass::Shared);
    metric_resumed(metrics, key, Reason::WorkBudget);
    if input.ready.is_some() {
        return Ok(false);
    }
    let mut progressed = false;
    for _ in 0..IO_STEPS {
        if input
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(expired());
        }
        let destination = if input.prefix_used < FRAMING_BYTES {
            &mut input.prefix[input.prefix_used..]
        } else {
            let length = input
                .length
                .ok_or_else(|| invalid("retained TLS missing parsed length"))?;
            &mut input.bytes[input.body_used..length]
        };
        let mut read = ReadBuf::new(destination);
        match lane.reader.as_mut().poll_read(cx, &mut read) {
            Poll::Pending => {
                if input.prefix_used != 0 || input.body_used != 0 {
                    metric_blocked(metrics, key, Reason::Dependency);
                }
                metric_input(metrics, index, input, limits);
                return Ok(progressed);
            }
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Ready(Ok(())) => {
                let bytes = read.filled().len();
                if bytes == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "retained TLS original stream ended",
                    ));
                }
                let now = Instant::now();
                if input.deadline.is_none() {
                    input.deadline = Some(
                        now.checked_add(limits.record_timeout)
                            .ok_or_else(exhausted)?,
                    );
                }
                if input.deadline.is_some_and(|deadline| now >= deadline) {
                    return Err(expired());
                }
                metric_resumed(metrics, key, Reason::Dependency);
                progressed = true;
                if input.prefix_used < FRAMING_BYTES {
                    input.prefix_used += bytes;
                    if input.prefix_used == FRAMING_BYTES {
                        let encoded = u32::from_be_bytes(
                            input.prefix[..4]
                                .try_into()
                                .map_err(|_| invalid("retained TLS length prefix"))?,
                        );
                        let length = usize::try_from(encoded).map_err(io::Error::other)?;
                        if length < 2 || length - 1 > limits.max_record_bytes {
                            return Err(invalid("retained TLS framed length exceeds bound"));
                        }
                        let is_capsule_signal = capsule.is_some()
                            && length == 2
                            && matches!(
                                input.prefix[4],
                                CAPSULE_READY_FRAMING_BYTE | CAPSULE_DECLINE_FRAMING_BYTE
                            );
                        if !is_capsule_signal {
                            Framing::parse(input.prefix[4])?;
                        }
                        input.length = Some(length - 1);
                    }
                } else {
                    input.body_used += bytes;
                    if Some(input.body_used) == input.length {
                        if input.body_used == 1
                            && matches!(
                                input.prefix[4],
                                CAPSULE_READY_FRAMING_BYTE | CAPSULE_DECLINE_FRAMING_BYTE
                            )
                            && let Some(ctrl) = capsule.as_mut()
                        {
                            ctrl.on_peer_signal(
                                input.prefix[4] == CAPSULE_READY_FRAMING_BYTE,
                                can_activate,
                            );
                            input.reset();
                            metric_input(metrics, index, input, limits);
                            if ctrl.is_active() {
                                return Ok(true);
                            }
                            continue;
                        }
                        let framing = Framing::parse(input.prefix[4])?;
                        if framing == Framing::Final
                            && let Some(ctrl) = capsule.as_mut()
                        {
                            ctrl.on_peer_final_without_signal();
                        }
                        input.ready = Some(Received {
                            bytes: input.body_used,
                            framing,
                            received_at: now,
                            lane: index,
                        });
                        input.deadline = None;
                        metric_input(metrics, index, input, limits);
                        return Ok(true);
                    }
                }
            }
        }
    }
    metric_input(metrics, index, input, limits);
    metric_blocked(metrics, key, Reason::WorkBudget);
    cx.waker().wake_by_ref();
    Ok(progressed)
}

fn metric_class(class: Class) -> MetricClass {
    match class {
        Class::User => MetricClass::User,
        Class::Control => MetricClass::Management,
    }
}
fn submission_key(class: Class) -> Key {
    Key {
        site: Site::TlsSubmission,
        lane: MetricLane::Shared,
        class: metric_class(class),
    }
}
fn lane_key(site: Site, index: usize, class: MetricClass) -> Key {
    Key {
        site,
        lane: MetricLane::at(index),
        class,
    }
}
fn metric_update(metrics: &mut Option<Observer>, update: impl FnOnce(&mut Collector, u64)) {
    if let Some(metrics) = metrics.as_mut() {
        let now = metrics.now();
        // Terminal receipt cleanup may continue after the first failure. Keep
        // unresolved intervals censored at that failure instead of extending them.
        if !metrics.is_finished() {
            update(metrics.collector(), now);
        }
    }
}
fn metric_blocked(metrics: &mut Option<Observer>, key: Key, reason: Reason) {
    metric_update(metrics, |collector, now| {
        let _ = collector.blocked(key, reason, now);
    });
}
fn metric_progress(metrics: &mut Option<Observer>, key: Key, reason: Reason) {
    metric_update(metrics, |collector, now| {
        let _ = collector.progress(key, reason, now);
    });
}
fn metric_resumed(metrics: &mut Option<Observer>, key: Key, reason: Reason) {
    metric_update(metrics, |collector, now| {
        if collector
            .reason(key, reason, now)
            .is_ok_and(|state| state.blocked.open_us.is_some())
        {
            let _ = collector.progress(key, reason, now);
        }
    });
}
fn metric_parked_receipt(metrics: &mut Option<Observer>, ready: bool) {
    metric_update(metrics, |collector, now| {
        let _ = collector.sample(
            lane_key(Site::TlsReceipt, 0, MetricClass::User),
            now,
            Occupancy {
                bytes: None,
                items: Some(Extent {
                    used: u64::from(ready),
                    capacity: Some(1),
                }),
            },
        );
    });
}
fn metric_output(metrics: &mut Option<Observer>, class: Class, output: &Output) {
    let key = submission_key(class);
    metric_update(metrics, |collector, now| {
        let _ = collector.sample(
            key,
            now,
            Occupancy {
                bytes: Some(Extent {
                    used: output
                        .pending
                        .as_ref()
                        .map_or(0, |pending| pending.length as u64),
                    capacity: Some(output.bytes.len() as u64),
                }),
                items: Some(Extent {
                    used: u64::from(output.pending.is_some()),
                    capacity: Some(1),
                }),
            },
        );
        let _ = collector.sample(
            Key {
                site: Site::TlsReceipt,
                ..key
            },
            now,
            Occupancy {
                bytes: None,
                items: Some(Extent {
                    used: u64::from(
                        output
                            .pending
                            .as_ref()
                            .is_some_and(|pending| pending.receipt.is_some()),
                    ),
                    capacity: Some(1),
                }),
            },
        );
    });
}
fn metric_input(metrics: &mut Option<Observer>, index: usize, input: &Input, limits: Limits) {
    // An occupied input cell suppresses another read, but says nothing about
    // whether more peer bytes are ready. Record occupancy, not an inferred wait.
    metric_update(metrics, |collector, now| {
        let _ = collector.sample(
            lane_key(Site::TlsInput, index, MetricClass::Shared),
            now,
            Occupancy {
                bytes: Some(Extent {
                    used: (input.prefix_used + input.body_used) as u64,
                    capacity: Some((limits.max_record_bytes + FRAMING_BYTES) as u64),
                }),
                items: Some(Extent {
                    used: u64::from(input.prefix_used != 0 || input.body_used != 0),
                    capacity: Some(1),
                }),
            },
        );
    });
}
fn buffer(bytes: usize) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    result.try_reserve_exact(bytes).map_err(io::Error::other)?;
    if result.capacity() != bytes {
        return Err(input("retained TLS buffer capacity differs from plan"));
    }
    result.resize(bytes, 0);
    Ok(result)
}
fn before(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(expired())
    } else {
        Ok(())
    }
}
fn input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn exhausted() -> io::Error {
    io::Error::other("retained TLS checked capacity or counter exhausted")
}
fn expired() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "retained TLS original record cap expired",
    )
}

#[cfg(test)]
#[path = "retained_tls_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::test_bundle_pair;

// Internal timer/framing regressions may use a synthetic stream without exposing
// a public authentication constructor or claiming actual TLS/member evidence.
#[cfg(test)]
pub(crate) fn test_framing_adapter(
    capacity: usize,
) -> io::Result<(Adapter, tokio::io::DuplexStream)> {
    tests::framing_pair(capacity)
}
