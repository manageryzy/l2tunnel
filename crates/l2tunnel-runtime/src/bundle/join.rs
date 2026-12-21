//! TLS-authenticated parent admission and replacement of individual physical slots.
//! Each replacement proves access to *both* TLS exporters and consumes a fresh
//! server challenge. No parent secret is sent to, or accepted from, the wire.
use super::*;
use l2tunnel_auth::{Direction, KeyPurpose, Secret, TlsIoProfile};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep_until, timeout_at};
use zeroize::Zeroizing;

type Id = [u8; 16];
const INITIAL: u8 = 0;
const ACCEPTED: u8 = 1;
const REJOIN: u8 = 2;
const MAX_PARENTS: usize = 1024;

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn within(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(expired())
    } else {
        Ok(())
    }
}

fn expired() -> io::Error {
    io::ErrorKind::TimedOut.into()
}

// Full-duplex v4. Every capacity in this fixed preface must match before
// the upper-layer handshake starts. A legacy stream cannot silently downgrade.
fn preface(n: usize, kind: u8) -> [u8; 20] {
    let mut b = [0; 20];
    b[..6].copy_from_slice(b"L2TB\x04\x01");
    b[6] = n as u8;
    b[7] = kind;
    b[8..12].copy_from_slice(&(CHUNK as u32).to_be_bytes());
    b[12..16].copy_from_slice(&(WINDOW as u32).to_be_bytes());
    b[16..20].copy_from_slice(&(BYTES as u32).to_be_bytes());
    b
}

struct Authority {
    client: Secret,
    server: Secret,
}
impl Authority {
    fn from(io: &Conn, slot: usize) -> io::Result<Self> {
        let export = |direction| {
            io.export_key(KeyPurpose::LaneJoin, direction, slot as u32)
                .map_err(|_| denied())
        };
        Ok(Self {
            client: export(Direction::ClientToServer)?,
            server: export(Direction::ServerToClient)?,
        })
    }
}
struct Parent {
    info: SessionInfo,
    keys: Vec<Authority>,
}
impl Parent {
    fn new(first: &Conn, n: usize) -> io::Result<Self> {
        Ok(Self {
            info: *first.info(),
            keys: (0..n)
                .map(|i| Authority::from(first, i))
                .collect::<io::Result<_>>()?,
        })
    }
    fn verify(&self, c: &Conn, n: usize) -> io::Result<()> {
        let mut info = *c.info();
        if c.profile() != TlsIoProfile::TcpTls
            || info.session_id == self.info.session_id
            || n != self.keys.len()
        {
            return Err(denied());
        }
        info.session_id = self.info.session_id;
        if self.info != info {
            return Err(denied());
        }
        Ok(())
    }
}

struct Proof {
    key: hmac::Key,
    context: Zeroizing<Vec<u8>>,
}
impl Proof {
    fn new(
        parent: &Parent,
        c: &Conn,
        slot: usize,
        generation: u64,
        nonce: &[u8; 32],
        direction: Direction,
    ) -> io::Result<Self> {
        let keys = parent.keys.get(slot).ok_or_else(denied)?;
        let lane = c
            .export_key(KeyPurpose::LaneJoin, direction, slot as u32)
            .map_err(|_| denied())?;
        let (base, role) = match direction {
            Direction::ClientToServer => (&keys.client, 1),
            Direction::ServerToClient => (&keys.server, 2),
        };
        let mut context = Zeroizing::new(Vec::with_capacity(192));
        context.extend_from_slice(b"l2tunnel/bundle/slot-join/v4");
        context.extend_from_slice(&preface(parent.keys.len(), REJOIN));
        context.extend_from_slice(&parent.info.session_id);
        context.extend_from_slice(&parent.info.config.digest.0);
        context.extend_from_slice(&c.info().session_id);
        context.extend_from_slice(&[role, slot as u8]);
        context.extend_from_slice(&generation.to_be_bytes());
        context.extend_from_slice(nonce);
        context.extend_from_slice(lane.expose_bytes());
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, base.expose_bytes()),
            context,
        })
    }
    async fn send(self, c: &mut Conn) -> io::Result<()> {
        let tag = hmac::sign(&self.key, &self.context);
        c.write_all(tag.as_ref()).await?;
        c.flush().await
    }
    async fn verify(self, c: &mut Conn) -> io::Result<()> {
        let mut tag = [0u8; 32];
        c.read_exact(&mut tag).await?;
        hmac::verify(&self.key, &self.context, &tag).map_err(|_| denied())
    }
}

struct Slot {
    last: Mutex<u64>,
    tx: mpsc::Sender<(u64, Conn)>,
}
fn advance(last: &mut u64, generation: u64, deadline: Instant) -> io::Result<()> {
    within(deadline)?;
    if generation <= *last {
        return Err(denied());
    }
    *last = generation;
    Ok(())
}

struct Active {
    parent: Parent,
    slots: Vec<Slot>,
}
/// One bounded roster per listener, shared by authenticated TCP accept tasks.
#[derive(Default, Clone)]
pub struct Pool(Arc<Mutex<HashMap<Id, Arc<Active>>>>);

pub(super) struct Lease(Pool, Id);
impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut m) = self.0.0.lock() {
            m.remove(&self.1);
        }
    }
}

impl Pool {
    /// A new parent yields its logical stream. A verified join transfers its
    /// socket directly to the slot supervisor and consumes no new peer slot.
    pub async fn accept(&self, c: Conn, lanes: usize) -> io::Result<Option<Bond>> {
        self.admit(c, lanes, true).await
    }
    /// An ongoing fixed-peer listener may only repair its existing session.
    /// Reject a second INITIAL before reserving a parent or sending ACCEPTED.
    pub async fn accept_rejoin(&self, c: Conn, lanes: usize) -> io::Result<()> {
        match self.admit(c, lanes, false).await? {
            None => Ok(()),
            Some(_) => Err(denied()),
        }
    }
    async fn admit(&self, c: Conn, lanes: usize, allow_parent: bool) -> io::Result<Option<Bond>> {
        let deadline = Instant::now() + JOIN;
        let n = count(lanes)?;
        if c.profile() != TlsIoProfile::TcpTls || c.info().peer_member != Some(c.info().member) {
            return Err(denied());
        }
        configure_socket(&c)?;
        timeout_at(deadline, self.accept_inner(c, n, allow_parent, deadline))
            .await
            .map_err(|_| expired())?
    }
    async fn accept_inner(
        &self,
        mut c: Conn,
        n: usize,
        allow_parent: bool,
        deadline: Instant,
    ) -> io::Result<Option<Bond>> {
        let mut header = [0; 20];
        c.read_exact(&mut header).await?;
        within(deadline)?;
        if header == preface(n, REJOIN) {
            self.rejoin(c, n, deadline).await?;
            return Ok(None);
        }
        if header != preface(n, INITIAL) {
            return Err(invalid());
        }
        if !allow_parent {
            return Err(denied());
        }
        let id = c.info().session_id;
        let parent = Parent::new(&c, n)?;
        let (slots, receivers): (Vec<_>, Vec<_>) = (0..n)
            .map(|_| {
                let (tx, rx) = mpsc::channel(1);
                (
                    Slot {
                        last: Mutex::new(0),
                        tx,
                    },
                    rx,
                )
            })
            .unzip();
        {
            let mut m = self.0.lock().map_err(|_| closed())?;
            if m.len() >= MAX_PARENTS || m.contains_key(&id) {
                return Err(denied());
            }
            m.insert(id, Arc::new(Active { parent, slots }));
        }
        let lease = Lease(self.clone(), id);
        let (mut bond, events) = Bond::start(&c, n, Some(lease))?;
        within(deadline)?;
        c.write_all(&preface(n, ACCEPTED)).await?;
        c.flush().await?;
        within(deadline)?;
        let mut first = Some(c);
        for (slot, rx) in receivers.into_iter().enumerate() {
            bond.spawn(serve_slot(slot, first.take(), rx, events.clone()));
        }
        Ok(Some(bond))
    }
    async fn rejoin(&self, mut c: Conn, n: usize, deadline: Instant) -> io::Result<()> {
        let mut id = [0; 16];
        c.read_exact(&mut id).await?;
        let slot = usize::from(c.read_u8().await?);
        let generation = c.read_u64().await?;
        let active = self
            .0
            .lock()
            .map_err(|_| closed())?
            .get(&id)
            .cloned()
            .ok_or_else(denied)?;
        active.parent.verify(&c, n)?;
        let target = active.slots.get(slot).ok_or_else(denied)?;
        if generation <= *target.last.lock().map_err(|_| closed())? {
            return Err(denied());
        }
        let mut nonce = [0; 32];
        SystemRandom::new().fill(&mut nonce).map_err(|_| denied())?;
        within(deadline)?;
        c.write_all(&nonce).await?;
        c.flush().await?;
        Proof::new(
            &active.parent,
            &c,
            slot,
            generation,
            &nonce,
            Direction::ClientToServer,
        )?
        .verify(&mut c)
        .await?;
        // A single reserved handoff also serializes concurrent responses.
        // A failed acknowledgement burns its generation and leaves the old
        // worker untouched. Only a successful exchange can supersede it.
        let permit = target.tx.try_reserve().map_err(|_| denied())?;
        {
            let mut last = target.last.lock().map_err(|_| closed())?;
            advance(&mut last, generation, deadline)?;
        }
        Proof::new(
            &active.parent,
            &c,
            slot,
            generation,
            &nonce,
            Direction::ServerToClient,
        )?
        .send(&mut c)
        .await?;
        within(deadline)?;
        if target.tx.is_closed() {
            return Err(denied());
        }
        permit.send((generation, c));
        Ok(())
    }
}

async fn serve_slot(
    slot: usize,
    first: Option<Conn>,
    mut rx: mpsc::Receiver<(u64, Conn)>,
    events: mpsc::Sender<wire::Event>,
) {
    let mut task = JoinSet::new();
    if let Some(c) = first {
        task.spawn(wire::lane(c, slot, 0, events.clone()));
    }
    loop {
        tokio::select! {
            _=task.join_next(),if !task.is_empty()=>{},
            next=rx.recv()=>{
                let Some((epoch,c))=next else{break};
                task.shutdown().await;
                task.spawn(wire::lane(c,slot,epoch,events.clone()));
            }
        }
    }
}

/// Each slot owns its retry clock. Count time spent inside a failed join
/// toward the interval between attempts. Otherwise a slow failure adds
/// a second idle delay just when the route may have recovered.
#[derive(Default)]
struct Rejoin {
    first: Option<Instant>,
    due: Option<Instant>,
    interval: Duration,
}

impl Rejoin {
    fn starting(&mut self, slot: usize, now: Instant) {
        // Spread a parent's simultaneous retries across its physical slots.
        // Bound the fast phase by the existing retention horizon. A single
        // permanently inaccessible slot can outlive that horizon while its
        // siblings stay healthy. Restore the original long backoff then.
        let since = *self.first.get_or_insert(now);
        let cap = if now.duration_since(since) < RETAIN {
            Duration::from_millis(600 + 60 * slot.min(3) as u64)
        } else {
            Duration::from_secs(2)
        };
        self.interval = (self.interval * 2).clamp(Duration::from_millis(100), cap);
        self.due = Some(now + self.interval);
    }

    fn ended(&mut self, stable: bool, now: Instant) {
        if stable {
            *self = Self::default();
        } else {
            // A successful join followed by immediate EOF still needs a
            // cooling interval, even after an expensive handshake.
            self.due = Some(now + self.interval);
        }
    }
}

// A restored path may still blackhole every TCP tuple opened during an
// outage. Do not spend the entire five-second join deadline on all of them.
// Let one slot try a fresh tuple while the others can finish a slow join.
// Only a pending attempt may claim the early retry. A permanently failing
// slot cannot monopolize it while a different slot is waiting on a TCP read.
const REJOIN_PROBE: Duration = Duration::from_millis(1200);

#[derive(Default)]
struct JoinRefresh(Mutex<[Option<Instant>; 4]>);

impl JoinRefresh {
    fn claim(&self, monitor: &Monitor, slot: usize, now: Instant) -> bool {
        if monitor.slots().iter().any(|socket| !socket.suspect) {
            return false;
        }
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Limit early expiry across the entire parent. After a slot retries,
        // protect its next slow handshake even if it is the only usable route.
        if last
            .iter()
            .flatten()
            .any(|&t| now.duration_since(t) < REJOIN_PROBE)
        {
            return false;
        }
        let Some(entry) = last.get_mut(slot) else {
            return false;
        };
        if entry.is_some_and(|t| now.duration_since(t) < JOIN + REJOIN_PROBE) {
            return false;
        }
        *entry = Some(now);
        true
    }
}

async fn wait_for_join<T>(
    attempt: impl Future<Output = io::Result<T>>,
    deadline: Instant,
    monitor: &Monitor,
    slot: usize,
    refresh: &JoinRefresh,
) -> io::Result<T> {
    // Keep partial reads across timer ticks while another slot works. The same
    // pinned future, including partial reads, lives until success or expiry.
    tokio::pin!(attempt);
    loop {
        let check = (Instant::now() + REJOIN_PROBE).min(deadline);
        if let Ok(result) = timeout_at(check, &mut attempt).await {
            return result;
        }
        let now = Instant::now();
        if now >= deadline || refresh.claim(monitor, slot, now) {
            return Err(expired());
        }
    }
}

/// Establish one parent stream. Each requested slot has an independent
/// supervisor which opens fresh, fully authenticated TLS sockets on failure.
pub async fn connect<F, T>(mut first: Conn, lanes: usize, dial: F) -> io::Result<Bond>
where
    F: Fn() -> T + Send + Sync + 'static,
    T: Future<Output = io::Result<Conn>> + Send + 'static,
{
    let n = count(lanes)?;
    if first.profile() != TlsIoProfile::TcpTls || first.info().peer_member.is_some() {
        return Err(denied());
    }
    let deadline = Instant::now() + JOIN;
    timeout_at(deadline, async {
        first.write_all(&preface(n, INITIAL)).await?;
        first.flush().await?;
        let mut reply = [0; 20];
        first.read_exact(&mut reply).await?;
        if reply != preface(n, ACCEPTED) {
            return Err(invalid());
        }
        within(deadline)
    })
    .await
    .map_err(|_| expired())??;
    configure_socket(&first)?;
    let parent = Arc::new(Parent::new(&first, n)?);
    let (mut bond, events) = Bond::start(&first, n, None)?;
    let dial = Arc::new(dial);
    let refresh = Arc::new(JoinRefresh::default());
    let mut initial = Some(first);
    for slot in 0..n {
        let events = events.clone();
        let parent = parent.clone();
        let dial = dial.clone();
        let monitor = bond.monitor();
        let refresh = refresh.clone();
        let mut conn = initial.take();
        bond.spawn(async move {
            let mut generation = 0u64;
            let mut task = JoinSet::new();
            let mut retry = Rejoin::default();
            loop {
                if let Some(c) = conn.take() {
                    task.spawn(wire::lane(c, slot, generation, events.clone()));
                    let stable = matches!(task.join_next().await, Some(Ok(true)));
                    retry.ended(stable, Instant::now());
                }
                if let Some(deadline) = retry.due {
                    sleep_until(deadline).await;
                }
                retry.starting(slot, Instant::now());
                let Some(next) = generation.checked_add(1) else {
                    break;
                };
                generation = next;
                let deadline = Instant::now() + JOIN;
                let attempt = async {
                    let mut c = dial().await?;
                    configure_socket(&c)?;
                    within(deadline)?;
                    parent.verify(&c, n)?;
                    c.write_all(&preface(n, REJOIN)).await?;
                    c.write_all(&parent.info.session_id).await?;
                    c.write_u8(slot as u8).await?;
                    c.write_u64(generation).await?;
                    c.flush().await?;
                    let mut nonce = [0; 32];
                    c.read_exact(&mut nonce).await?;
                    Proof::new(
                        &parent,
                        &c,
                        slot,
                        generation,
                        &nonce,
                        Direction::ClientToServer,
                    )?
                    .send(&mut c)
                    .await?;
                    Proof::new(
                        &parent,
                        &c,
                        slot,
                        generation,
                        &nonce,
                        Direction::ServerToClient,
                    )?
                    .verify(&mut c)
                    .await?;
                    within(deadline)?;
                    Ok::<_, io::Error>(c)
                };
                if let Ok(c) = wait_for_join(attempt, deadline, &monitor, slot, &refresh).await {
                    conn = Some(c)
                }
            }
        });
    }
    Ok(bond)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejoin_spaces_failed_attempts_and_bounds_the_fast_phase() {
        let start = Instant::now();
        for slot in 0..4 {
            let mut retry = Rejoin::default();
            let mut now = start;
            assert!(retry.due.is_none());
            for wait in [100, 200, 400, 600 + 60 * slot as u64] {
                retry.starting(slot, now);
                now += Duration::from_millis(wait);
                assert_eq!(retry.due, Some(now));
            }
            let failed_at = now + JOIN;
            assert!(retry.due.is_some_and(|due| due < failed_at));
            retry.starting(slot, failed_at);
            assert!(retry.interval < Duration::from_secs(1));
            retry.starting(slot, start + RETAIN);
            retry.starting(slot, start + RETAIN + Duration::from_secs(2));
            assert_eq!(retry.interval, Duration::from_secs(2));
        }
    }

    #[test]
    fn brief_rejoins_keep_backoff_until_the_new_lane_is_stable() {
        let now = Instant::now();
        let mut retry = Rejoin::default();
        retry.starting(1, now);
        let connected = now + JOIN;
        let closed = connected + Duration::from_millis(50);
        retry.ended(false, closed);
        assert_eq!(retry.due, Some(closed + Duration::from_millis(100)));
        retry.starting(1, closed + Duration::from_millis(100));
        assert_eq!(retry.interval, Duration::from_millis(200));
        retry.ended(false, closed + STALE);
        assert_eq!(retry.due, Some(closed + STALE + Duration::from_millis(200)));
        retry.ended(true, closed + STALE + Duration::from_secs(2));
        assert!(retry.due.is_none());
        assert!(retry.first.is_none());
        assert!(retry.interval.is_zero());
    }

    #[test]
    fn slot_generation_fences_replay_reordering_and_expiry() -> io::Result<()> {
        let mut generation = 0;
        let future = Instant::now() + JOIN;
        assert!(advance(&mut generation, 0, future).is_err());
        advance(&mut generation, 2, future)?;
        for old in [1, 2] {
            assert!(advance(&mut generation, old, future).is_err());
        }
        assert!(advance(&mut generation, 3, Instant::now()).is_err());
        assert_eq!(generation, 2);
        advance(&mut generation, u64::MAX, future)?;
        assert!(advance(&mut generation, u64::MAX, future).is_err());
        Ok(())
    }
    #[test]
    fn preface_distinguishes_roles_and_geometry() {
        assert_ne!(preface(2, INITIAL), preface(4, INITIAL));
        assert_ne!(preface(2, INITIAL), preface(2, ACCEPTED));
        assert_ne!(preface(4, REJOIN), preface(4, INITIAL));
    }
    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    async fn authenticated_pair() -> TestResult<(Conn, Conn)> {
        use l2tunnel_auth::{ClientTls, MemberAllowlist, MemberKey, ServerTls, SessionConfig};
        let host = "bundle.test";
        let certificate = rcgen::generate_simple_self_signed(vec![host.to_owned()])?;
        let chain = [certificate.cert.der().to_vec()];
        let server = ServerTls::from_der(&chain, &certificate.signing_key.serialize_der())?;
        let client = ClientTls::from_der_roots(&chain)?;
        let member = MemberKey::from_pkcs8(&Zeroizing::new(MemberKey::generate_pkcs8()?))?;
        let allow = MemberAllowlist::new(&[member.public_key()])?;
        let config = SessionConfig {
            layer: l2tunnel_device::PacketLayer::Ip,
            digest: l2tunnel_core::ConfigDigest([7; 32]),
        };
        let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let (a, (b, _)) = tokio::try_join!(
            tokio::net::TcpStream::connect(listen.local_addr()?),
            listen.accept()
        )?;
        Ok(tokio::try_join!(
            l2tunnel_auth::client_connect(a, &client, host, &member, config, JOIN),
            l2tunnel_auth::server_accept(b, &server, &allow, config, JOIN),
        )?)
    }

    #[tokio::test]
    async fn rejoin_only_rejects_a_second_primary_before_ack() -> TestResult {
        let pool = Pool::default();
        let (mut a, b) = authenticated_pair().await?;
        a.write_all(&preface(2, INITIAL)).await?;
        a.flush().await?;
        let rejected = pool.accept_rejoin(b, 2).await;
        assert_eq!(
            rejected.err().map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
        assert!(pool.0.lock().map_err(|_| closed())?.is_empty());
        assert!(
            timeout_at(Instant::now() + JOIN, a.read_u8())
                .await?
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn late_ready_preface_cannot_publish_or_issue_a_challenge() -> TestResult {
        let pool = Pool::default();
        for kind in [INITIAL, REJOIN] {
            let (mut a, b) = authenticated_pair().await?;
            a.write_all(&preface(2, kind)).await?;
            a.flush().await?;
            let rejected = pool.accept_inner(b, 2, true, Instant::now()).await;
            assert_eq!(
                rejected.err().map(|e| e.kind()),
                Some(io::ErrorKind::TimedOut)
            );
            assert!(pool.0.lock().map_err(|_| closed())?.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn both_exporters_and_exact_slot_challenge_bind_the_tag() -> TestResult {
        let (first_a, first_b) = authenticated_pair().await?;
        let a = Parent::new(&first_a, 2)?;
        let b = Parent::new(&first_b, 2)?;
        let (next_a, next_b) = authenticated_pair().await?;
        let (other, _) = authenticated_pair().await?;
        let dir = Direction::ClientToServer;
        let cookie = [13; 32];
        let proof = Proof::new(&a, &next_a, 1, 1, &cookie, dir)?;
        let tag = hmac::sign(&proof.key, &proof.context);
        let valid = Proof::new(&b, &next_b, 1, 1, &cookie, dir)?;
        assert!(hmac::verify(&valid.key, &valid.context, tag.as_ref()).is_ok());
        let wrong = Parent::new(&other, 2)?;
        for bad in [
            Proof::new(&wrong, &next_a, 1, 1, &cookie, dir)?,
            Proof::new(&a, &other, 1, 1, &cookie, dir)?,
            Proof::new(&a, &next_a, 0, 1, &cookie, dir)?,
            Proof::new(&a, &next_a, 1, 2, &cookie, dir)?,
            Proof::new(&a, &next_a, 1, 1, &[2; 32], dir)?,
            Proof::new(&a, &next_a, 1, 1, &cookie, Direction::ServerToClient)?,
        ] {
            assert!(hmac::verify(&bad.key, &bad.context, tag.as_ref()).is_err());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "rejoin_tests.rs"]
mod rejoin_tests;
