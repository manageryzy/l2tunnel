//! Opt-in full-duplex retained TLS path bundle.
//! Transport receipts acknowledge bounded custody at the other stream
//! adapter. They do not acknowledge a Hub fabric submission or native write.
mod budget;
mod delivery;
mod drive;
mod records;
pub(crate) use records::{CHANNELS, UserOrder};
pub use records::{ClassWriter, Order, RecordReader, RecordWriter};
use records::{Delivery, Dependency, Owner, Progress, Submission};
mod join;
mod monitor;
pub use monitor::{Monitor, SlotSnapshot};
mod scheduler;
mod wire;
pub use join::{Pool, connect};
use l2tunnel_auth::{AuthenticatedConnection as Conn, SessionInfo};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
    task::JoinSet,
};
pub(crate) const CHUNK: usize = 32 * 1024;
pub(crate) const WINDOW: usize = 4096;
const BYTES: usize = 8 * 1024 * 1024;
pub(crate) const RETAIN_MICROS: u64 = 30_000_000;
const RETAIN: Duration = Duration::from_micros(RETAIN_MICROS);
const STALE: Duration = Duration::from_millis(1500);
const JOIN: Duration = Duration::from_secs(5);

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TLS bundle record")
}
fn closed() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}
fn count(n: usize) -> io::Result<usize> {
    match n {
        2 | 4 => Ok(n),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS bundle requires two or four lanes",
        )),
    }
}
/// Fixed physical width of a retained TLS connection group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Width {
    /// Two independently replaceable connections.
    Two,
    /// Four independently replaceable connections.
    Four,
}

impl Width {
    /// Exact slot count bound into the authenticated session.
    pub const fn lanes(self) -> usize {
        match self {
            Self::Two => 2,
            Self::Four => 4,
        }
    }
}

impl TryFrom<u8> for Width {
    type Error = io::Error;
    fn try_from(value: u8) -> io::Result<Self> {
        match value {
            2 => Ok(Self::Two),
            4 => Ok(Self::Four),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS bundle requires two or four lanes",
            )),
        }
    }
}

/// Keep the existing lab option for old profiles. Never allow it to
/// silently override an explicit file or service selection.
pub fn resolve(width: Option<Width>) -> io::Result<Option<usize>> {
    reconcile(width, requested()?)
}

fn reconcile(width: Option<Width>, legacy: Option<usize>) -> io::Result<Option<usize>> {
    if let Some(width) = width {
        if legacy.is_some_and(|n| n != width.lanes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS bundle policy conflicts with LAB_BUNDLE_LANES",
            ));
        }
        return Ok(Some(width.lanes()));
    }
    Ok(legacy)
}

/// Local experimental profile. Absence preserves the existing stream.
pub fn requested() -> io::Result<Option<usize>> {
    match std::env::var("LAB_BUNDLE_LANES").as_deref() {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Ok("2") => Ok(Some(2)),
        Ok("4") => Ok(Some(4)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LAB_BUNDLE_LANES must be 2 or 4",
        )),
    }
}

/// One logical authenticated stream. Dropping it cancels all of its
/// socket workers and releases the server's session registration.
pub struct Bond {
    info: SessionInfo,
    local: SocketAddr,
    peer: SocketAddr,
    reader: RecordReader,
    writer: RecordWriter,
    monitor: Monitor,
}
impl Bond {
    /// Observe the authenticated socket inventory, also after splitting the stream.
    pub fn monitor(&self) -> Monitor {
        self.monitor.clone()
    }

    /// Original authenticated parent identity.
    pub fn info(&self) -> &SessionInfo {
        &self.info
    }
    /// Address at parent authentication time.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    /// Peer at parent authentication time.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
    /// Tie an auxiliary connection listener to the parent lifetime.
    pub fn spawn(&mut self, task: impl Future<Output = ()> + Send + 'static) {
        self.reader.workers.spawn(task);
    }
    /// Split one logical transport into a record reader and writer.
    pub fn into_records(self) -> (RecordReader, RecordWriter) {
        (self.reader, self.writer)
    }
    fn start(
        first: &Conn,
        n: usize,
        lease: Option<join::Lease>,
    ) -> io::Result<(Self, mpsc::Sender<wire::Event>)> {
        let (outgoing, source) = mpsc::channel(64);
        let (dest, incoming) = mpsc::channel(64);
        let (consumed, receipts) = mpsc::channel(WINDOW);
        let (events, input) = mpsc::channel(128);
        let limit = budget::configured()?;
        let progress = Arc::new(Mutex::new(Progress::default()));
        let mut workers = JoinSet::new();
        let mut publisher = monitor::Publisher::new(n);
        publisher.0.limit = limit;
        let monitor = publisher.0.clone();
        let (runner, scheduler) = drive::driven(scheduler::run(
            publisher,
            input,
            source,
            dest,
            receipts,
            Owner(progress.clone()),
        ));
        workers.spawn(runner);
        Ok((
            Self {
                info: *first.info(),
                local: first.local_addr()?,
                peer: first.peer_addr()?,
                reader: RecordReader {
                    incoming,
                    current: None,
                    pos: 0,
                    consumed,
                    workers,
                    _lease: lease,
                },
                writer: RecordWriter::new(outgoing, progress, scheduler),
                monitor,
            },
            events,
        ))
    }
}
/// Congestion control belongs to each socket. The explicit Linux lab profile
/// changes neither the host default nor the inner application TCP algorithm.
fn configure_socket(c: &Conn) -> io::Result<()> {
    if std::env::var_os("LAB_BUNDLE_BBR").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let socket = socket2::SockRef::from(c.tcp_ref());
        socket.set_tcp_congestion(b"bbr")?;
        if socket.tcp_congestion()?.split(|c| *c == 0).next() != Some(&b"bbr"[..]) {
            return Err(io::Error::other(
                "TLS bundle TCP_CONGESTION readback mismatch",
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = c;
        Err(io::ErrorKind::Unsupported.into())
    }
}
impl AsyncRead for Bond {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}
impl AsyncWrite for Bond {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod width_tests {
    use super::*;

    #[test]
    fn explicit_width_is_bounded_and_never_silently_changed() -> io::Result<()> {
        for count in 0..=u8::MAX {
            let width = Width::try_from(count);
            assert_eq!(width.is_ok(), matches!(count, 2 | 4));
            if let Ok(width) = width {
                let expected = Some(usize::from(count));
                assert_eq!(reconcile(Some(width), None)?, expected);
                assert_eq!(reconcile(Some(width), expected)?, expected);
                assert_eq!(reconcile(None, expected)?, expected);
                assert!(reconcile(Some(width), Some(6 - usize::from(count))).is_err());
            }
        }
        assert_eq!(reconcile(None, None)?, None);
        Ok(())
    }
}
