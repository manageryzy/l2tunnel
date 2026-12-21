//! Socket inventory for one authenticated parent. A subscriber holds only
//! the small table, never the scheduler, a socket, a writer or the join lease.
use super::{Arc, Mutex, SocketAddr};

/// One current, authenticated physical socket. This is neither an inner
/// flow nor a logical MUX channel. Slot zero is replaceable too.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlotSnapshot {
    /// Stable zero-based index within this parent.
    pub slot: usize,
    /// Monotonically increasing per slot, scoped to this parent only.
    pub generation: u64,
    /// Local address of this generation's actual TCP socket.
    pub local: SocketAddr,
    /// Remote address of the same TCP socket.
    pub peer: SocketAddr,
    /// Temporarily excluded by the scheduler's latest maintenance pass.
    /// A suspect socket may still recover without being replaced.
    pub suspect: bool,
}

type Table = [Option<SlotSnapshot>; 4];

/// Read-only, session-local view of physical TLS connections.
/// Retaining this handle does not extend the transport lifetime.
#[derive(Clone)]
pub struct Monitor {
    width: usize,
    table: Arc<Mutex<Table>>,
    pub(super) limit: Option<super::budget::Limit>,
}

impl std::fmt::Debug for Monitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Monitor")
            .field("width", &self.width)
            .finish_non_exhaustive()
    }
}

impl Monitor {
    /// Negotiated width, including currently disconnected slots.
    pub fn width(&self) -> usize {
        self.width
    }

    /// Current sockets in slot order, including temporarily suspect ones.
    /// A complete outage or a closed scheduler yields an empty list.
    pub fn slots(&self) -> Vec<SlotSnapshot> {
        let snapshot = *self.table.lock().unwrap_or_else(|e| e.into_inner());
        snapshot.into_iter().flatten().collect()
    }
}

/// The scheduler alone fences generations. Publish only changes it accepted,
/// without any locks, counters or address lookups in the record path.
pub(super) struct Publisher(pub(super) Monitor);

impl Publisher {
    pub(super) fn new(width: usize) -> Self {
        Self(Monitor {
            width,
            table: Arc::new(Mutex::new([None; 4])),
            limit: None,
        })
    }

    pub(super) fn install(
        &self,
        slot: usize,
        generation: u64,
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) {
        let mut table = self.0.table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = table.get_mut(slot) {
            // A socket can disappear between authentication and getpeername.
            // Never substitute the previous generation or a synthetic address.
            *current = addresses.map(|(local, peer)| SlotSnapshot {
                slot,
                generation,
                local,
                peer,
                suspect: false,
            });
        }
    }

    pub(super) fn suspect(&self, slot: usize, suspect: bool) {
        let mut table = self.0.table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(Some(entry)) = table.get_mut(slot) {
            entry.suspect = suspect;
        }
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        *self.0.table.lock().unwrap_or_else(|e| e.into_inner()) = [None; 4];
    }
}
