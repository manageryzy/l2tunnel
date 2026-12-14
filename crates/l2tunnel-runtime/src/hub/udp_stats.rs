//! One list defines the shared listener atomics, their snapshot and diagnostic names.

use super::{AtomicU64, Ordering};

macro_rules! udp_stats {
    ($(#[doc = $doc:literal] $name:ident,)*) => {
        /// Per-stage UDP handshake and data-plane counters for [`super::HubServer`].
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct HubUdpStatsSnapshot {
            $(#[doc = $doc] pub $name: u64,)*
        }

        impl HubUdpStatsSnapshot {
            /// Stable field names shared by standalone status and listener meters.
            pub fn fields(&self) -> impl Iterator<Item = (&'static str, u64)> {
                [$( (stringify!($name), self.$name), )*].into_iter()
            }
        }

        #[derive(Default)]
        pub(super) struct HubUdpStats {
            $(pub(super) $name: AtomicU64,)*
        }

        impl HubUdpStats {
            pub(super) fn snapshot(&self) -> HubUdpStatsSnapshot {
                HubUdpStatsSnapshot {
                    $($name: self.$name.load(Ordering::Relaxed),)*
                }
            }
        }
    };
}

udp_stats! {
    /// Total UDP `M1` handshake initiations received.
    m1_received,
    /// UDP `M1` initiations rejected (capacity, malformed, or failed auth).
    m1_rejected,
    /// Duplicate UDP `M1` initiations answered with cached `M2` bytes.
    m1_replayed,
    /// Total UDP `M2` handshake responses transmitted (initial + replays).
    m2_sent,
    /// Total UDP `C_CONF` confirmations received.
    c_conf_received,
    /// UDP `C_CONF` confirmations rejected (unknown/expired or invalid MAC/digest).
    c_conf_rejected,
    /// Total UDP `S_CONF` confirmations transmitted (initial + replays).
    s_conf_sent,
    /// Duplicate UDP `C_CONF` confirmations answered with cached `S_CONF` without creating a second session.
    s_conf_replayed,
    /// Pending UDP handshakes pruned on timeout before receiving `C_CONF`.
    handshakes_expired,
    /// Total UDP datagrams received on the hub UDP socket.
    rx_datagrams,
    /// Incoming UDP datagrams rejected by cover header peek.
    rx_peek_rejected,
    /// Established-phase UDP datagrams referencing an unknown CID/SSRC.
    rx_unknown_session,
    /// Datagrams dropped before authentication because the selected worker queue was full.
    rx_worker_queue_full,
    /// Established-phase UDP datagrams failing cover decode inside a peer worker.
    rx_cover_decode_errors,
    /// Established-phase UDP datagrams failing AEAD authentication/replay open.
    rx_aead_open_errors,
    /// Established-phase decrypted packets forwarded into the L2/L3 fabric.
    rx_forwarded_to_fabric,
    /// Largest UDP datagram received on the hub socket (bytes).
    rx_max_datagram_bytes,
    /// Established-phase UDP datagrams transmitted to peers.
    tx_datagrams,
    /// UDP socket `send_to` errors (handshake or established data).
    tx_send_errors,
    /// Largest UDP datagram transmitted by the hub socket (bytes).
    tx_max_datagram_bytes,
}

impl HubUdpStats {
    pub(super) fn observe_max(slot: &AtomicU64, value: usize) {
        slot.fetch_max(u64::try_from(value).unwrap_or(u64::MAX), Ordering::Relaxed);
    }
}
