//! Read-only connection counters shared by Common and Hub.

/// A single Quinn connection observation. Packet counters include the handshake.
/// UDP datagrams can contain multiple QUIC packets. Loss is declared by Quinn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportSample {
    /// Smoothed path RTT in microseconds.
    pub rtt_us: u64,
    /// Current path congestion window in bytes.
    pub cwnd_bytes: u64,
    /// Congestion events observed by the controller.
    pub congestion_events: u64,
    /// Packets declared lost, including potential spurious losses.
    pub lost_quic_packets: u64,
    /// Bytes in those packets.
    pub lost_quic_bytes: u64,
    /// QUIC packets sent.
    pub sent_quic_packets: u64,
    /// UDP datagrams sent.
    pub udp_tx_datagrams: u64,
    /// UDP datagrams received.
    pub udp_rx_datagrams: u64,
    /// Outgoing UDP payload bytes seen by Quinn.
    pub udp_tx_payload_bytes: u64,
    /// Incoming UDP payload bytes seen by Quinn.
    pub udp_rx_payload_bytes: u64,
    /// The reported microsecond count saturated.
    pub rtt_conversion_overflow: bool,
}

impl From<&quinn::ConnectionStats> for TransportSample {
    fn from(stats: &quinn::ConnectionStats) -> Self {
        let micros = u64::try_from(stats.path.rtt.as_micros());
        Self {
            rtt_us: micros.unwrap_or(u64::MAX),
            rtt_conversion_overflow: micros.is_err(),
            cwnd_bytes: stats.path.cwnd,
            congestion_events: stats.path.congestion_events,
            lost_quic_packets: stats.path.lost_packets,
            lost_quic_bytes: stats.path.lost_bytes,
            sent_quic_packets: stats.path.sent_packets,
            udp_tx_datagrams: stats.udp_tx.datagrams,
            udp_rx_datagrams: stats.udp_rx.datagrams,
            udp_tx_payload_bytes: stats.udp_tx.bytes,
            udp_rx_payload_bytes: stats.udp_rx.bytes,
        }
    }
}

impl TransportSample {
    /// Numeric fields in the original Common diagnostic order.
    pub fn fields(self) -> [(&'static str, u64); 10] {
        [
            ("rtt_us", self.rtt_us),
            ("cwnd_bytes", self.cwnd_bytes),
            ("congestion_events", self.congestion_events),
            ("lost_quic_packets", self.lost_quic_packets),
            ("lost_quic_bytes", self.lost_quic_bytes),
            ("sent_quic_packets", self.sent_quic_packets),
            ("udp_tx_datagrams", self.udp_tx_datagrams),
            ("udp_rx_datagrams", self.udp_rx_datagrams),
            ("udp_tx_payload_bytes", self.udp_tx_payload_bytes),
            ("udp_rx_payload_bytes", self.udp_rx_payload_bytes),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_packet_and_datagram_counts_and_marks_overflow() {
        let mut s = quinn::ConnectionStats::default();
        s.path.rtt = std::time::Duration::from_nanos(1999);
        s.path.cwnd = 2;
        s.path.congestion_events = 3;
        s.path.lost_packets = 4;
        s.path.lost_bytes = 5;
        s.path.sent_packets = 6;
        s.udp_tx.datagrams = 7;
        s.udp_rx.datagrams = 8;
        s.udp_tx.bytes = 9;
        s.udp_rx.bytes = 10;
        let sample = TransportSample::from(&s);
        assert!(!sample.rtt_conversion_overflow);
        assert_eq!(
            sample.fields().map(|(_, v)| v),
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        );
        s.path.rtt = std::time::Duration::MAX;
        let sample = TransportSample::from(&s);
        assert!(sample.rtt_conversion_overflow);
        assert_eq!(sample.rtt_us, u64::MAX);
    }
}
