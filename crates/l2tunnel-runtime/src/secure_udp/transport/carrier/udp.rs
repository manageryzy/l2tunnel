//! Connected UDP reads, writes and whole-datagram socket receipts.
use super::*;

fn wrapper_buffer(scratch: &mut Vec<u8>, bytes: usize) -> io::Result<&mut [u8]> {
    let len = security::udp_obfs::OBFS_SALT_BYTES
        .checked_add(bytes)
        .ok_or_else(exhausted)?;
    if scratch.len() < len {
        scratch
            .try_reserve_exact(len - scratch.len())
            .map_err(io::Error::other)?;
        scratch.resize(len, 0);
    }
    Ok(&mut scratch[..len])
}

/// Bare UDP socket paired with its cached IP+UDP wire header overhead (`28` IPv4 / `48` IPv6)
/// so the send hot path never invokes `getsockname()` per datagram, plus optional full-packet
/// [`security::udp_obfs::UdpObfs`] masking.
pub(in super::super) struct UdpIo {
    socket: tokio::net::UdpSocket,
    ip_overhead: Option<usize>,
    obfs: Option<std::sync::Arc<security::udp_obfs::UdpObfs>>,
    obfs_buf: Vec<u8>,
}
impl UdpIo {
    pub(in super::super) fn new(socket: tokio::net::UdpSocket) -> Self {
        Self::new_with_obfs(socket, None)
    }
    pub(in super::super) fn new_with_obfs(
        socket: tokio::net::UdpSocket,
        obfs: Option<std::sync::Arc<security::udp_obfs::UdpObfs>>,
    ) -> Self {
        let ip_overhead = socket
            .local_addr()
            .ok()
            .map(|addr| if addr.is_ipv6() { 48 } else { 28 });
        let obfs_buf = if obfs.is_some() {
            vec![0u8; 4096]
        } else {
            Vec::new()
        };
        Self {
            socket,
            ip_overhead,
            obfs,
            obfs_buf,
        }
    }
    pub(in super::super) fn obfs_clone(
        &self,
    ) -> Option<std::sync::Arc<security::udp_obfs::UdpObfs>> {
        self.obfs.clone()
    }
    /// Read at most one datagram per driver quota slot. An invalid wrapper
    /// yields an empty record so the driver counts and rejects it before
    /// decoding. A kernel peek may precede Tokio readiness.
    pub(super) fn receive_one(&mut self, output: &mut [u8], peeked: bool) -> io::Result<usize> {
        let read = |buf: &mut [u8]| {
            if peeked {
                let raw = socket2::SockRef::from(&self.socket);
                std::io::Read::read(&mut &*raw, buf)
            } else {
                self.socket.try_recv(buf)
            }
        };
        let Some(wrapper) = self.obfs.as_ref() else {
            return read(output);
        };
        let scratch = wrapper_buffer(&mut self.obfs_buf, output.len())?;
        let length = read(scratch)?;
        match wrapper.open(&scratch[..length], output) {
            Ok(bytes) => Ok(bytes),
            Err(security::Error::Malformed) => Ok(0),
            Err(error) => Err(io::Error::other(format!("UDP wrapper input {error}"))),
        }
    }

    // Share the socket for credit sampling while the writer exclusively
    // borrows the existing scratch buffer. Each call submits one datagram.
    pub(in super::super) fn sender(
        &mut self,
    ) -> (
        &tokio::net::UdpSocket,
        impl FnMut(&[u8]) -> io::Result<UdpWrite> + '_,
    ) {
        let raw = &self.socket;
        let obfs = self.obfs.as_deref();
        let scratch = &mut self.obfs_buf;
        (raw, move |record: &[u8]| {
            let datagram = if let Some(obfs) = obfs {
                let datagram = wrapper_buffer(scratch, record.len())?;
                let mut salt = [0; security::udp_obfs::OBFS_SALT_BYTES];
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut salt)
                    .map_err(|_| io::Error::other("system randomness unavailable"))?;
                let sealed = obfs
                    .seal(salt, record, datagram)
                    .map_err(|e| io::Error::other(format!("udp-obfs seal: {e}")))?;
                &datagram[..sealed]
            } else {
                record
            };
            let udp_bytes = try_send_udp(raw, datagram)?;
            if udp_bytes != datagram.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial UDP datagram handoff",
                ));
            }
            Ok(UdpWrite {
                record_bytes: record.len(),
                udp_bytes,
            })
        })
    }
    pub(in super::super) fn ip_overhead(&self) -> io::Result<usize> {
        if let Some(overhead) = self.ip_overhead {
            Ok(overhead)
        } else {
            Ok(if self.socket.local_addr()?.is_ipv6() {
                48
            } else {
                28
            })
        }
    }
}
impl std::ops::Deref for UdpIo {
    type Target = tokio::net::UdpSocket;
    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}
/// One socket acceptance. A wrapped datagram includes bytes outside the record.
pub(in super::super) struct UdpWrite {
    pub(in super::super) record_bytes: usize,
    udp_bytes: usize,
}

impl UdpWrite {
    #[cfg(all(test, unix))]
    pub(in super::super) fn plain(bytes: usize) -> Self {
        Self {
            record_bytes: bytes,
            udp_bytes: bytes,
        }
    }

    fn ip_bytes(&self, overhead: usize) -> io::Result<usize> {
        self.udp_bytes.checked_add(overhead).ok_or_else(exhausted)
    }

    pub(in super::super) fn observe(
        &self,
        counters: &mut Counters,
        overhead: usize,
    ) -> io::Result<usize> {
        let bytes = self.ip_bytes(overhead)?;
        counters.socket_accepted_packets = counters.socket_accepted_packets.saturating_add(1);
        counters.socket_accepted_ip_bytes = counters
            .socket_accepted_ip_bytes
            .saturating_add(bytes as u64);
        Ok(bytes)
    }
}

pub(super) fn udp_write(
    socket: &mut UdpIo,
    bytes: &[u8],
    deadline: Instant,
) -> io::Result<SendProgress> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let overhead = socket.ip_overhead()?;
    let (_, mut send) = socket.sender();
    let write = send(bytes)?;
    let accepted_at = Instant::now();
    let ip_bytes = write.ip_bytes(overhead)?;
    Ok(SendProgress::Whole {
        receipt: AcceptedReceipt {
            record_bytes: write.record_bytes,
            udp_bytes: Some(write.udp_bytes),
            charged_bytes: ip_bytes,
            socket_ip_bytes: Some(ip_bytes),
            boundary: crate::secure_udp::SendBoundary::SocketAccepted,
            accepted_at,
            deadline,
        },
        late: accepted_at >= deadline,
    })
}
