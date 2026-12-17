//! One packet loop per Hub attachment. The lifecycle owner supplies shutdown,
//! reconnect, and reporting without spawning a second device or session task.
use super::{HubClientFileConfig, invalid};
use crate::native::Native;
use l2tunnel_device::{PacketDevice, READ_BUFFER_BYTES};
use l2tunnel_platform_vxlan::{VxlanConfig, VxlanDevice};
use l2tunnel_runtime::hub::HubClient;
use l2tunnel_vxlan::Vni;
use std::io;
use std::time::Duration;

const READ_BUDGET: usize = 256;
const WRITE_BUDGET: usize = 64;

/// Device and virtual-port observations for one bounded turn. A rejected
/// enqueue or write counts only as a read from the corresponding source.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct HubPacketCounts {
    /// Packets read from the attachment.
    pub device_read: u64,
    /// Packets accepted by the bounded Hub virtual port.
    pub admitted: u64,
    /// Bytes in the accepted packets.
    pub admitted_bytes: u64,
    /// Packets read from the Hub virtual port.
    pub received: u64,
    /// Successful writes to the attachment.
    pub device_written: u64,
}

/// Why packet forwarding stopped, before the owner collects the final reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubForwardExit {
    /// The authenticated session closed its delivery channel.
    SessionEnded,
    /// A local shutdown signal or loss of the controlling caller.
    Shutdown,
    /// Device EOF, invalid packet length, or loss of its readiness descriptor.
    DeviceClosed,
    /// Permanent local adapter I/O failure.
    DeviceError(io::ErrorKind),
}

/// An attachment stays with the owner across reconnects.
pub struct HubAttachment(Device);

enum Device {
    Headless,
    #[cfg(unix)]
    Ready(tokio::io::unix::AsyncFd<Native>),
    #[cfg(not(unix))]
    Native(Native),
    Vxlan(VxlanDevice),
}

impl HubAttachment {
    pub(crate) fn headless() -> Self {
        Self(Device::Headless)
    }

    #[cfg(unix)]
    pub(crate) fn layer(&self) -> Option<l2tunnel_device::PacketLayer> {
        match &self.0 {
            Device::Headless => None,
            Device::Ready(fd) => Some(fd.get_ref().layer()),
            Device::Vxlan(device) => Some(device.layer()),
        }
    }

    pub(crate) fn attached(&self) -> bool {
        !matches!(self.0, Device::Headless)
    }

    /// Register a platform-owned native device once before the first connect.
    pub fn native(device: Native) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let fd =
                tokio::io::unix::AsyncFd::with_interest(device, tokio::io::Interest::READABLE)?;
            Ok(Self(Device::Ready(fd)))
        }
        #[cfg(not(unix))]
        {
            Ok(Self(Device::Native(device)))
        }
    }

    /// Bind the validated driverless VXLAN configuration if requested.
    pub fn vxlan(config: &HubClientFileConfig) -> io::Result<Option<(Self, String)>> {
        let (bind, peer, raw_vni) = match (config.vxlan_bind, config.vxlan_peer, config.vni) {
            (None, None, None) => return Ok(None),
            (Some(bind), Some(peer), Some(vni)) => (bind, peer, vni),
            _ => return Err(invalid("VXLAN requires vxlan_bind, vxlan_peer and vni")),
        };
        let vni =
            Vni::new(raw_vni).map_err(|e| invalid(format!("invalid vni {raw_vni}: {e:?}")))?;
        let max_frame_bytes = usize::from(config.device_mtu.saturating_add(18)).clamp(1518, 9216);
        let device = VxlanDevice::bind(
            bind,
            VxlanConfig {
                peer,
                vni,
                max_frame_bytes,
                receive_budget: READ_BUDGET,
            },
        )?;
        Ok(Some((
            Self(Device::Vxlan(device)),
            format!("vxlan:{bind}/vni:{raw_vni}"),
        )))
    }

    /// Forward packets until the session or device closes. The owner can
    /// cancel this future between turns without leaving an I/O task behind.
    pub async fn forward(
        &mut self,
        client: &mut HubClient,
        report: impl FnMut(HubPacketCounts),
    ) -> HubForwardExit {
        let mut packets = Vec::with_capacity(WRITE_BUDGET);
        match &mut self.0 {
            Device::Headless => {
                while client.recv_many_packets(&mut packets, WRITE_BUDGET).await != 0 {
                    packets.clear();
                }
                HubForwardExit::SessionEnded
            }
            #[cfg(unix)]
            Device::Ready(fd) => {
                let mut report = report;
                let mut input = vec![0; READ_BUFFER_BYTES];
                loop {
                    tokio::select! {
                        n = client.recv_many_packets(&mut packets, WRITE_BUDGET) => {
                            if n == 0 { return HubForwardExit::SessionEnded; }
                            let (counts,failure) = write_batch(IoPath::Native, fd.get_mut(), &mut packets);
                            report(counts);
                            if let Some(kind)=failure { return HubForwardExit::DeviceError(kind); }
                        }
                        ready = fd.readable_mut() => {
                            let mut guard = match ready {
                                Ok(guard) => guard,
                                Err(e) => return HubForwardExit::DeviceError(e.kind()),
                            };
                            let (counts, state) = read_batch(IoPath::Native, guard.get_inner_mut(), &mut input, |pkt| client.send_packet(pkt));
                            if counts.device_read != 0 { report(counts); }
                            match state {
                                ReadState::Failed(kind) => return HubForwardExit::DeviceError(kind),
                                ReadState::Closed => return HubForwardExit::DeviceClosed,
                                ReadState::Idle => guard.clear_ready(),
                                ReadState::Budget => {}
                            }
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            Device::Native(dev) => forward_polled(client, dev, &mut packets, report).await,
            Device::Vxlan(dev) => forward_polled(client, dev, &mut packets, report).await,
        }
    }
}

async fn forward_polled(
    client: &mut HubClient,
    dev: &mut impl PacketDevice<Error = io::Error>,
    packets: &mut Vec<Vec<u8>>,
    mut report: impl FnMut(HubPacketCounts),
) -> HubForwardExit {
    let mut input = vec![0; READ_BUFFER_BYTES];
    let mut poll = tokio::time::interval(Duration::from_micros(250));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            n = client.recv_many_packets(packets, WRITE_BUDGET) => {
                if n == 0 { return HubForwardExit::SessionEnded; }
                let (counts,failure) = write_batch(IoPath::Polled, dev, packets);
                report(counts);
                if let Some(kind)=failure { return HubForwardExit::DeviceError(kind); }
            }
            _ = poll.tick() => {
                let (counts, state) = read_batch(IoPath::Polled, dev, &mut input, |pkt| client.send_packet(pkt));
                if counts.device_read != 0 { report(counts); }
                if let ReadState::Failed(kind) = state { return HubForwardExit::DeviceError(kind); }
                if state == ReadState::Closed { return HubForwardExit::DeviceClosed; }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum IoPath {
    #[cfg(unix)]
    Native,
    Polled,
}

impl IoPath {
    fn link_interrupted(self, _error: &io::Error) -> bool {
        match self {
            #[cfg(unix)]
            Self::Native => {
                l2tunnel_runtime::secure_udp::transport::is_transient_native_device_error(_error)
            }
            Self::Polled => false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReadState {
    Idle,
    Budget,
    Closed,
    Failed(io::ErrorKind),
}

fn read_batch(
    path: IoPath,
    dev: &mut impl PacketDevice<Error = io::Error>,
    input: &mut [u8],
    mut send: impl FnMut(Vec<u8>) -> bool,
) -> (HubPacketCounts, ReadState) {
    let mut counts = HubPacketCounts::default();
    for _ in 0..READ_BUDGET {
        let n = match dev.receive(input) {
            Ok(Some(n)) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return (counts, ReadState::Closed);
            }
            Ok(None) => return (counts, ReadState::Idle),
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock => return (counts, ReadState::Idle),
                io::ErrorKind::Interrupted | io::ErrorKind::InvalidData => continue,
                // Wait for fresh readiness after a TAP/TUN link transition.
                _ if path.link_interrupted(&e) => return (counts, ReadState::Idle),
                kind => return (counts, ReadState::Failed(kind)),
            },
        };
        let Some(packet) = input.get(..n) else {
            return (counts, ReadState::Closed);
        };
        counts.device_read += 1;
        if send(packet.to_vec()) {
            counts.admitted += 1;
            counts.admitted_bytes += n as u64;
        }
    }
    (counts, ReadState::Budget)
}

fn write_batch(
    path: IoPath,
    dev: &mut impl PacketDevice<Error = io::Error>,
    packets: &mut Vec<Vec<u8>>,
) -> (HubPacketCounts, Option<io::ErrorKind>) {
    let mut counts = HubPacketCounts {
        received: packets.len() as u64,
        ..Default::default()
    };
    for packet in packets.drain(..) {
        let result = match dev.transmit(&packet) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => dev.transmit(&packet),
            result => result,
        };
        match result {
            Ok(()) => counts.device_written += 1,
            Err(e) => match e.kind() {
                io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::InvalidData => {}
                // Like backpressure, a transient native write drops just this
                // packet. Only a successful write contributes to device_written.
                _ if path.link_interrupted(&e) => {}
                kind => return (counts, Some(kind)),
            },
        }
    }
    (counts, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tunnel_device::PacketLayer;

    struct DeviceFixture {
        remaining: usize,
        end: Option<io::ErrorKind>,
        writes: Vec<u8>,
    }

    impl PacketDevice for DeviceFixture {
        type Error = io::Error;
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ip
        }
        fn receive(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
            if self.remaining == 0 {
                return match self.end {
                    Some(kind) => Err(kind.into()),
                    None => Ok(None),
                };
            }
            self.remaining -= 1;
            if let Some(first) = output.first_mut() {
                *first = u8::from(self.remaining.is_multiple_of(2));
            }
            Ok(Some(1))
        }
        fn transmit(&mut self, packet: &[u8]) -> io::Result<()> {
            let &[id] = packet else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            self.writes.push(id);
            if id == 4 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if id == 2 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(())
        }
    }

    #[test]
    fn read_budget_preserves_readiness_and_distinguishes_refused_packets() {
        let mut dev = DeviceFixture {
            remaining: READ_BUDGET + 1,
            end: Some(io::ErrorKind::UnexpectedEof),
            writes: Vec::new(),
        };
        let mut input = [0; 8];
        let (counts, state) =
            read_batch(IoPath::Polled, &mut dev, &mut input, |packet| packet == [1]);
        assert_eq!(state, ReadState::Budget);
        assert_eq!(counts.device_read, 256);
        assert_eq!(counts.admitted, 128);
        assert_eq!(counts.admitted_bytes, 128);
        let (last, state) = read_batch(IoPath::Polled, &mut dev, &mut input, |_| false);
        assert_eq!(state, ReadState::Closed);
        assert_eq!(last.device_read, 1);
        assert_eq!(last.admitted, 0);
        for end in [None, Some(io::ErrorKind::WouldBlock)] {
            dev.end = end;
            assert_eq!(
                read_batch(IoPath::Polled, &mut dev, &mut input, |_| false),
                (HubPacketCounts::default(), ReadState::Idle)
            );
        }
        dev.remaining = 1;
        assert_eq!(
            read_batch(IoPath::Polled, &mut dev, &mut [], |_| true),
            (HubPacketCounts::default(), ReadState::Closed)
        );
    }

    #[test]
    fn device_failure_is_terminal_but_interruption_keeps_readiness() {
        let mut dev = DeviceFixture {
            remaining: 0,
            end: Some(io::ErrorKind::Interrupted),
            writes: vec![],
        };
        let mut input = [0; 8];
        assert_eq!(
            read_batch(IoPath::Polled, &mut dev, &mut input, |_| true).1,
            ReadState::Budget
        );
        dev.end = Some(io::ErrorKind::BrokenPipe);
        assert_eq!(
            read_batch(IoPath::Polled, &mut dev, &mut input, |_| true).1,
            ReadState::Failed(io::ErrorKind::BrokenPipe)
        );
        let mut packets = vec![vec![1], vec![4], vec![3]];
        let (counts, failure) = write_batch(IoPath::Polled, &mut dev, &mut packets);
        assert_eq!(failure, Some(io::ErrorKind::BrokenPipe));
        assert_eq!((counts.received, counts.device_written), (3, 1));
        assert_eq!(dev.writes, [1, 4]);
        assert!(packets.is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn native_link_transition_drops_only_failed_writes_and_resumes_on_readiness() {
        struct Link(i32);
        impl PacketDevice for Link {
            type Error = io::Error;
            fn layer(&self) -> PacketLayer {
                PacketLayer::Ethernet
            }
            fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
                Err(io::Error::from_raw_os_error(self.0))
            }
            fn transmit(&mut self, packet: &[u8]) -> io::Result<()> {
                if packet == [2] {
                    return Err(io::Error::from_raw_os_error(self.0));
                }
                Ok(())
            }
        }
        for errno in [5, 100, 105] {
            let mut link = Link(errno);
            let mut packets = vec![vec![1], vec![2], vec![3]];
            let (counts, failure) = write_batch(IoPath::Native, &mut link, &mut packets);
            assert_eq!(failure, None);
            assert_eq!((counts.received, counts.device_written), (3, 2));
            assert!(packets.is_empty());
            assert_eq!(
                read_batch(IoPath::Native, &mut link, &mut [0; 8], |_| true).1,
                ReadState::Idle
            );
        }
        // An EIO outside the native path or a removed interface remains fatal.
        for (path, errno) in [(IoPath::Polled, 5), (IoPath::Native, 19)] {
            let kind = io::Error::from_raw_os_error(errno).kind();
            let mut link = Link(errno);
            assert_eq!(
                write_batch(path, &mut link, &mut vec![vec![2]]).1,
                Some(kind)
            );
            assert_eq!(
                read_batch(path, &mut link, &mut [0; 8], |_| true).1,
                ReadState::Failed(kind)
            );
        }
    }

    #[test]
    fn write_backpressure_accounts_only_accepted_packets_and_retains_order() {
        let mut dev = DeviceFixture {
            remaining: 0,
            end: None,
            writes: Vec::new(),
        };
        let mut packets = vec![vec![1], vec![2], vec![3]];
        let (counts, failure) = write_batch(IoPath::Polled, &mut dev, &mut packets);
        assert_eq!(failure, None);
        assert_eq!(dev.writes, [1, 2, 3]);
        assert_eq!(counts.received, 3);
        assert_eq!(counts.device_written, 2);
        assert!(packets.is_empty());
    }
}
