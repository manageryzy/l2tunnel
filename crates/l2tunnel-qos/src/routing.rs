//! Pure routing control-plane packet classifier for QoS prioritization.
//!
//! Recognizes dynamic L3/L2 routing protocols (BGP, OSPF, Babel, BFD, RIPng,
//! ICMPv6 ND/RA) so routing adjacencies remain stable under bulk-transfer load.

/// Identified control-plane routing protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RoutingProtocol {
    /// BGP over TCP port 179.
    Bgp,
    /// OSPFv2 / OSPFv3 (IP protocol / Next Header 89).
    Ospf,
    /// Babel routing protocol (UDP port 6696).
    Babel,
    /// Bidirectional Forwarding Detection (UDP ports 3784 / 4784).
    Bfd,
    /// RIP / RIPng (UDP ports 520 / 521).
    Rip,
    /// ICMPv6 Neighbor Discovery / Router Advertisement (types 133..=137).
    Icmpv6Nd,
}

/// Inspect an IPv4 or IPv6 packet and return its routing control-plane protocol, if any.
pub fn classify_ip_routing_control(packet: &[u8]) -> Option<RoutingProtocol> {
    let version = packet.first().map(|b| b >> 4)?;
    let (proto, l4) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            (packet[9], &packet[ihl..])
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            (packet[6], &packet[40..])
        }
        _ => return None,
    };
    match proto {
        89 => Some(RoutingProtocol::Ospf),
        6 if l4.len() >= 4 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            if sport == 179 || dport == 179 {
                Some(RoutingProtocol::Bgp)
            } else {
                None
            }
        }
        17 if l4.len() >= 4 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            if sport == 6696 || dport == 6696 {
                Some(RoutingProtocol::Babel)
            } else if matches!(sport, 3784 | 4784) || matches!(dport, 3784 | 4784) {
                Some(RoutingProtocol::Bfd)
            } else if matches!(sport, 520 | 521) || matches!(dport, 520 | 521) {
                Some(RoutingProtocol::Rip)
            } else {
                None
            }
        }
        58 if !l4.is_empty() && (133..=137).contains(&l4[0]) => Some(RoutingProtocol::Icmpv6Nd),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_bgp_ospf_babel_bfd_and_ignores_bulk() {
        let mut bgp = vec![0u8; 40];
        bgp[0] = 0x45;
        bgp[9] = 6;
        bgp[22..24].copy_from_slice(&179u16.to_be_bytes());
        assert_eq!(
            classify_ip_routing_control(&bgp),
            Some(RoutingProtocol::Bgp)
        );

        let mut ospf = vec![0u8; 32];
        ospf[0] = 0x45;
        ospf[9] = 89;
        assert_eq!(
            classify_ip_routing_control(&ospf),
            Some(RoutingProtocol::Ospf)
        );

        let mut babel = vec![0u8; 48];
        babel[0] = 0x60;
        babel[6] = 17;
        babel[42..44].copy_from_slice(&6696u16.to_be_bytes());
        assert_eq!(
            classify_ip_routing_control(&babel),
            Some(RoutingProtocol::Babel)
        );

        let mut bfd = vec![0u8; 32];
        bfd[0] = 0x45;
        bfd[9] = 17;
        bfd[22..24].copy_from_slice(&3784u16.to_be_bytes());
        assert_eq!(
            classify_ip_routing_control(&bfd),
            Some(RoutingProtocol::Bfd)
        );

        let mut bulk = vec![0u8; 40];
        bulk[0] = 0x45;
        bulk[9] = 6;
        bulk[22..24].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(classify_ip_routing_control(&bulk), None);
    }
}
