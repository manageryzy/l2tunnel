//! Convert between the negotiated record geometry and local UDP rate units.
//! The optional socket wrapper sits outside record sealing and peer credit.
use super::*;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct UdpOverhead(usize);

impl UdpOverhead {
    pub(super) const WRAPPED: Self = Self(security::udp_obfs::OBFS_SALT_BYTES);

    pub(super) fn charge(self, wire: usize, packets: usize) -> io::Result<usize> {
        self.0
            .checked_mul(packets)
            .and_then(|extra| wire.checked_add(extra))
            .ok_or_else(exhausted)
    }

    pub(super) fn allowance(self, available: usize) -> usize {
        available.saturating_sub(self.0)
    }

    // Canonical fragments fill the negotiated MTU except for the last.
    // Restrict this conversion to MTUs where the codec's u16 chunk cap
    // cannot shorten a full fragment.
    fn stride(self, mtu: usize) -> io::Result<usize> {
        if !(1..=usize::from(u16::MAX)).contains(&mtu) {
            return Err(invalid("wrapped UDP record MTU"));
        }
        self.charge(mtu, 1)
    }

    pub(super) fn group_allowance(self, available: usize, mtu: usize) -> io::Result<usize> {
        if self.0 == 0 {
            return Ok(available);
        }
        let stride = self.stride(mtu)?;
        // Each full stride pays one wrapper. Only the remaining partial
        // datagram needs another deduction, capped at the remaining bytes.
        Ok((available / stride) * mtu + self.allowance(available % stride))
    }

    pub(super) fn group_charge(self, wire: usize, mtu: usize) -> io::Result<usize> {
        if self.0 == 0 {
            return Ok(wire);
        }
        self.stride(mtu)?;
        self.charge(wire, wire.div_ceil(mtu))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_group_allowance_matches_codec_at_each_boundary() -> io::Result<()> {
        let wrapped = UdpOverhead::WRAPPED;
        for outer_overhead_bytes in [49, 61] {
            let framing = l2tunnel_codec::FragmentConfig {
                path_mtu: 1200,
                outer_overhead_bytes,
                max_message_bytes: 4000,
                max_fragments: 8,
            };
            for bytes in 1..=framing.max_message_bytes {
                let group = framing.geometry(bytes).map_err(invalid)?;
                let wire = group.wire_bytes();
                let actual = wire + group.fragments() * 8;
                assert_eq!(wrapped.group_charge(wire, framing.path_mtu)?, actual);
                assert_eq!(wrapped.group_allowance(actual, framing.path_mtu)?, wire);
                assert!(wrapped.group_allowance(actual - 1, framing.path_mtu)? < wire);
            }
        }
        assert_eq!(wrapped.allowance(7), 0);
        assert_eq!(wrapped.allowance(9), 1);
        assert!(wrapped.group_charge(10, 0).is_err());
        assert!(wrapped.group_allowance(100, 65536).is_err());
        assert!(wrapped.charge(usize::MAX, 1).is_err());
        assert!(wrapped.charge(1, usize::MAX).is_err());
        Ok(())
    }
}
