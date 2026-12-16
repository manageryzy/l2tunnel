//! Fixed-size paired transactions. Both lanes echo the same operation and
//! transaction number. Each digest binds its lane's negotiated geometry.
use super::*;

/// Transaction phase, authenticated by the enclosing Hub session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PairPhase {
    /// Propose a target without installing it.
    Prepare = 1,
    /// Return the staged, quota-limited target.
    Ready = 2,
    /// Vote to install the exact staged target.
    Commit = 3,
    /// The server has committed the whole pair.
    Applied = 4,
    /// Abort without committing.
    Refused = 5,
}

/// Client-oriented settings common to both directional lanes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairChange {
    /// Client send and receive bits per second.
    Rates(u64, u64),
    /// FEC fraction, compression, inner and outer MTU, and client send cap.
    Tune(u16, u16, HubCompression, u16, u16, u64),
    /// Record mode, MUX counts and mapping, FEC fraction and compression.
    Record(
        HubDataPlaneMode,
        u8,
        u8,
        HubMuxMapping,
        u16,
        u16,
        HubCompression,
    ),
}

/// A proposal, vote or cached outcome for an authenticated pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairFrame {
    /// Phase of the exchange.
    pub phase: PairPhase,
    /// Nonzero serial number shared by the two lanes.
    pub id: u32,
    /// Current epoch for tuning, next epoch for record switches.
    pub epoch: u32,
    /// Requested or granted settings.
    pub change: PairChange,
    /// Lane-specific digest of the configuration and transaction identity.
    pub digest: [u8; 32],
}

impl PairFrame {
    pub(super) fn encode(self, out: &mut Vec<u8>) {
        out.push(self.phase as u8);
        out.extend(self.id.to_be_bytes());
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.digest);
        match self.change {
            PairChange::Rates(tx, rx) => {
                out.push(1);
                out.extend(tx.to_be_bytes());
                out.extend(rx.to_be_bytes());
            }
            PairChange::Tune(n, d, c, mtu, path, rate) => {
                out.push(2);
                out.extend(n.to_be_bytes());
                out.extend(d.to_be_bytes());
                out.push(c as u8);
                out.extend(mtu.to_be_bytes());
                out.extend(path.to_be_bytes());
                out.extend(rate.to_be_bytes());
            }
            PairChange::Record(mode, tx, rx, mapping, n, d, c) => {
                out.extend([3, mode as u8, tx, rx, mapping as u8]);
                out.extend(n.to_be_bytes());
                out.extend(d.to_be_bytes());
                out.push(c as u8);
            }
        }
    }

    pub(super) fn decode(b: &[u8]) -> Option<Self> {
        let rest = b.get(42..)?;
        let phase = match b[0] {
            1 => PairPhase::Prepare,
            2 => PairPhase::Ready,
            3 => PairPhase::Commit,
            4 => PairPhase::Applied,
            5 => PairPhase::Refused,
            _ => return None,
        };
        let id = u32::from_be_bytes(b[1..5].try_into().ok()?);
        let epoch = u32::from_be_bytes(b[5..9].try_into().ok()?);
        if id == 0 || epoch == 0 {
            return None;
        }
        let word = |i| u16::from_be_bytes([rest[i], rest[i + 1]]);
        let change = match (b[41], rest.len()) {
            (1, 16) => PairChange::Rates(
                u64::from_be_bytes(rest[..8].try_into().ok()?),
                u64::from_be_bytes(rest[8..].try_into().ok()?),
            ),
            (2, 17) => PairChange::Tune(
                word(0),
                word(2),
                HubCompression::from_wire(rest[4]).ok()?,
                word(5),
                word(7),
                u64::from_be_bytes(rest[9..].try_into().ok()?),
            ),
            (3, 9) => PairChange::Record(
                HubDataPlaneMode::from_wire(rest[0]).ok()?,
                rest[1],
                rest[2],
                HubMuxMapping::from_wire(rest[3]).ok()?,
                word(4),
                word(6),
                HubCompression::from_wire(rest[8]).ok()?,
            ),
            _ => return None,
        };
        Some(Self {
            phase,
            id,
            epoch,
            change,
            digest: b[9..41].try_into().ok()?,
        })
    }
}
