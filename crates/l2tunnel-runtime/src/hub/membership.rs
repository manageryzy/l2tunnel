//! Live Hub authorization. Update the member list, Noise lookup, and PSKs
//! under the same lock. A pending lane carries only the quota and identity
//! of the grant it used, never a copy of its pre-shared key.

use super::*;
use l2tunnel_hub::PeerQuotas;

pub(super) type SharedRegistry = Arc<RwLock<Membership>>;

#[derive(Clone, Copy)]
pub(super) struct PeerLease {
    pub id: HubPeerId,
    pub quotas: PeerQuotas,
    generation: u64,
}

pub(super) struct Membership {
    peers: PeerRegistry,
    psks: BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>,
    // Original records use generation zero. Only live additions need entries.
    generations: BTreeMap<HubPeerId, u64>,
    allowlist: Arc<MemberAllowlist>,
    last_generation: u64,
}

impl Membership {
    pub fn new(
        peers: PeerRegistry,
        psks: BTreeMap<HubPeerId, Zeroizing<[u8; 32]>>,
    ) -> io::Result<Self> {
        let allowlist = build_allowlist(peers.iter())?;
        Ok(Self {
            peers,
            psks,
            generations: BTreeMap::new(),
            allowlist,
            last_generation: 0,
        })
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn allowlist(&self) -> Arc<MemberAllowlist> {
        Arc::clone(&self.allowlist)
    }

    pub fn add(&mut self, record: PeerRecord, psk: Option<Zeroizing<[u8; 32]>>) -> io::Result<()> {
        let id = record.id;
        let generation = self
            .last_generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Hub membership generation exhausted"))?;
        let next = build_allowlist(self.peers.iter().chain(std::iter::once(&record)))?;
        self.peers
            .insert(record)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        self.generations.insert(id, generation);
        if let Some(key) = psk {
            self.psks.insert(id, key);
        }
        self.last_generation = generation;
        self.allowlist = next;
        Ok(())
    }

    pub fn revoke(&mut self, id: HubPeerId) -> io::Result<bool> {
        if self.peers.get(id).is_none() {
            self.psks.remove(&id);
            return Ok(false);
        }
        let next = build_allowlist(self.peers.iter().filter(|p| p.id != id))?;
        self.peers
            .remove(id)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        self.generations.remove(&id);
        self.psks.remove(&id);
        self.allowlist = next;
        Ok(true)
    }

    pub fn resolve(
        &self,
        noise: NoiseKey,
        member: MemberPublicKey,
        profile: NoiseProfile,
    ) -> Option<(&PeerRecord, PeerLease, Option<Psk>)> {
        let record = self.peers.lookup_by_noise(noise)?;
        if !self.peers.verify_member_binding(record.id, member) {
            return None;
        }
        let psk = match profile {
            NoiseProfile::IkPsk2 => Some(Psk::new(self.psks.get(&record.id)?.clone())),
            NoiseProfile::Ik => None,
        };
        Some((
            record,
            PeerLease {
                id: record.id,
                generation: self.generation(record.id),
                quotas: record.quotas,
            },
            psk,
        ))
    }

    fn generation(&self, id: HubPeerId) -> u64 {
        self.generations.get(&id).copied().unwrap_or(0)
    }

    pub fn current(&self, lease: PeerLease) -> Option<&PeerRecord> {
        if self.generation(lease.id) != lease.generation {
            return None;
        }
        self.peers.get(lease.id)
    }
}

fn build_allowlist<'a>(
    peers: impl Iterator<Item = &'a PeerRecord>,
) -> io::Result<Arc<MemberAllowlist>> {
    let mut members: Vec<_> = peers.map(|p| p.member_key).collect();
    if members.is_empty() {
        // The outer library requires a nonempty list. Noise still requires a live grant.
        members.push(MemberPublicKey([0; 32]));
    }
    Ok(Arc::new(MemberAllowlist::new(&members).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
    })?))
}
