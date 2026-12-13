//! Exactly one selected native pool; original profile identities are never coerced.
use super::*;
use l2tunnel::{record_bank, record_engine};

#[derive(Clone, Copy)]
pub(super) struct CommonNative {
    pub(super) origin: NativeOrigin,
    pub(super) token: record_bank::NativeToken,
    pub(super) identity: record_engine::ProfileIdentity,
    pub(super) deadline: u64,
}

impl native_storage::Queue<CommonNative> {
    pub(super) fn oldest_since(&self) -> Option<u64> {
        self.front().map(|packet| packet.since())
    }
    pub(super) fn common_deadline(&self) -> Option<u64> {
        self.front().map(|packet| packet.metadata().deadline)
    }
}
