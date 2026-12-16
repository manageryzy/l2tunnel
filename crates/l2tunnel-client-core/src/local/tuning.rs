//! Common catalog choices and Hub negotiated tuning presets, shared by
//! the v5 CLI and desktop clients (docs/modules/live-tuning.md).
use super::{OperationReply, Snapshot};
use crate::secure_udp::live_tuning::{parse_repair, repair_text};
use l2tunnel::live_tuning::{Repair, Setting};
use serde::{Deserialize, Serialize};
use std::io;

/// Most entries in one view (the generated catalog's bound).
pub const TUNING_ENTRIES_LIMIT: usize = l2tunnel::live_tuning::MAX_ENTRIES;

/// One live-tuning setting.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningSetting {
    /// FEC repair: `off` or a rate like `1/4` (both directions).
    pub repair: String,
    /// Largest inner packet; the device MTU follows it.
    pub device_mtu: u16,
    /// Outer IP packet ceiling.
    pub path_mtu: u16,
}
impl TuningSetting {
    /// The DTO of a protocol setting.
    pub fn of(setting: Setting) -> Self {
        Self {
            repair: repair_text(setting.repair),
            device_mtu: setting.device_mtu,
            path_mtu: setting.path_mtu,
        }
    }
    /// The protocol setting; refuses a malformed repair text.
    pub fn setting(&self) -> io::Result<Setting> {
        Ok(Setting {
            repair: parse_repair("repair", &self.repair)?,
            device_mtu: self.device_mtu,
            path_mtu: self.path_mtu,
        })
    }
}

/// What the session's controls can choose.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningView {
    /// Common generated the catalog from the client's proposal, or Hub
    /// has alternative presets. A manual Common plan can still be tunable.
    pub live: bool,
    /// The setting in effect; absent before the runtime reports or when the
    /// current entry has no tunable controls.
    pub current: Option<TuningSetting>,
    /// Repair choices present in the catalog: `off` first, then rates from
    /// lowest to highest.
    pub repair: Vec<String>,
    /// Device MTU choices present in the catalog, ascending.
    pub device_mtu: Vec<u16>,
    /// Path MTU choices present in the catalog, ascending.
    pub path_mtu: Vec<u16>,
    /// Combinations for UI selection, in catalog order. Hub can also
    /// validate explicit CLI settings outside the suggested presets.
    pub entries: Vec<TuningSetting>,
    /// Device MTU kept in step by the service, when it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<crate::secure_udp::common_status::DeviceMtuStatus>,
}
impl TuningView {
    /// Build the view from the current session's supported choices.
    pub fn new(
        live: bool,
        current: Option<Setting>,
        settings: impl IntoIterator<Item = Setting>,
        device: Option<crate::secure_udp::common_status::DeviceMtuStatus>,
    ) -> Self {
        let mut entries: Vec<TuningSetting> = Vec::new();
        let mut repairs: Vec<Repair> = Vec::new();
        let mut device_mtu = Vec::new();
        let mut path_mtu = Vec::new();
        for setting in settings.into_iter().take(TUNING_ENTRIES_LIMIT) {
            let entry = TuningSetting::of(setting);
            if !repairs.contains(&setting.repair) {
                repairs.push(setting.repair);
            }
            if !device_mtu.contains(&entry.device_mtu) {
                device_mtu.push(entry.device_mtu);
            }
            if !path_mtu.contains(&entry.path_mtu) {
                path_mtu.push(entry.path_mtu);
            }
            if !entries.contains(&entry) {
                entries.push(entry);
            }
        }
        device_mtu.sort_unstable();
        path_mtu.sort_unstable();
        repairs.sort_by(|a, b| match (a, b) {
            (Repair::Off, Repair::Off) => std::cmp::Ordering::Equal,
            (Repair::Off, _) => std::cmp::Ordering::Less,
            (_, Repair::Off) => std::cmp::Ordering::Greater,
            (
                Repair::Rate {
                    numerator: an,
                    denominator: ad,
                },
                Repair::Rate {
                    numerator: bn,
                    denominator: bd,
                },
            ) => (u64::from(*an) * u64::from(*bd))
                .cmp(&(u64::from(*bn) * u64::from(*ad)))
                .then(ad.cmp(bd)),
        });
        let repair = repairs.into_iter().map(repair_text).collect();
        Self {
            live,
            current: current.map(TuningSetting::of),
            repair,
            device_mtu,
            path_mtu,
            entries,
            device,
        }
    }
}

impl Snapshot {
    /// Effective upload and download caps in the whole bytes/s accepted by
    /// rate_budget_set. Never round a Hub rate for an unrelated edit.
    pub fn wire_budget_bytes(&self) -> Option<(u64, u64)> {
        let (send, receive) = self.editable_wire_budget_bytes()?;
        Some((send?, receive?))
    }

    /// A missing direction needs an explicit replacement before submission.
    /// Clients may set their first finite rate even when both are unlimited.
    pub fn editable_wire_budget_bytes(&self) -> Option<(Option<u64>, Option<u64>)> {
        match (&self.common, &self.hub) {
            (Some(common), None) => Some((Some(common.send_rate?), Some(common.receive_rate?))),
            (None, Some(hub)) if hub.role == "hub-client" && hub.exit_reason.is_none() => {
                let bytes = |bits: u64| (bits > 0 && bits.is_multiple_of(8)).then_some(bits / 8);
                Some((
                    bytes(hub.rate_budget_bps),
                    bytes(hub.receive_rate_budget_bps),
                ))
            }
            _ => None,
        }
    }
}

impl OperationReply {
    /// Hub completes tuning inline. A missing Common operation alone does
    /// not establish success or identify the peer's effective setting.
    pub fn confirms_hub_tuning(&self, wanted: &TuningSetting) -> bool {
        self.ok
            && self.code == "ok"
            && self.operation.is_none()
            && self
                .status
                .as_ref()
                .and_then(super::ServiceStatus::active_hub)
                .is_some_and(|hub| hub.role == "hub-client")
            && self.tuning.as_ref().and_then(|view| view.current.as_ref()) == Some(wanted)
    }
}

#[cfg(test)]
#[path = "tuning_tests.rs"]
mod tests;
