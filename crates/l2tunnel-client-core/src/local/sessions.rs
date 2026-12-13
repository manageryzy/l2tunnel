//! The v5 server list exposes one point-to-point session or one row per
//! authenticated Hub outer lane. Only the point-to-point model supports
//! relistening with the same plan and replacing its pinned public key.
use serde::{Deserialize, Serialize};

/// A point-to-point session or an authenticated Hub lane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionState {
    /// Service generation for point-to-point, lane generation for Hub.
    pub generation: u64,
    /// Configured peer address or Hub remote address, carrier and lane role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Milliseconds since readiness when available. Omitted on Hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_ms: Option<u64>,
    /// Stored point-to-point public key (hex) or Hub logical peer ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// Stored profile the plan came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Wire bytes when attributable to this row. Omitted on paired Hub lanes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_bytes: Option<u64>,
    /// See `sent_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_bytes: Option<u64>,
}

impl SessionState {
    /// Match a point-to-point listing to the current service status.
    /// A Hub lane generation can coincide with the listener generation.
    pub fn matches_point_to_point(&self, status: &super::ServiceStatus) -> bool {
        status.phase == "connected"
            && status.generation == Some(self.generation)
            && status.profile == self.profile
            && status
                .observation
                .as_ref()
                .is_none_or(|snapshot| snapshot.hub.is_none())
    }
}
