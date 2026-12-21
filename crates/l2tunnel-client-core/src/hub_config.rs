//! Multi-client hub JSON configuration, strict validation, provisioning helpers
//! (`init_hub_bundle` / `add_hub_peer`), and live Linux `hub-serve` / `hub-connect`
//! runners bridging real kernel TUN/TAP/VXLAN interfaces into [`l2tunnel_runtime::hub`].

use std::io;

/// Default schema version for hub server and client JSON configurations.
pub const HUB_CONFIG_VERSION: u32 = 1;
/// Schema for a required, independently recoverable physical TLS bundle.
/// Older readers ignore unknown fields, so a distinct version is essential.
pub const HUB_BUNDLE_CONFIG_VERSION: u32 = 2;
fn bundle_version(lanes: Option<u8>) -> u32 {
    if lanes.is_some() {
        HUB_BUNDLE_CONFIG_VERSION
    } else {
        HUB_CONFIG_VERSION
    }
}

fn bundle_width(lanes: Option<u8>) -> io::Result<Option<l2tunnel_runtime::bundle::Width>> {
    lanes
        .map(l2tunnel_runtime::bundle::Width::try_from)
        .transpose()
}
const MAX_CONFIG_FILE_BYTES: usize = 2 * 1024 * 1024;
// A live addition fits one config. A snapshot can also include learned FDB rows.
#[cfg(unix)]
pub(crate) const HUB_REQUEST_LIMIT: usize = MAX_CONFIG_FILE_BYTES;
#[cfg(unix)]
pub(crate) const HUB_REPLY_LIMIT: usize = 32 * 1024 * 1024;
const MAX_CERT_DER_BYTES: usize = 64 * 1024;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

mod attachment;
mod client;
#[cfg(target_os = "linux")]
mod connect;
mod diagnostics;
mod files;
mod parse;
mod profile;
mod provision;
mod runner;
mod schema;
#[cfg(target_os = "linux")]
mod serve;
mod server;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::client_fixture;

pub use attachment::{HubAttachment, HubForwardExit, HubPacketCounts};
pub use client::HubConnectionPlan;
#[cfg(target_os = "linux")]
pub(crate) use connect::run_hub_connect_with_status;
#[cfg(target_os = "linux")]
pub use connect::{run_hub_connect, run_hub_connect_with_shutdown};
pub use diagnostics::{
    assigned_debug_json, hub_termination_json, hub_termination_to_io_result, negotiated_debug_json,
    peer_assignment_json, snapshot_to_json,
};
pub use parse::{
    HUB_DEVICE_MTU, HUB_ENGINES, HUB_PATH_MTU, decode_hex, decode_hex_32, encode_hex, parse_cidr,
    parse_fec_ratio, parse_hub_carrier, parse_hub_compression, parse_hub_engine,
    parse_hub_protection, parse_mac, parse_quic_cc, parse_quic_disguise, parse_quic_wire_defense,
    parse_tcp_raw_capsule,
};
pub(crate) use parse::{parse_hub_mux_mapping, validate_hub_mtu};
pub use profile::{
    prepare_hub_profile, prepare_hub_profile_with_attachment, prepare_hub_profile_with_factory,
    validate_hub_document,
};
pub(crate) use provision::prepare_hub_peer;
pub use provision::{
    HubAddPeerRequest, HubAddPeerResult, HubInitRequest, HubInitResult, HubRemovePeerResult,
    add_hub_peer, init_hub_bundle, init_hub_with_tcp_bundle, remove_hub_peer,
};
#[cfg(unix)]
pub use runner::hub_control_request;
pub use runner::{drive_hub_client_session, finish_session};
pub use schema::{
    HubClientFileConfig, HubDomainConfig, HubExternalVtepConfig, HubHostTunConfig,
    HubPeerFileConfig, HubPeerL2Config, HubPeerL3Config, HubPeerPlacementConfig,
    HubServerFileConfig,
};
#[cfg(target_os = "linux")]
pub use serve::run_hub_serve;
