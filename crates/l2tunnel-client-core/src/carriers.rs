//! Names shared by the Common and Hub profile editors. A selectable profile
//! does not imply a live operation or a native platform qualification.
use crate::local::{CarrierChoice, CarrierSwitchView};
use l2tunnel_cover::Appearance;
use l2tunnel_hub::ActiveCarrier;
use l2tunnel_runtime::{hub::HubClientControl, secure_udp::transport::CarrierTarget};

/// Canonical profile choice. Hub and Common still negotiate independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Carrier {
    /// Strict profile and Local API identifier.
    pub id: &'static str,
    /// Protocol type used to build and validate Hub offers.
    pub hub: ActiveCarrier,
    label: &'static str,
}

impl Carrier {
    const fn new(id: &'static str, hub: ActiveCarrier, label: &'static str) -> Self {
        Self { id, hub, label }
    }

    /// Exact profile lookup. CLI aliases are handled by each command's parser.
    pub fn find(id: &str) -> Option<Self> {
        CARRIERS.iter().copied().find(|c| c.id == id)
    }

    /// Resolve a negotiated Hub lane using the same identifiers as the profile parser.
    pub fn from_hub(active: ActiveCarrier) -> Option<Self> {
        CARRIERS
            .iter()
            .copied()
            .find(|carrier| carrier.hub == active)
    }

    /// Whether the Hub client requires a trusted certificate.
    pub const fn hub_requires_ca(self) -> bool {
        matches!(
            self.hub,
            ActiveCarrier::TcpTls
                | ActiveCarrier::Quic
                | ActiveCarrier::HttpsH2
                | ActiveCarrier::RawPacket
        )
    }

    fn cover(self) -> Option<Appearance> {
        CarrierTarget::parse(self.id).map(CarrierTarget::appearance)
    }

    fn reconnect_reason(self) -> Option<&'static str> {
        match self.hub {
            ActiveCarrier::QuicLike
            | ActiveCarrier::MediaLike
            | ActiveCarrier::TlsLike
            | ActiveCarrier::StunLike => None,
            ActiveCarrier::OpenVpnLike => {
                Some("Select the outer handshake in the profile and reconnect")
            }
            ActiveCarrier::UdpObfs => Some("Configure the obfuscation key and reconnect"),
            ActiveCarrier::TcpTls | ActiveCarrier::Quic | ActiveCarrier::HttpsH2 => {
                Some("Configure TLS credentials and reconnect")
            }
            ActiveCarrier::RawPacket => Some("Configure raw socket access and reconnect"),
        }
    }
}

impl crate::local::HubStatusSnapshot {
    /// Effective appearance for ordinary UDP. A listener has no single cover.
    pub fn udp_cover(&self) -> Option<&'static str> {
        let carrier = Carrier::find(&self.carrier)?;
        (self.role == "hub-client" && carrier.cover().is_some()).then_some(carrier.id)
    }
}

/// Profile choices in display order. The first four share the existing cover
/// identifiers. The remaining carriers require a fresh connection.
pub const CARRIERS: [Carrier; 10] = [
    Carrier::new(
        CarrierTarget::UdpQuicLike.as_str(),
        ActiveCarrier::QuicLike,
        "UDP · QUIC-like",
    ),
    Carrier::new(
        CarrierTarget::UdpMediaLike.as_str(),
        ActiveCarrier::MediaLike,
        "UDP · Media-like (RTP)",
    ),
    Carrier::new(
        CarrierTarget::UdpTlsLike.as_str(),
        ActiveCarrier::TlsLike,
        "UDP · TLS-like",
    ),
    Carrier::new(
        CarrierTarget::UdpStunLike.as_str(),
        ActiveCarrier::StunLike,
        "UDP · STUN-like (RFC 8489)",
    ),
    Carrier::new("udp-obfs", ActiveCarrier::UdpObfs, "UDP · Obfuscated"),
    Carrier::new(
        "openvpn-like",
        ActiveCarrier::OpenVpnLike,
        "UDP · OpenVPN-like",
    ),
    Carrier::new("tcp", ActiveCarrier::TcpTls, "TCP / TLS"),
    Carrier::new("https", ActiveCarrier::HttpsH2, "HTTPS / HTTP/2"),
    Carrier::new("quic", ActiveCarrier::Quic, "QUIC"),
    Carrier::new(
        "raw-packet",
        ActiveCarrier::RawPacket,
        "Fake TCP (raw-packet)",
    ),
];

/// Identifiers for static GUI fields and profile validation diagnostics.
pub const CARRIER_IDS: [&str; CARRIERS.len()] = {
    let mut ids = [""; CARRIERS.len()];
    let mut i = 0;
    while i < CARRIERS.len() {
        ids[i] = CARRIERS[i].id;
        i += 1;
    }
    ids
};

/// Carrier and counter from one runtime observation of the primary Hub lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubCarrierStatus {
    /// Effective profile identifier including the selected ordinary UDP appearance.
    pub id: &'static str,
    /// Ordinary UDP appearance. Separate transports have no live UDP cover.
    pub udp_cover: Option<&'static str>,
    /// Successful cover requests committed during this session.
    pub switches: u64,
    scope: CoverSession,
}

impl HubCarrierStatus {
    /// Read the session that owns the actual lane, including switches by other handles.
    pub fn observe(control: &HubClientControl) -> Self {
        let (active, switches) = control.carrier_status();
        let carrier = Carrier::from_hub(active);
        Self {
            id: carrier.map_or("unknown", |c| c.id),
            udp_cover: carrier.filter(|c| c.cover().is_some()).map(|c| c.id),
            switches,
            scope: CoverSession::hub(Some(control)),
        }
    }

    /// Project this observation to the Local API without reading the lane again.
    pub fn view(self, local: String, peer: String) -> CarrierSwitchView {
        self.scope
            .hub_view(self.id.into(), local, peer, self.switches)
    }
}

/// Operation scope observed on the current control lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverSession {
    /// Common client using ordinary UDP.
    CommonClient,
    /// Common server. The client coordinates changes.
    CommonServer,
    /// Active Hub v2 control lane on ordinary UDP.
    HubClient,
    /// Legacy Hub session.
    Legacy,
    /// A different carrier or a non-switchable transport.
    Reconnect,
    /// No active control lane.
    Stopped,
}

impl CoverSession {
    /// Derive availability from the running primary lane. Downlink loss alone
    /// must not disable the paired client's control channel.
    pub fn hub(control: Option<&HubClientControl>) -> Self {
        match control {
            None => Self::Stopped,
            Some(c) if c.termination().is_some() => Self::Stopped,
            Some(c) if c.negotiated_profile().is_none() => Self::Legacy,
            Some(c) if c.is_bare_udp() => Self::HubClient,
            Some(_) => Self::Reconnect,
        }
    }

    fn refusal(self, target: Carrier) -> Option<&'static str> {
        target.reconnect_reason().or(match self {
            Self::CommonClient | Self::HubClient => None,
            Self::CommonServer => Some("The client initiates cover changes"),
            Self::Legacy => Some("Live cover switching requires negotiated Hub v2"),
            Self::Reconnect => Some("Live cover switching requires ordinary UDP"),
            Self::Stopped => Some("No active control lane"),
        })
    }

    /// Resolve only operations available in this session's live view.
    pub fn target(self, id: &str) -> Option<Appearance> {
        let target = Carrier::find(id)?;
        self.refusal(target)
            .is_none()
            .then(|| target.cover())
            .flatten()
    }

    pub(crate) fn choices(self) -> Vec<CarrierChoice> {
        CARRIERS
            .into_iter()
            .map(|c| {
                let reason = self.refusal(c);
                CarrierChoice {
                    id: c.id.into(),
                    label: c.label.into(),
                    available: reason.is_none(),
                    reason: reason.map(str::to_owned),
                }
            })
            .collect()
    }

    /// API v5 projection for the daemon and Android Hub client.
    pub fn hub_view(
        self,
        current: String,
        local: String,
        peer: String,
        switches: u64,
    ) -> CarrierSwitchView {
        let udp = Carrier::find(&current).and_then(Carrier::cover).is_some();
        CarrierSwitchView {
            current_carrier: if udp { "udp".into() } else { current.clone() },
            current_cover: udp.then_some(current),
            local,
            peer,
            switches,
            choices: self.choices(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub_config::parse_hub_carrier;

    #[test]
    fn documented_carriers_match_client_policy() {
        let docs = include_str!("../../../docs/modules/multi-client-hub.md");
        let yes = |value| if value { "yes" } else { "no" };
        let rows = CARRIERS.map(|c| {
            format!(
                "| `{}` | {} | {} |",
                c.id,
                yes(c.hub_requires_ca()),
                yes(CoverSession::HubClient.target(c.id).is_some())
            )
        });
        let section = docs.split("## Key Capabilities").next().unwrap_or_default();
        let actual: Vec<_> = section
            .lines()
            .filter(|line| line.starts_with("| `"))
            .collect();
        assert_eq!(actual, rows);
    }

    #[test]
    fn kotlin_profile_choices_use_the_same_identifiers() -> std::io::Result<()> {
        let manifest = include_str!(
            "../../../clients/android/app/src/main/java/dev/l2tunnel/android/ProfileManifest.kt"
        );
        let covers: Vec<_> = CARRIERS
            .iter()
            .filter(|c| c.cover().is_some())
            .map(|c| c.id)
            .collect();
        for (field, expected) in [
            ("SUPPORTED_COVERS", covers.as_slice()),
            ("SUPPORTED_HUB_CARRIERS", CARRIER_IDS.as_slice()),
            (
                "SUPPORTED_HUB_ENGINES",
                crate::hub_config::HUB_ENGINES.as_slice(),
            ),
        ] {
            let ids = manifest
                .split_once(&format!("val {field}: List<String> = listOf("))
                .and_then(|(_, tail)| tail.split_once(')'))
                .ok_or_else(|| std::io::Error::other(format!("missing Kotlin {field}")))?
                .0;
            let values: Vec<_> = ids
                .split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(|id| id.trim_matches('"'))
                .collect();
            assert_eq!(values, expected);
        }
        Ok(())
    }

    #[test]
    fn choices_and_execution_agree_in_every_scope() -> std::io::Result<()> {
        use CoverSession::*;
        for session in [
            CommonClient,
            CommonServer,
            HubClient,
            Legacy,
            Reconnect,
            Stopped,
        ] {
            let choices = session.choices();
            let enabled = choices.iter().filter(|c| c.available).count();
            assert_eq!(
                enabled,
                if matches!(session, CommonClient | HubClient) {
                    4
                } else {
                    0
                }
            );
            for (idx, c) in choices.iter().enumerate() {
                assert_eq!(parse_hub_carrier(&c.id)?, CARRIERS[idx].hub);
                assert_eq!(Carrier::from_hub(CARRIERS[idx].hub), Some(CARRIERS[idx]));
                assert!(!CARRIER_IDS[..idx].contains(&c.id.as_str()));
                assert_eq!(c.available, session.target(&c.id).is_some());
                assert_eq!(c.available, c.reason.is_none());
            }
        }
        for invalid in ["quic-like ", "UDP", "other"] {
            assert!(parse_hub_carrier(invalid).is_err());
            assert!(HubClient.target(invalid).is_none());
        }
        Ok(())
    }
}
