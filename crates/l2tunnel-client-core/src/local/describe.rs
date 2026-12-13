//! Short human descriptions shared by the CLI and GUI.
use crate::secure_udp::common_status::CanonicalConfiguration;

impl super::ServiceStatus {
    /// A retained final observation is useful for diagnostics but must not
    /// identify a running carrier or authorize a live change.
    pub fn active_hub(&self) -> Option<&super::HubStatusSnapshot> {
        let observation = self.observation.as_ref()?;
        let hub = observation.hub.as_deref()?;
        (self.phase == "connected" && observation.phase != "stopped" && hub.exit_reason.is_none())
            .then_some(hub)
    }
}

impl super::HubStatusSnapshot {
    /// Compact description of a client engine or listener population.
    pub fn protocol_summary(&self) -> String {
        let mut summary = if self.role == "hub-server" {
            format!(
                "hub · {}/{} peers",
                self.active_peers, self.configured_peers
            )
        } else {
            self.engine
                .as_ref()
                .map_or_else(|| "hub".into(), |engine| format!("hub · {engine}"))
        };
        if self.quic_datagram {
            summary.push_str(" · QUIC DATAGRAM");
        }
        summary
    }

    /// Physical lanes and, for a client, the negotiated settings on the
    /// control lane. Listener values from older services are not peer settings.
    pub fn connection_summary(&self) -> String {
        let mut details = vec![format!("Local {} · {}", self.local, self.peer)];
        if let Some(lanes) = self.outer_connections {
            details.push(if lanes == 1 {
                "1 active lane".to_owned()
            } else {
                format!("{lanes} active lanes")
            });
        }
        if self.role == "hub-client" {
            if self.device_mtu > 0 && self.path_mtu > 0 {
                details.push(format!("MTU {}/{}", self.device_mtu, self.path_mtu));
            }
            if let Some(fec) = &self.fec {
                details.push(format!("FEC {fec}"));
            }
            if let (Some(tx), Some(rx)) = (self.tx_mux_channels, self.rx_mux_channels) {
                details.push(format!("MUX {tx}/{rx}"));
            }
        }
        details.join(" · ")
    }
}

/// Variant name of a Debug rendering, in snake case.
fn kind(text: &str) -> String {
    let name = text.split(['(', ' ', '{']).next().unwrap_or_default();
    let mut out = String::with_capacity(name.len() + 4);
    for (index, character) in name.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index != 0 {
                out.push('_');
            }
            out.push(character.to_ascii_lowercase());
        } else {
            out.push(character);
        }
    }
    out
}

/// One line describing a complete configuration: profile kind, path MTU and
/// duplex. An undecodable value is reported as such, never guessed.
pub fn configuration_summary(configuration: &CanonicalConfiguration) -> String {
    match configuration.configuration() {
        Ok(value) => {
            let descriptor = value.descriptor();
            format!(
                "{} · MTU {} · {}",
                protocol_name(descriptor.profile()),
                descriptor.path_mtu(),
                kind(&format!("{:?}", descriptor.duplex())),
            )
        }
        Err(_) => "undecodable configuration".into(),
    }
}

/// Record protocol and its loss recovery in words, from the forward
/// direction (the plan sets both directions alike for the named rows).
fn protocol_name(profile: &l2tunnel::record_configuration::Profile) -> String {
    use l2tunnel::record_configuration::Profile;
    let reliable = |name: &str, repair: usize| {
        if repair == 0 {
            format!("{name} · ARQ")
        } else {
            format!("{name} · ARQ + FEC ({repair} repair per group)")
        }
    };
    match profile {
        Profile::Swift { forward, .. } => {
            let codec = &forward.codec;
            if codec.repair_numerator == 0 {
                "swift · ARQ".into()
            } else {
                format!(
                    "swift · ARQ + FEC ({}/{} repair)",
                    codec.repair_numerator, codec.repair_denominator
                )
            }
        }
        Profile::Aligned { forward, .. } => reliable("aligned", forward.recovery.repair_symbols),
        Profile::Packed { forward, .. } => reliable("packed", forward.base.recovery.repair_symbols),
        other => kind(&format!("{other:?}")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn kind_is_snake_case_variant() {
        assert_eq!(super::kind("RollingStriped { a: 1 }"), "rolling_striped");
        assert_eq!(super::kind("Full"), "full");
    }
}
