use super::*;

/// Cataloged Hub record-profile target for authenticated live epoch transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubRecordProfileSpec {
    /// Selected record-family engine (`Direct`, `SwiftArq`, `SwiftFec`, `Aligned`, `Packed`).
    pub mode: HubDataPlaneMode,
    /// Client->hub logical MUX channels (`1..=16`, independent of outer connections).
    pub tx_mux_channels: u8,
    /// Hub->client logical MUX channels (`1..=16`, independent of outer connections).
    pub rx_mux_channels: u8,
    /// Logical MUX flow-to-channel mapping policy.
    pub mux_mapping: HubMuxMapping,
    /// FEC repair numerator (`0..=fec_denominator`).
    pub fec_numerator: u16,
    /// FEC repair denominator (`1..=256`).
    pub fec_denominator: u16,
    /// Optional inner LZ4 compression (`None` for `Aligned`/`Packed`).
    pub compression: HubCompression,
}

impl HubRecordProfileSpec {
    /// Extract the active specification from a [`HubNegotiatedProfile`].
    pub const fn from_profile(prof: &HubNegotiatedProfile) -> Self {
        Self {
            mode: prof.mode,
            tx_mux_channels: prof.tx_mux_channels,
            rx_mux_channels: prof.rx_mux_channels,
            mux_mapping: prof.mux_mapping,
            fec_numerator: prof.fec_numerator,
            fec_denominator: prof.fec_denominator,
            compression: prof.compression,
        }
    }

    /// Build the default authenticated record-family catalog for a negotiated session.
    pub fn default_catalog(base: &HubNegotiatedProfile) -> Vec<Self> {
        let tx = base.tx_mux_channels.clamp(1, MAX_HUB_MUX_CHANNELS);
        let rx = base.rx_mux_channels.clamp(1, MAX_HUB_MUX_CHANNELS);
        let map = base.mux_mapping;
        let mut catalog = vec![
            Self {
                mode: HubDataPlaneMode::Direct,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: 0,
                fec_denominator: 8,
                compression: base.compression,
            },
            Self {
                mode: HubDataPlaneMode::SwiftArq,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: 0,
                fec_denominator: 8,
                compression: base.compression,
            },
            Self {
                mode: HubDataPlaneMode::SwiftFec,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: base.fec_numerator.max(1),
                fec_denominator: base.fec_denominator.max(4),
                compression: base.compression,
            },
            Self {
                mode: HubDataPlaneMode::Aligned,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: 1,
                fec_denominator: 4,
                compression: HubCompression::None,
            },
            Self {
                mode: HubDataPlaneMode::Packed,
                tx_mux_channels: tx,
                rx_mux_channels: rx,
                mux_mapping: map,
                fec_numerator: 1,
                fec_denominator: 4,
                compression: HubCompression::None,
            },
        ];
        catalog.retain(|s| base.allows_record_switch(s.mode, s.compression));
        catalog
    }

    /// Validate all bounded fields before preparing a switch.
    pub fn validate(&self) -> io::Result<()> {
        if self.tx_mux_channels == 0
            || self.tx_mux_channels > MAX_HUB_MUX_CHANNELS
            || self.rx_mux_channels == 0
            || self.rx_mux_channels > MAX_HUB_MUX_CHANNELS
            || self.fec_denominator == 0
            || self.fec_denominator > MAX_HUB_FEC_DENOMINATOR
            || self.fec_numerator > self.fec_denominator
            || (matches!(
                self.mode,
                HubDataPlaneMode::Direct | HubDataPlaneMode::SwiftArq
            ) && self.fec_numerator != 0)
            || (matches!(
                self.mode,
                HubDataPlaneMode::Aligned | HubDataPlaneMode::Packed
            ) && self.compression != HubCompression::None)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Hub record profile specification",
            ));
        }
        Ok(())
    }

    /// Deterministic domain-separated SHA-256 configuration digest binding the exact transition target.
    pub fn config_digest(
        &self,
        layer: PacketLayer,
        device_mtu: u16,
        path_mtu: u16,
        max_datagram_payload: u16,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(b"l2tunnel/hub-record-profile/v1\0");
        buf.push(match layer {
            PacketLayer::Ethernet => 1,
            PacketLayer::Ip => 2,
        });
        buf.push(self.mode as u8);
        buf.push(self.tx_mux_channels);
        buf.push(self.rx_mux_channels);
        buf.push(self.mux_mapping as u8);
        buf.extend_from_slice(&self.fec_numerator.to_be_bytes());
        buf.extend_from_slice(&self.fec_denominator.to_be_bytes());
        buf.push(self.compression as u8);
        buf.extend_from_slice(&device_mtu.to_be_bytes());
        buf.extend_from_slice(&path_mtu.to_be_bytes());
        buf.extend_from_slice(&max_datagram_payload.to_be_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(digest(&SHA256, &buf).as_ref());
        out
    }
}

impl HubRecordProfileSpec {
    pub(super) fn checked_target(
        self,
        base: HubNegotiatedProfile,
    ) -> io::Result<HubNegotiatedProfile> {
        self.validate()?;
        if !base.allows_record_switch(self.mode, self.compression) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "record target outside negotiated capabilities",
            ));
        }
        Ok(HubNegotiatedProfile {
            mode: self.mode,
            tx_mux_channels: self.tx_mux_channels,
            rx_mux_channels: self.rx_mux_channels,
            mux_mapping: self.mux_mapping,
            fec_numerator: self.fec_numerator,
            fec_denominator: self.fec_denominator,
            compression: self.compression,
            ..base
        })
    }
}
