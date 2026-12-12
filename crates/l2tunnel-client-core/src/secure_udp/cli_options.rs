//! Common option names and help remain available on Unix hosts, even
//! when the Linux execution adapter is not part of the build.

pub(super) const OPTIONS: &[&str] = &[
    "--noise-profile",
    "--noise-private-key-file",
    "--noise-peer-key-file",
    "--noise-psk-file",
    "--session-admission-key-file",
    "--session-cookie-key-file",
    "--max-path-mtu",
    "--swift-transaction-plan",
    "--common-transaction-plan",
    "--proxy-close",
    "--maintained-policy",
    "--obfs-key",
    "--obfs-key-file",
    "--udp-replay-window-secs",
    "--tcp-raw-capsule",
    "--tls-fragment-hello",
    "--quic-disguise",
    "--quic-wire-defense",
    "--quic-prefer-low-sport",
    "--https-authority",
    "--https-path",
    "--https-decoy-upstream",
    "--https-decoy-status",
    "--https-decoy-body",
];
pub(super) const HELP: &str = "Common tunnel: --record-profile common --common-transaction-plan PATH selects the complete authenticated catalog and local API4. Select --carrier quic-like|media-like for one UDP socket, openvpn-like for the actual original UDP handshake, raw-packet for original raw TCP, or tcp|quic for retained TLS/QUIC. Carrier-specific plans, pinned own server trust, member credentials and Noise credentials remain explicit. Swift is a catalog algorithm and has no standalone connection mode. Appearance is limited to bootstrap; all data, recovery feedback and management use final compact Records. Omitting compact_wire selects full-tag ChaCha20-Poly1305; explicit aes-ccm-4 or chacha20-crc32c retain their documented data guarantees. inspect-common-transaction-plan validates the entire requested plan without starting a device. common-catalog and switch-common-configuration use API4 and exact complete configurations. Explicit fixed/measured proxy uses the shared proxy service and API1; unsupported carrier/duplex/channel combinations are refused before startup. Native and platform qualification remain separate from plan inspection.";
