# Original raw TCP carrier with Common records

Status: actual original-owner Full/Half integration is implemented and
source-stable Build42 passes. The earlier five-second/ten-second fixture policy
mismatch is corrected without weakening validation. Both actual raw Common
fixtures then overflowed their default stacks in
[Cases27](../../work/parallel-features-20261115/parallel-tcp-cases-attempt-27/validation.json).
GDB located the retained Bank constructor below the large two-peer setup fixture.
The current source removes intermediate Engine result tuples from that constructor
and separates completed fixture setup from runtime polling; verification is pending.
No successful runtime, kernel or throughput result follows from compilation.

## Reused original owners

`RawOuter::from_packet` consumes the maintained `PacketCarrier` produced by the
real TCP/TLS/member transition. Copied `AuthenticatedRaw` observations cannot
construct that capability. Initial cookie/Noise and member admission reuse the
existing setup and Joining state machines through a narrow generic I/O backing.
Their original factory deadline and actual clock origin survive every transfer.
`RawInitialParts` retains the actual adapter, private root and original tail owners.

`run_common_on_raw` consumes those parts into the existing fallible retained Driver
cell and the same Common loop. It creates no second TCP connection, socket owner,
record recovery algorithm or periodic key exchange. Swift, Aligned, Packed and
Rolling remain record algorithms inside the explicitly selected carrier.

The request binding is acyclic. Before TLS, `raw_requested_configuration` commits
the base policy/envelope, complete catalog, both role resources, complementary
covers and transaction settings into the original PairConfig digest. After the
real original transition, `new_on_raw_paired` validates the accepted packet policy
and derives the Common envelope/setup binding from that request and genuine outer
proof. Catalog geometry is explicit; constructors do not silently shrink records
or alter the requested policy.

## Actual wire and physical completion

The raw adapter retains one actual PacketCarrier, a User witness, a separate
bounded Control buffer and one bounded copied input with its original arrival.
Maintained raw RecordGeometry supplies exact IPv4/TCP and protection costs. Every
Common record retains authentication/replay and the raw phase's existing outer
protection; TCP-shaped packet traffic is not ordinary ACK-driven TCP/TLS data.
Raw physical observations do not increment UDP-byte counters.

Only the maintained sent-record token and acceptance timestamp confirm physical
completion. Encoding, bounded admission and a pending send do not confirm it.
Both occupied lanes are observed before a terminal cause propagates. Original
arrival is separate from later observation for Compact feedback and queued Rolling
input. A held ciphertext keeps its original bytes, identity, charge and deadline.
The adapter counts its actual inline owner and two buffer capacities; nested
raw/TLS/backend heap qualification remains open and the full-preallocation flag
stays false.

## Shared service installation in progress

`Profile::new_raw` selects complete explicit raw geometry and preflights both
bootstrap directions and every catalog entry before opening I/O. `bind_raw`
accepts only observations from a genuine original owner and derives the effective
E1/configuration; it cannot import a public digest as authentication authority.
`Prepared::secure_udp_common_raw_client` and `secure_udp_common_raw_server` reuse
the existing service actor, attachment, readiness, control and cleanup lifecycle.
The strict `raw-common-carrier-v1` policy contains only carrier settings; independent
recovery/delivery remains in the complete Common catalog. The original accepted
setup deadline can only tighten the raw factory deadline before inner admission.

Portable status adds optional `raw_carrier` observations with the requested and
effective configurations, complete packet policies, actual Full/Half occupied
lanes and exact physical geometry. Original OpenVPN observations remain distinct.
These shared-service/status bodies are implemented but uncompiled and unexecuted
at this checkpoint; production CLI and actual service evidence remain required.

## Preserved full requirements

- [ ] [RCC-01] Pass genuine original Full TCP/TLS/member transition, initial Noise/member admission, bidirectional native bytes, authenticated four-family switches and liveness through the same Common loop, with original tuples, no new SYN and exact owner release. Caller-owned PacketIo/Unix-device evidence is distinct from kernel qualification.
- [ ] [RCC-02] Install and validate genuine original Half pair ownership, correct directional data/Control routing, original deadlines and blocked/late/failing physical receipts across both occupied lanes. A Full-only constructor is not completion.
- [ ] [RCC-03] Install the actual raw Common selection through the shared client/service API and CLI, including requested/effective carrier/configuration/capabilities, original setup/reconnect/drop behavior and preserved naming/trust policy. A runtime constructor alone is insufficient.
- [ ] [RCC-04] Complete the original raw kernel ACK/RST/firewall, privilege, sequence/PMTU/NAT, native TAP/TUN, platform/resource and matched performance gates. Preserve CONN-09/11, complete SW-11, all47 modes and the existing raw-native requirements.

Existing raw protocol/native receipts remain historical and do not qualify the
new Common composition. The caller-owned packet fixture does not prove real ISP
classification, interoperability or resistance to identification. Full/half,
service, native and performance evidence must remain separately identified.
