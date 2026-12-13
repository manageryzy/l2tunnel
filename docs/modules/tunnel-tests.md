# Tunnel speed and ping tests

The Common TCP and ICMP path passed Linux loopback and real-TUN tests
under TT-01 through TT-05. The dated receipts are
`work/quick-close-20261125/receipt.json` and
`work/android-e2e-20261126/RESULTS.md`. The owner decisions, endpoint design
and native qualifications below apply to Common.

## Hub v2 service tests

The daemon and Android use the same [session test owner](../../crates/l2tunnel-client-core/src/service/hub_tests.rs)
for the three Local API v5 test actions. A negotiated Hub client measures
the control lane using Hub echo and payload messages. Hub tests have Linux
loopback coverage. They do not establish TCP, ICMP, aggregate paired-lane
or device throughput.

| Local API request | Common | Hub v2 client |
| --- | --- | --- |
| Speed | 1–8 internal TCP streams for 1–30 s | One payload flow for 1–10 s. Other valid Common settings return `unsupported_streams` or `unsupported_duration`. |
| Speed result | Final average and available one-second samples | Aggregate rate and receiver-confirmed bytes. The sample list stays empty. |
| Ping | Internal ICMP echo | 1–100 individual Hub echoes, one outstanding at a time, with the requested 100–1000 ms minimum gap between starts. |
| Missing echo | Per-probe loss from the endpoint | A one-second command timeout fails the test. Only confirmed RTTs are shown. A timeout can include local queueing, so it cannot establish a transmitted probe was lost. |

Each Hub owner admits one test at a time. An unknown cancellation ID
leaves the active test alone. A waiting reader keeps the original test
even when a new one starts. Disconnecting releases local test work.
A peer already generating a download can still run until its bounded
duration expires. The existing Hub wire protocol has no remote cancel.

## Owner decisions (2026-11-24)

The owner asked: "add speedtest (specify tcp streaming) / ping test button on
gui and service first, then add a merge step".

1. The answering side's responder is always on while a session is connected,
   with no setting.
2. The test uses the tunnel's own components, never the host network stack.
   Owner: "you should use internal tun compoments to simulate tcp rather than
   using host network stack". This supersedes an earlier answer for real
   kernel TCP to the peer's tunnel address. That design would also have
   bypassed the tunnel on a single machine, because Linux delivers traffic to
   any local address over loopback.
3. Hook: the runtime's native path. Test packets enter where TUN/TAP
   packets enter, pass the same queue and MUX admission, and are taken out
   on the peer before its TUN/TAP. Chosen over a service-side device
   wrapper, which would need an epoll descriptor and would work on Unix only.
4. Recognition: a flag in the tunnel framing, outside the IP packet. Chosen
   over a reserved benchmark range and over an address advertised on the
   control channel. No IP address is reserved or exchanged, and test packets
   never reach either side's TUN/TAP device or the host stack.

5. Flag placement (owner, 2026-11-24, after the protocol-core session handed
   TT-02 back): a "test" tag in each protocol's own per-packet record form
   (swift beside literal/delta, and the aligned, packed and other forms'
   equivalents), so test packets take exactly the same queue, MUX admission,
   ARQ and FEC as user traffic and measure the selected protocol. Chosen
   over a third secure-record class (would skip the protocol's ARQ/FEC) and
   over a prefix byte on every packet (grows every user packet and breaks
   header compression). User packets are unchanged in size; each wire change
   carries Python simulator parity and golden vectors. TT-02 is now this
   session's work, protocol by protocol, swift first.
   **Withdrawn the same day.** The owner objected to changing a protocol's
   wire format for a speed test ("why you direct change swift protocol.
   It's just a speed test."). A swift edit was started and reverted to the
   committed file. Above the protocol codecs nothing writes per-packet
   bytes, so decision 4 (a framing flag) cannot be met without protocol
   changes; recognition is being decided again.
6. Recognition, replacing decision 4 (owner, 2026-11-24): the test lives in
   the upper layers (runtime and record engine) on both ends, and the
   protocols carry test packets unchanged. "talk with each other before
   test, negotiate a testing blackhole address for ping and bw testing":
   before each test the two sides agree on the test addresses over the
   authenticated control channel; while the test runs, the responder's
   runtime takes packets to the agreed address before its TUN/TAP device
   (a blackhole for user traffic), and nothing is captured outside a test.
7. Addresses (owner, 2026-11-24): "select random private address nobody
   use". The tester draws a fresh random pair from private (RFC 1918)
   space that no interface or route on its host uses, and proposes it; the
   responder refuses a pair that its host uses, and the tester retries with
   a new pair (bounded). A new pair for every test.

## Design

The test lives in the upper layers of both ends. The data protocols (swift,
aligned, packed, rolling, ...) carry its packets unchanged, as ordinary
native packets.

- **Pure endpoint crate** `l2tunnel-tunnel-test` (tier 1: no Tokio, clocks
  or OS handles; time is injected). Each side runs one smoltcp interface
  (`medium-ip`) on the test's agreed [`Addresses`](../../crates/l2tunnel-tunnel-test/src/addresses.rs).
  - Tester: TCP streams for the speed test, ICMP echo for ping.
  - Responder: TCP listeners on port 5201 (discard or source) and an ICMP
    socket that answers the tester's echo identifier. smoltcp's
    `auto-icmp-echo-reply` stays off: Cargo feature unification would make
    every smoltcp interface in the binary (TCP proxy, raw TCP, pipeline)
    answer pings. TCP uses Reno; enabling CUBIC would change the TCP-proxy
    engines' default controller the same way.
  - [`control::Message`](../../crates/l2tunnel-tunnel-test/src/control.rs):
    the 24-byte pre-test exchange (Offer, Accept, Refuse, End).
- **Pre-test exchange** on the authenticated control channel: session
  control `ProfileControl` tag `TunnelTestV1` (4), carried on the Liveness
  stream in Control scope next to Ping/Pong, never on the Transaction
  stream. The tester draws a random private (RFC 1918) pair that no
  interface or main-table route on its host uses, and offers it; the
  responder refuses a pair its host uses (`AddressInUse`), and the tester
  offers a new pair, at most 8 times. An offer unanswered for 3 s fails the
  test. Either side sends End when the test is over.
- **Runtime test port** (`l2tunnel-runtime`,
  [transport/tunnel_tests.rs](../../crates/l2tunnel-runtime/src/secure_udp/transport/tunnel_tests.rs)),
  one per Common session loop:
  - outgoing test packets are admitted through the same bank entry as
    device reads (`enqueue_borrowed`, or `ingest_borrowed_at` for
    connection-record scopes), so they share MUX admission, the channel
    budget and the protocol's ARQ/FEC; at most 256 per loop turn
    (`INJECT_PER_TURN = 256`), with buffer recycling, a 50 ms report
    throttle, and a refused packet offered again first;
  - at the device write, a packet for this end's active test address goes
    to the endpoint instead of the TUN device; nothing is captured outside a
    test, and a responder with no traffic for 40 s is released;
  - the loop wakes at the endpoints' next timer.
  - The test MTU is the current protocol's native packet bound.
  - TUN (IP) sessions only for now; a TAP session reports the capability
    unavailable and refuses offers.
- **Service, API, CLI, GUI**: `test_start`, `test_get`, `test_cancel` on the
  running Common session's `CommonControlHandle`; `l2tunnelctl test`; the
  GUI panel. The service installs the host address check (Linux:
  `/proc/net/fib_trie` local addresses and `/proc/net/route`).

Compatibility: both ends need a build with tunnel tests. An older peer
does not know the `TunnelTestV1` tag; it rejects the control envelope, which
ends its session. Start tests only against peers on a build with this
feature.

## Test wire (inside the internal TCP connection)

- Request header, 16 bytes: `L2TS`, version `1`, mode (`1` upload, `2`
  download), two reserved zero bytes, `duration_ms` (u32 big-endian,
  1000..=30000), and four reserved zero bytes. Any other header resets the
  connection.
- Upload: the responder discards until the tester's FIN, then sends the
  received byte count (u64 big-endian) and closes. The result counts what
  arrived.
- Download: the responder sends zero bytes for the duration, then closes.
  The tester counts what arrived.
- Ping: ICMP echo between the internal addresses.

## Bounds

- Responder: 8 TCP sockets; each connection lives at most 32 s; 4 MiB
  buffers per socket (`SOCKET_BYTES = 4 MiB`, with adaptive send-queue sizing
  `adaptive_send_queue` / `fill_zeros_capped` for high-BDP upload and
  download); at most 1024 queued outbound packets per endpoint
  (`PACKET_SLOTS = 1024`).
- Tests: one at a time per service. Speed: 1..=8 streams, 1..=30 s, at most
  30 one-second samples. Ping: 1..=100 probes, 100..=1000 ms apart, 1 s
  timeout each. A test fails when its session ends. The last test stays
  readable until the next one starts.

## Local API (version 5 additions)

These are new actions. Existing replies gain only the optional `test`
field, which older clients never request.

- `test_start {test}`: `test` is `{kind:"speed", direction:"upload"|
  "download", streams, duration_ms}` or `{kind:"ping", count,
  interval_ms}`. Replies `accepted` with the test state. It is refused with
  `busy`, `not_connected`, `invalid_test` or `unsupported`. Hub can also
  refuse a valid Common request under the [Hub limits](#hub-v2-service-tests).
- `test_get {id?, timeout_ms}`: the latest test, or test `id`. It waits at
  most `timeout_ms` (≤ the wait limit) for completion.
- `test_cancel {id}`.

The reply field `test` holds `{test?}`:
- `test` is `{id, kind, state (running|completed|failed|cancelled),
  direction?, streams?, duration_ms?, elapsed_ms, bytes, bits_per_second,
  samples (bit/s per second), ping?, error?}`.
- `ping` is `{sent, received, min_us?, avg_us?, max_us?, rtts_us[]}`.

The capability is `tests`. It stays unavailable, with a reason, until the
runtime hook exists.

CLI: `l2tunnelctl test speed [--download] [--streams N] [--seconds S]
[--detach]`, `l2tunnelctl test ping [--count N] [--interval-ms MS] [--detach]`,
`l2tunnelctl test status [ID]` and `l2tunnelctl test cancel ID` (CLI watches
until completion by default; `--detach` returns immediately after start).

The CLI defaults to one flow for ten seconds. On the desktop, the
Connection page keeps Common stream and duration preferences while a Hub
session is active. It presents Hub aggregate throughput and confirmed
echoes separately from Common TCP samples and ICMP loss.

## Tasks

- [x] [TT-01] Pure endpoint crate: smoltcp tester and responder on internal addresses, test wire, bounds; unit-tested back to back with loss. Evidence: [crate](../../crates/l2tunnel-tunnel-test/src/lib.rs), [back-to-back tests](../../crates/l2tunnel-tunnel-test/src/tests.rs) (`cargo test -p l2tunnel-tunnel-test`: 6 passed on 2026-11-24, simulated 120 Mbit/s link measured within bounds for upload and download, 2% loss, 20 ms ping round trips, total loss, no responder, cancel, bad headers and garbage packets); Clippy clean.
- [x] [TT-02] Pre-test address exchange on the control channel and runtime test port through native admission (owner decisions 6 and 7 replaced the framing flag). Evidence: [port](../../crates/l2tunnel-runtime/src/secure_udp/transport/tunnel_tests.rs) and its [back-to-back tests](../../crates/l2tunnel-runtime/src/secure_udp/transport/tunnel_tests/tests.rs) (`cargo test -p l2tunnel-runtime --lib tunnel_tests`: 4 passed on 2026-11-24: speed and ping complete on negotiated addresses, a pair the peer uses is refused and replaced, an unanswered offer times out, cancel, session end, TAP refusal, malformed control ignored), [control grammar](../../crates/l2tunnel-tunnel-test/src/control.rs) and [addresses](../../crates/l2tunnel-tunnel-test/src/addresses.rs) (`cargo test -p l2tunnel-tunnel-test`: 9 passed), `cargo test -p l2tunnel-management`: 146 passed; Clippy clean.
- [x] [TT-03] Local API `test_start`/`test_get`/`test_cancel`, capability `tests`, CLI `l2tunnelctl test`, fake-service parity. Evidence: [API types](../../crates/l2tunnel-client-core/src/local/tunnel_test.rs), [CLI](../../crates/l2tunnel-client-core/src/cli_groups_test.rs), [real-service handler and idle/validation refusal tests](../../crates/l2tunnel-client-core/src/service/tunnel_tests_local.rs), [live Common Unix-socket refusal/cancel tests](../../crates/l2tunnel-client-core/src/service/tests/secure_udp_transaction.rs) (`version5_unix_socket_drives_real_common_connect_events_and_test_refusals`), and [fake-service CLI tests](../../tools/test_fake_local_service.py).
- [x] [TT-04] GUI panel on the Connection page. Evidence: [test panel](../../crates/l2tunnel-desktop-ui/src/test_panel.rs) (`cargo test --locked -p l2tunnel-desktop-ui`: 33 passed, including `test_panel::tests::form_builds_valid_requests_and_summaries_read_as_words`), wired to the TT-03 local API and qualified end-to-end under TT-05.
- [x] [TT-05] Real run through a connected session. Evidence: [service tunnel tests](../../crates/l2tunnel-client-core/src/service/tunnel_tests_local.rs), unprivileged loopback service test (`tunnel_tests_cross_the_real_session_and_never_reach_a_device`), and isolated-namespace real-TUN `l2tunneld` + `l2tunnelctl` receipt `work/quick-close-20261125/receipt.json` (at 250 Mbit/s budget: ping `5/5` at `3.94/4.93/6.43 ms`, upload `239.76 Mbit/s`, download `239.07 Mbit/s` over 2 streams, and zero test packets leaked to kernel `tun0`).

## Executed checks (2026-11-24, local Linux, unprivileged)

- `cargo test -p l2tunnel-tunnel-test`: 9 passed. `-p l2tunnel-management`:
  146 passed. `-p l2tunnel-runtime --lib`: 394 passed.
  `-p l2tunnel-desktop-ui`: 24 passed.
- `cargo test -p l2tunnel-client-core --lib`: 262 passed, 1 ignored (originally
  required `RUST_MIN_STACK=4194304` due to a 2 MiB stack overflow in
  `generic_apply_waiter_replay_catalog_and_replacement_preserve_one_actual_switch`;
  that stack overflow was subsequently fixed in commit `ab03a9f` so default
  `cargo test` passes without `RUST_MIN_STACK`).
- Clippy (`--no-deps`, `-D warnings`) clean on tunnel-test, management,
  runtime, client-core and desktop-ui; rustfmt clean on the edited files.
- Not run: the installed system service still runs the earlier binary, and
  replacing it was not permitted in this session, so no test has crossed
  the owner's real TUN pair yet.

## Late test packets (fix, 2026-11-24)

Under load the service test `tunnel_tests_cross_the_real_session_and_never_reach_a_device`
failed with a test packet on the native device: retransmissions arriving
after a test ended were no longer captured and went to the TUN device. Each
end now keeps discarding packets for an ended test's address for 10 s
(`LINGER`, at most 4 ended addresses), on the tester and the responder side;
after that nothing is captured, as before. Evidence:
[port](../../crates/l2tunnel-runtime/src/secure_udp/transport/tunnel_tests.rs)
and [unit test](../../crates/l2tunnel-runtime/src/secure_udp/transport/tunnel_tests/tests.rs)
(late packets discarded on both ends, passed through after the linger);
`RUST_MIN_STACK=4194304 cargo test -p l2tunnel-client-core --lib` three
clean runs after the fix.
