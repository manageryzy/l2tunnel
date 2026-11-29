# HTTPS HTTP/2 Runtime Adapter (`l2tunnel-https`)

Runtime carrier adapter performing TLS 1.3 and HTTP/2 POST streaming over
original caller-owned reliable I/O (`AsyncRead` + `AsyncWrite`). Uses standard
certificate/hostname verification with `h2` ALPN and explicit
no-SNI/no-resumption/no-early-data policy. HTTP authority and path are kept
separate from the TLS certificate verification name.

## Admission & Authentication

- The server handles one admission attempt per TLS owner.
- Missing, malformed, unauthorized, or mismatched requests receive the same
  bounded ordinary `404` response before any tunnel challenge (ordinary bounded
  HTTP behavior, not an unprobeability claim).
- Only a fixed exporter/server/member/config/request signature permits the
  HTTP `200` streaming body and fresh member authentication.
- Authorized streaming uses initial stream `1`; other initial stream IDs
  receive ordinary rejection.

## Duplex Modes & Flow Bounds

- **Full-duplex:** retains one original TLS/h2 owner.
- **Half-duplex:** authenticates two owners and performs an ordered one-time
  exporter-HMAC join across both original bodies.
- **No background tasks:** callers must keep polling `Session::poll_progress`
  to drive every state machine.
- **Strict bounds:**
  - One incoming and one outgoing record are bounded to `16 KiB`.
  - Incoming `h2` flow-control capacity is released only on explicit record
    consumption.
  - Configured operation timeouts bound partial records and local HTTP staging.
  - Complete unconsumed records and bytes queued inside `h2` remain bounded by
    the original total session lease.

## Setup, Flushing & Shutdown

- Setup retains one absolute deadline and rejects late-ready I/O past it.
- Local setup flush completion requires the latest cumulative stream `1` `DATA`
  bytes to be accepted by the original TLS owner and that owner to complete
  `poll_flush`.
- A bounded outbound frame observer counts maintained `h2`'s serialized bytes;
  it neither parses peer HTTP nor re-implements HTTP framing. An unrelated
  control-only or earlier flush cannot satisfy a later `DATA` target.
- Shutdown retries emit `END_STREAM` at most once; every `h2` driver poll
  permits at most 64 TLS I/O attempts.

## Runtime & Qualification Boundary

- Because this crate is a runtime adapter, it depends on Tokio timers and
  generic `AsyncRead`/`AsyncWrite` (factories require a Tokio timer driver).
  Core protocol libraries remain independent of Tokio and OS I/O.
- No API in this crate claims peer delivery, a physical flush fence, clean
  drain, or native qualification. Shared Common MUX, client/service selection,
  native paths, and interoperability are tracked under separate gates in
  [docs/modules/https-carrier.md](../../docs/modules/https-carrier.md).
