# Preliminary diagnostics and validation scope

Base: `a8da1e2154c58c9da652630da3049708a9db8a06`.
All work was performed in the existing isolated `recursive-fec-protocol/l2tunnel`
checkout. No integration checkout, simulator, historical receipts or memory was
modified. No push or publication was performed.

Before the preserved final scoped run, the following diagnostics were actually run:

- `CARGO_TARGET_DIR=/tmp/l2tunnel-recursive-target cargo check -p l2tunnel-fec --offline`
  initially failed because `rolling::explicit::support` had sibling-inaccessible
  visibility. Widening this internal helper to `pub(crate)` fixed it; the next
  identical compile passed.
- `cargo fmt -p l2tunnel-fec` formatted only this package.
- `CARGO_TARGET_DIR=/tmp/l2tunnel-recursive-target cargo test -p l2tunnel-fec --lib legacy_sliding --offline`
  initially reported nine passing cases and one failed sender test expectation.
  The second feedback repair's expected receipt was 6400, below the already
  extended retry time 7300, so Python's condition preserves 7300 instead of the
  test's assumed 7400. The production condition was correct; the expectation was
  corrected, with delayed physical retry completion at 7400 still yielding 12400.
- `CARGO_TARGET_DIR=/tmp/l2tunnel-recursive-target cargo clippy -p l2tunnel-fec --lib --offline -- -D warnings`
  reported four `collapsible_if` warnings; they were corrected with let chains.
- Source review found that receipt deduplication needed the decoder's full 2W
  committed-known horizon while upper handoff stalls. The implementation and exact
  allocation plan were corrected and a narrow regression was added.

These preliminary outcomes are transcribed from tool outputs; only the final
scoped run has complete preserved per-command logs. `attempt-1/validation.json`
records passing byte/event/failure tests, Clippy and rustdoc, then the unrelated
existing global checklist failure. `baseline-ledger-check.json` reproduces that
same `RRP-01` failure at the base. No attempt or historical receipt was replaced.
The source was stable during the captured run. Afterward only documentation and
this delivery evidence were finalized; tested Rust/Python/fixture bytes did not
change.
