#!/usr/bin/env bash
# Optional Linux x86-64 profile-guided build. Uses only the isolated RawPacket
# lab for training. Train and measure in different sessions.
set -euo pipefail

if [[ ${1:-} != --run || $# != 2 ]]; then
    echo "Usage: LLVM_PROFDATA=llvm-profdata scripts/build-linux-raw-pgo.sh --run NEW_DIRECTORY"
    echo "Builds an instrumented example, trains eight isolated sessions with sudo,"
    echo "then builds uninstrumented release binaries in NEW_DIRECTORY/bin."
    [[ $# == 0 || ${1:-} == --help ]] && exit 0
    exit 2
fi

target=x86_64-unknown-linux-gnu
profdata=${LLVM_PROFDATA:-llvm-profdata}
command -v "$profdata" >/dev/null || { echo "Set LLVM_PROFDATA to a compatible llvm-profdata executable." >&2; exit 1; }
rustc -vV | grep -Fx "host: $target"
umask 077
mkdir -- "$2"
out=$(cd -- "$2" && pwd -P)
case "$out/" in
    /tmp/*|/run/*)
        echo "Use a directory outside /tmp and /run. The lab replaces both with private mounts." >&2
        rmdir -- "$out"
        exit 2
        ;;
esac
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir "$out/instrumented" "$out/training" "$out/bin"
rustc -vV > "$out/compiler.txt"
"$profdata" --version >> "$out/compiler.txt"
build=(cargo build --locked --release --target "$target" -p l2tunneld -p l2tunnelctl)

# Use separate Cargo caches and an explicit target so build scripts and proc
# macros never compete with the daemon for counter files.
export CARGO_TARGET_DIR="$out/generate"
CARGO_ENCODED_RUSTFLAGS="-Cprofile-generate=$CARGO_TARGET_DIR/default" "${build[@]}" --example raw_pgo --bin l2tunnelctl
release="$CARGO_TARGET_DIR/$target/release"
install -m 700 "$release/examples/raw_pgo" "$out/instrumented/l2tunneld"
install -m 700 "$release/l2tunnelctl" "$out/instrumented/l2tunnelctl"

train_raw_session() {
    local name=$1 mode=$2 loss=$3 fec=$4 seconds=$5
    shift 5
    /usr/bin/python3 -IB tools/benchmark_raw_windows.py --training --run \
        --folder "$out/instrumented" --output "$out/training/$name.json" \
        --link bridge --mode "$mode" --loss "$loss" --fec "$fec" --seconds "$seconds" "$@"
}
large=(--sources 2048 --horizon-mib 5 --credit-kib 2048 --period-us 2000)
train_raw_session A common 15 1/3 10 "${large[@]}" --adaptive-fec
train_raw_session B common 15 7/20 8 "${large[@]}"
train_raw_session C hub 15 1/3 8
train_raw_session D hub 1 off 6
train_raw_session E common 0 off 6
train_raw_session F common 15 off 6
train_raw_session G common 15 1/4 7 "${large[@]}" --adaptive-fec
train_raw_session H hub 15 off 6
profiles=("$out/training/"*.profraw)
test "${#profiles[@]}" = 16
"$profdata" merge --failure-mode=any -o "$out/raw.profdata" "${profiles[@]}"
"$profdata" show "$out/raw.profdata"

export CARGO_TARGET_DIR="$out/use"
CARGO_ENCODED_RUSTFLAGS="-Cprofile-use=$out/raw.profdata" "${build[@]}"
for bin in l2tunneld l2tunnelctl; do
    install -m 700 "$CARGO_TARGET_DIR/$target/release/$bin" "$out/bin/$bin"
done
(cd "$out" && sha256sum raw.profdata bin/l2tunneld bin/l2tunnelctl | tee SHA256SUMS)

# Only the fresh private build trees belong to this script. Keep the counters,
# receipts, profile and final binaries, leaving the regular Cargo target alone.
cargo clean --target-dir "$out/generate"
cargo clean --target-dir "$out/use"
unlink "$out/instrumented/l2tunneld"
unlink "$out/instrumented/l2tunnelctl"
rmdir "$out/instrumented"
