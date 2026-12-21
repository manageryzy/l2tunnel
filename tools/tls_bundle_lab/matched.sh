#!/bin/bash
# Sequential arm rotation. Every run owns isolated resources and a fresh identity.
set -euo pipefail
set -o noclobber
base=$(cd "$(dirname "$0")" && pwd)
out=${1:?Output path required}
old=${2:?Baseline directory required}
new=${3:?Candidate directory required}
runtime=${4:-both}
plan=${5:-perf}
rate=${6:-100}
duration=${DURATION:-8}
case "$runtime" in
  both) modes='common hub';;
  common|hub) modes="$runtime";;
  *) exit 2;;
esac
case "$plan" in
  perf) loads='clean loss';directions='down up';streams='1 4';counts='1 2 4';;
  fast) loads='clean loss';directions='down';streams='1 4';counts='1 2 4';;
  blocked) loads='blocked';directions='down up';streams='1';counts='2 4';;
  *) exit 2;;
esac
case "$rate" in 0|100) ;; *) exit 2;; esac
read -r -a arms <<<"${COUNTS:-$counts}"
reps=${REPS:-3}
[[ "$reps" =~ ^[1-9]$ && ${#arms[@]} -ge 1 ]]
mkdir "$out"
for arm in "${arms[@]}";do
    case "$arm" in 1|2|4|default) ;; *) exit 2;; esac
    mkdir "$out/$arm"
done
sha256sum "$base/run.py" "$base/run.sh" "$0" "$old/l2tunneld" "$old/l2tunnelctl" "$new/l2tunneld" "$new/l2tunnelctl" > "$out/hash"
failed=0
one() {
    local arm=$1;shift
    local name=$1;shift
    local bin=$new n=$arm
    local -a opts=()
    case "$arm" in
        1) bin=$old;;
        default) n=1;;
        2|4) if [[ "${BBR:-0}" == 1 ]]; then opts+=(--bundle-bbr); fi;;
    esac
    sha256sum --quiet -c "$out/hash"
    local pre="$out/$arm/$mode-$name"
    printf '%s %s\n' "$(date -u +%FT%T)" "$pre" | tee -a "$out/order.log"
    if ! bash "$base/run.sh" --bin "$bin" --mode "$mode" --lanes "$n" --rate "$rate" --duration "$duration" "${opts[@]}" "$@" > "$pre.json" 2> "$pre.err"; then
        failed=1
    fi
}
for mode in $modes;do
    for load in ${LOADS:-$loads};do
        for flow in ${STREAMS:-$streams}; do
            for direction in ${DIRECTIONS:-$directions}; do
                for ((i=0;i<reps;++i));do
                    for ((j=0;j<${#arms[@]};++j));do
                        arm=${arms[$(((i+j)%${#arms[@]}))]}
                        if [[ "$plan" == blocked ]]; then
                            [[ "$arm" == 2 || "$arm" == 4 ]] || exit 2
                            for slot in ${SLOTS:-$(seq 0 $((arm-1)))}; do
                                for seconds in ${HOLDS:-.5 3 15}; do
                                    one "$arm" "blocked-$direction-$slot-$seconds-$((i+1))" --direction "$direction" --scenario blocked --fault-seconds "$seconds" --slot "$slot"
                                done
                            done
                        else
                            one "$arm" "$load-$flow-$direction-$((i+1))" --streams "$flow" --scenario "$load" --direction "$direction" --loss "${LOSS:-1}"
                        fi
                    done
                done
            done
        done
    done
done
for arm in "${arms[@]}";do
    python3 -IB "$base/summary.py" "$out/$arm" | tee "$out/$arm-summary.txt" || failed=1
done
exit "$failed"
