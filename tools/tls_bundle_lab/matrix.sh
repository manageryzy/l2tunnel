#!/bin/bash
# Run from anywhere. Every trial uses fresh isolated network/PID namespaces.
set -eu
set -o noclobber
dir=$(dirname "$0")
out=$1
bin=$2
lanes=$3
plan=$4
runtime=${5:-both}
case "$runtime" in
  both) modes="common hub";;
  common|hub) modes=$runtime;;
  *) exit 2;;
esac
mkdir "$out"
sha256sum "$dir/run.py" "$dir/run.sh" "$dir/summary.py" "$dir/analyze_faults.py" "$0" "$bin/l2tunneld" "$bin/l2tunnelctl" > "$out/hash"
declare -A running=()
status=0
collect() {
    local finished code=0
    # wait -n can miss children which already finished before this call.
    wait -n -p finished || code=$?
    if [[ -z ${finished:-} ]]; then
        for finished in "${!running[@]}"; do
            code=0
            wait "$finished" || code=$?
            break
        done
    fi
    unset "running[$finished]"
    if (( code && !status )); then status=$code; fi
}
launch() {
    local name=$1
    shift
    bash "$dir/run.sh" --bin "$bin" --mode "$mode" --lanes "$lanes" "$@" >"$out/$mode-$name.json" 2>"$out/$mode-$name.err" &
    running[$!]=1
    if (( ${#running[@]} >= ${JOBS:-3} ));then collect;fi
}
for mode in $modes; do
  case "$plan" in
    smoke) launch smoke --scenario smoke ;;
    perf)
      for load in clean loss; do
        for streams in 1 4; do
          for direction in down up; do
            for rep in 1 2 3; do
              launch "$load-$streams-$direction-$rep" --streams "$streams" --direction "$direction" --scenario "$load" --duration 8 --loss 1
            done
          done
        done
      done ;;
    fast)
      for load in clean loss;do
        for streams in 1 4; do
          launch "$load-$streams-down-1" --streams "$streams" --direction down --scenario "$load" --duration 8 --loss 1
        done
      done ;;
    guard)
      launch drop-0 --scenario drop --fault-seconds .5 --slot 0
      launch clean --scenario clean --duration 2 ;;
    faults)
      for slot in $(seq 0 $((lanes-1)));do
        for t in .5 3 15;do launch "drop-$t-$slot" --slot "$slot" --scenario drop --fault-seconds "$t";done
        launch "rst-$slot" --slot "$slot" --scenario rst
        launch "blocked-$slot" --slot "$slot" --scenario blocked --fault-seconds 15
      done
      for fault in tail repeat rotate all; do launch "$fault" --scenario "$fault" --fault-seconds 3;done
      launch blocked-up --scenario blocked --direction up --slot 0 --fault-seconds 15
      launch rst-up --scenario rst --direction up --slot 0
      ;;
    *) exit 2;;
  esac
done
while (( ${#running[@]} ));do collect;done
summary=0
python3 -IB "$dir/summary.py" "$out" || summary=$?
if (( status ));then exit "$status";fi
exit "$summary"
