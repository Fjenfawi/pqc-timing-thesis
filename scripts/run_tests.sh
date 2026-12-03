#!/bin/bash
# run_tests.sh - run a list of leakage tests on core 7 and analyse them (Step 8d)
# Usage:  ./scripts/run_tests.sh tests/<group>.txt      (run ./scripts/tune.sh first)
# Each line of the list:  <program> <target> [aa]   (empty lines and # comments ignored)
# Results: data/processed/ttest_<group>.txt and data/processed/results_<group>.csv

LIST=$1
N=${N:-1000000}                              # measurements per test
CORE=${CORE:-7}                              # isolated measurement core
cd "$(dirname "$0")/.." || exit 1
[ -f "$LIST" ] || { echo "usage: $0 tests/<group>.txt"; exit 1; }
GROUP=$(basename "$LIST" .txt)
SUF=$([ "$N" = 1000000 ] && echo 1M || echo "$N")
mkdir -p data/raw data/processed

FILES=()
while read -r prog target mode; do
  [[ -z "$prog" || "$prog" == \#* ]] && continue
  [ -x "builds/$prog" ] || { echo "missing program: builds/$prog"; continue; }
  out="data/raw/${prog}_${target}${mode:+_$mode}_${SUF}.csv"
  echo "$(date +%H:%M:%S)  running $prog $target $mode"
  if taskset -c "$CORE" "./builds/$prog" "$target" "$N" "$out" $mode < /dev/null; then
    FILES+=("$out")
  else
    echo "FAILED: $prog $target $mode"
  fi
done < "$LIST"

[ ${#FILES[@]} -gt 0 ] || { echo "no successful runs"; exit 1; }
python analysis/ttest.py --csv "data/processed/results_${GROUP}.csv" "${FILES[@]}" \
  | tee "data/processed/ttest_${GROUP}.txt"
