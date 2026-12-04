#!/usr/bin/env bash
# Part B pipeline: simulate -> features -> train/evaluate (+ ablation) -> figures and RESULTS.md
#
#   bash ml/run_part_b.sh            full run   (40 users, 5 seeds; writes ml/data and ml/results)
#   bash ml/run_part_b.sh --small    quick run  (12 users, 2 seeds; under 2 minutes; used by the tests)
#   bash ml/run_part_b.sh --out DIR  write data to DIR/data and results to DIR/results instead
#
# Needs: make (build/sefs) and make ml-setup (.venv).
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
SMALL=""
DATA=ml/data
RES=ml/results
while [ $# -gt 0 ]; do
  case "$1" in
    --small) SMALL="--small"; shift ;;
    --out) DATA="$2/data"; RES="$2/results"; shift 2 ;;
    *) echo "usage: $0 [--small] [--out DIR]" >&2; exit 2 ;;
  esac
done
[ -x "$PY" ] || { echo "no .venv: run make ml-setup" >&2; exit 1; }
[ -x build/sefs ] || make -s
mkdir -p "$DATA" "$RES"
SIMROOT="store/sim"
[ "$DATA" = ml/data ] || SIMROOT="$DATA/../simstore"

declare -A T
step() { local name=$1; shift; local t0=$(date +%s.%N); echo "== $name"; "$@";
         T[$name]=$(echo "$(date +%s.%N) - $t0" | bc); }

step simulate  $PY ml/simulate.py $SMALL --data "$DATA" --sim-root "$SIMROOT"
step features  bash -c "$PY ml/features.py --data '$DATA' --window 60 &&
                        $PY ml/features.py --data '$DATA' --window 30 &&
                        $PY ml/features.py --data '$DATA' --window 120"
step train_eval $PY ml/train_eval.py $SMALL --data "$DATA" --results "$RES"
printf '{"simulate": %.1f, "features": %.1f, "train_eval": %.1f}\n' \
  "${T[simulate]}" "${T[features]}" "${T[train_eval]}" > "$DATA/timings.json"
step figures   $PY ml/figures.py $SMALL --data "$DATA" --results "$RES"
echo "== done: simulate ${T[simulate]} s, features ${T[features]} s, train_eval ${T[train_eval]} s," \
     "figures ${T[figures]} s; results in $RES"
