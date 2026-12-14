#!/usr/bin/env bash
# Prove the injective-agreement lemmas of BRSKI and ZK-BRSKI, one model after the other.
#
#   ./run.sh                  both models
#   ./run.sh ZK_BRSKI         only the named model(s)
#   TIMEOUT=48h ./run.sh      wall-clock limit per model (default 12h)
#
# Full output goes to logs/<model>.log. After each model the script prints the
# exit status (124 = hit the time limit) and the lemma summary.
# Needs tamarin-prover and maude on PATH (tested: 1.12.0), or use the Dockerfile.
set -uo pipefail
cd "$(dirname "$0")"
mkdir -p logs

# +RTS -N -RTS: use all CPU cores.
# --prove=injective*: the injective-agreement lemmas, as in the runs behind the
# logs and the paper. The SecChannel sources lemma is assumed, not proved here.
FLAGS=(+RTS -N -RTS '--prove=injective*' -s=3 --derivcheck-timeout=300)

models=("$@")
[ ${#models[@]} -eq 0 ] && models=(BRSKI ZK_BRSKI)

for m in "${models[@]}"; do
    echo "== $m (start $(date '+%F %T'))"
    timeout "${TIMEOUT:-12h}" tamarin-prover "${FLAGS[@]}" "$m.spthy" > "logs/$m.log" 2>&1
    echo "exit $? (end $(date '+%F %T'))"
    grep -A40 "summary of summaries" "logs/$m.log" || echo "no summary, see logs/$m.log"
done
