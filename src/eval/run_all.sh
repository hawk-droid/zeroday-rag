#!/usr/bin/env bash
# Run the agent eval on every tuning set for one tag and print the combined score.
# usage: bash src/eval/run_all.sh TAG [sets...]   (default sets: cases holdout holdout2 exam)
set -u
TAG=$1; shift
SETS=${*:-"cases holdout holdout2 exam"}
cd "$(dirname "$0")/../.."
for s in $SETS; do
  uv run python src/eval/eval_agent.py --cases src/eval/$s --tag ${s}_$TAG > /dev/null 2>&1
done
uv run python src/eval/score.py "$TAG" $SETS
