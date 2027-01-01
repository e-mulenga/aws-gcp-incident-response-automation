#!/usr/bin/env bash
# Starts one incident with a made-up, action-free signal, to test notification and evidence end to end.
# Usage: scripts/send-test-signal.sh <dev|test>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENV="${1:?env: dev|test}"
case "$ENV" in dev|test) ;; *) echo "not for $ENV" >&2; exit 2 ;; esac
OUT="$("$ROOT/scripts/tf.sh" "$ENV" output -json Outputs)"
SM="$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["incidents"]["state_machine_arn"])' "$OUT")"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
aws stepfunctions start-execution --region "$(cut -d: -f4 <<<"$SM")" --state-machine-arn "$SM" \
  --input "{\"source\":\"lz.alarm\",\"alarm\":{\"name\":\"test\",\"key\":\"test-signal\",\"time\":\"$NOW\",\"reason\":\"Manual test, no action needed\"}}"
