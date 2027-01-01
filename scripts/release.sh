#!/usr/bin/env bash
# Undo one containment action once the incident is resolved.
# Usage: scripts/release.sh <dev|test|prod> <incident-id> <action> <target>
# Actions: ec2_isolate, iam_disable_keys, iam_quarantine_role, s3_block_public_access
set -euo pipefail
ENV="${1:?env: dev|test|prod}"
ID="${2:?incident id}"
ACTION="${3:?action}"
TARGET="${4:?target}"

case "$ACTION" in ec2_isolate|iam_disable_keys|iam_quarantine_role|s3_block_public_access) ;; *) echo "unknown action" >&2; exit 2 ;; esac
REGION="${PRIMARY_REGION:-af-south-1}"
FN="${PROJECT_NAME:-ira}-$ENV-contain-${ACTION%%_*}"
PAYLOAD="$(python3 -I -c 'import json,sys
print(json.dumps(dict(zip(("incident_id","action","target"), sys.argv[1:]), operation="release")))' "$ID" "$ACTION" "$TARGET")"
aws lambda invoke --region "$REGION" --function-name "$FN" --payload "$PAYLOAD" \
  --cli-binary-format raw-in-base64-out /dev/stdout
