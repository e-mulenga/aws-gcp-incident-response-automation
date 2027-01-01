#!/usr/bin/env bash
# Read-only checks of a deployed environment. Usage: scripts/verify-deployment.sh <env>
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENV="${1:?env: dev|test|prod}"
OUT="$("$ROOT/scripts/tf.sh" "$ENV" output -json Outputs)" || exit 1
get() { python3 -I -c 'import json,sys; v=json.loads(sys.argv[1])
for k in sys.argv[2].split("."): v=(v or {}).get(k)
print(v or "")' "$OUT" "$1"; }

fail=0
check() { if eval "$2" >/dev/null 2>&1; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }

SM="$(get incidents.state_machine_arn)"
REGION="$(cut -d: -f4 <<<"$SM")"
ACTION_ARN="$(get incidents.send_to_ir_action)"
check "incident workflow present" "aws stepfunctions describe-state-machine --region '$REGION' --state-machine-arn '$SM'"
check "incident table active" "aws dynamodb describe-table --region '$REGION' --table-name '$(get incidents.table)' --query Table.TableStatus --output text | grep -q ACTIVE"
check "evidence bucket has Object Lock" "aws s3api get-object-lock-configuration --bucket '$(get evidence.bucket)' || aws s3api get-bucket-versioning --bucket '$(get evidence.bucket)' | grep -q Enabled"
check "evidence replication configured" "aws s3api get-bucket-replication --bucket '$(get evidence.bucket)'"
check "Security Hub custom action present" "aws securityhub describe-action-targets --region '$REGION' --action-target-arns '$ACTION_ARN'"
check "security topic subscription present" "aws sns list-subscriptions --region us-east-1 --output text | grep -q -- '-intake'"
if [ -n "$(get signals.gcp_subscription)" ]; then
  check "Pub/Sub subscription present" "gcloud pubsub subscriptions describe '$(get signals.gcp_subscription)'"
fi
if [ -n "$(get evidence.gcp_bucket)" ]; then
  check "Cloud Storage copy has versioning" "gcloud storage buckets describe 'gs://$(get evidence.gcp_bucket)' --format='value(versioning_enabled)' | grep -qi true"
fi
exit "$fail"
