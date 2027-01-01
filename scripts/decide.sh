#!/usr/bin/env bash
# Approve or reject the containment proposed for an incident, with your own AWS credentials.
# Usage: scripts/decide.sh <dev|test|prod> <incident-id> <approve|reject>
# Needs only the approver policy. CloudTrail records who called SendTaskSuccess.
set -euo pipefail
ENV="${1:?env: dev|test|prod}"
ID="${2:?incident id}"
DECISION="${3:?approve or reject}"
case "$DECISION" in approve|reject) ;; *) echo "decision must be approve or reject" >&2; exit 2 ;; esac
[[ "$ID" =~ ^[0-9a-f]{32}$ ]] || { echo "not an incident id" >&2; exit 2; }

# Names follow the Terraform naming, so responders need no access to Terraform state
NAME="${PROJECT_NAME:-ira}-$ENV"
REGION="${PRIMARY_REGION:-af-south-1}"
TABLE="$NAME-incidents"

ITEM="$(aws dynamodb get-item --region "$REGION" --table-name "$TABLE" --consistent-read \
  --key "{\"incident_id\":{\"S\":\"$ID\"}}" --output json)"
read -r STATUS TOKEN < <(python3 -I -c 'import json,sys
i=json.loads(sys.argv[1] or "{}").get("Item",{})
print(i.get("status",{}).get("S","missing"), i.get("task_token",{}).get("S","-"))' "$ITEM")
[ "$STATUS" = "awaiting_approval" ] || { echo "incident is '$STATUS', nothing to decide" >&2; exit 1; }

python3 -I -c 'import json,sys
i=json.loads(sys.argv[1])["Item"]
print("Title   :", i["title"]["S"])
for a in json.loads(i["actions"]["S"]): print("Action  :", a["action"], "->", a["target"])' "$ITEM"
read -r -p "Type the word $DECISION to confirm: " CONFIRM
[ "$CONFIRM" = "$DECISION" ] || { echo "not confirmed"; exit 1; }

WHO="$(aws sts get-caller-identity --query Arn --output text)"
RESULT="$(python3 -I -c 'import json,sys; print(json.dumps({"decision": sys.argv[1], "approver": sys.argv[2]}))' "$DECISION" "$WHO")"
aws stepfunctions send-task-success --region "$REGION" --task-token "$TOKEN" --task-output "$RESULT"
echo "recorded: $DECISION"
