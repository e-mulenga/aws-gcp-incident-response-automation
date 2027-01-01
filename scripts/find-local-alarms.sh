#!/usr/bin/env bash
# Lists alarms, metric filters and alert policies that a workload repository creates itself.
# The Landing Zones own every alarm (docs/ALARM-CATALOGUE.md): a workload repository should print nothing here.
#
# Usage: scripts/find-local-alarms.sh <path-to-repository> [--strict]
#   --strict also lists EventBridge rules and uptime checks (alerting that is not an alarm but also counts against quotas)
# Exit code: 0 = none found, 1 = found, 2 = usage error.
set -euo pipefail

DIR="${1:?usage: find-local-alarms.sh <path-to-repository> [--strict]}"
STRICT="${2:-}"
[ -d "$DIR" ] || { echo "not a directory: $DIR" >&2; exit 2; }

TYPES='aws_cloudwatch_metric_alarm|aws_cloudwatch_composite_alarm|aws_cloudwatch_log_metric_filter|google_monitoring_alert_policy|google_logging_metric'
if [ "$STRICT" = "--strict" ]; then
  TYPES="$TYPES|aws_cloudwatch_event_rule|google_monitoring_uptime_check_config"
fi

if grep -rnE --include='*.tf' --exclude-dir='.terraform' --exclude-dir='.git' "^resource[[:space:]]+\"($TYPES)\"" "$DIR"; then
  echo
  echo "Found alarms or alert policies created outside the Landing Zones."
  echo "Replace them with an entry in the Landing Zone catalogue and read it from the Landing Zone outputs."
  exit 1
fi
echo "ok: no local alarms or alert policies in $DIR"
