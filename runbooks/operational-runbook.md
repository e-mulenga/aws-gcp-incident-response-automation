# Operational runbook

| Task | How |
|---|---|
| Weekly | Check the `-signals-dlq` queue, `awaiting_approval` incidents and failed executions |
| Tune noise | Fix or suppress findings in Security Hub; raise `finding_severity_labels` |
| Add an alarm | Add it in the Landing Zone, then its key to `investigated_alarms` |
| Add a protected target | `protected_role_names`, `protected_user_names`, `protected_bucket_names` |
| Stop automation quickly | Disable the EventBridge rule `<name>-findings` |
| Destroy | Release open containment first; remove Object Lock retention where permitted; `scripts/tf.sh <env> destroy` |

Destroy removes the quarantine-group reference only from state you manage: the quarantine security groups are created at run time and must be deleted by hand.
