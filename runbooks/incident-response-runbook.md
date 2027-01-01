# Incident response runbook

## Severity targets (set your own)
| Severity | Acknowledge | Decide |
|---|---|---|
| CRITICAL | 15 minutes | 30 minutes |
| HIGH | 1 hour | 4 hours |

## When a message arrives
1. Note the incident id. Read the evidence object in `incidents/<id>/`.
2. Check the target: is it expected behaviour, and what depends on it?
3. `scripts/decide.sh <env> <id> approve` or `reject`.
4. Confirm the closure message. For `partially_contained`, finish by hand.
5. Investigate (see the threat investigation runbook), eradicate, recover.
6. `scripts/release.sh <env> <id> <action> <target>` once safe.
7. Set the finding to RESOLVED in Security Hub and hold the review.

## Expired or failed
Nothing was changed, or only part. Reopen with **Send to IR**, or act by hand.

## Root credential finding
Do not automate. Sign in with a secured device, rotate the password, remove access keys, check MFA, review CloudTrail in us-east-1, contact AWS Support.

## GCP events
| Event | First actions |
|---|---|
| Service account key created | Confirm the owner; if unexpected disable the key and review the creator |
| KMS key version destroy | Restore the version within its scheduled-destroy period |
| Firewall change | Compare with Terraform; revert drift |
| Impersonation denied | Identify the caller; check for a leaked identity |

## Post-incident review
Timeline, what was detected late, what worked, actions with owners and dates.
