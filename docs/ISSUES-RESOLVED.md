# Issues resolved from the previous version (aws-cloud-security-operations-center)

| Issue | Now |
|---|---|
| Created metric filters and alarms | Consumes the Landing Zone alarm catalogue |
| Created Access Analyzer and Macie settings the Landing Zone owns | Removed |
| Remote state reader used placeholder bucket and flat outputs | Reads the published `Outputs` objects with contract checks |
| Isolate and disable functions had no trigger | Run by the workflow after triage |
| SNS message built with `States.Format` without the `.$` suffix | Messages built in code |
| Parallel step lost the finding before the update step | Single data path with `ResultPath` |
| No error handling in the workflow | Every task has a `Catch` |
| Finding update sent an empty product ARN | Product ARN taken from the finding |
| Approval described but absent | Task token approval |
| Security Hub provider fixed to another Region | Uses the Landing Zone primary Region |
| Account ids and cross-account role assumption required | Single account from the caller identity |
| Customer key mandatory | Follows the Landing Zone `key_strategy` |
| One shared role for response functions | One narrow role per function |
| No release path | `scripts/release.sh` restores saved state |

Also dropped: the Detective graph and the CloudWatch dashboard (see [roadmap](roadmap.md)).
