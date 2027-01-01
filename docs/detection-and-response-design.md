# Detection and response design

## States
Triage, duplicate check, evidence, then one of: notify only; wait for approval; run automatic actions. Every path ends in a closure record. Any error publishes a message asking a responder to take over.

## Incident status
`open`, `awaiting_approval`, `containing`, `contained`, `partially_contained`, `not_contained`, `rejected`, `expired`, `triaged`.

## De-duplication
The incident id is a hash of the signal source and its identifier. Re-imports of a Security Hub finding do not open a new incident. **Send to IR** includes the request time, so an analyst can reopen on purpose.

## Approval
The workflow pauses with a task token stored in DynamoDB. The token is never sent by message. `scripts/decide.sh` reads it with the responder's credentials and calls `SendTaskSuccess`. The approver name in the record is what the script reports; CloudTrail holds the authoritative caller. Containment functions act only while the workflow has the incident in `containing`, so invoking them directly cannot skip approval. After `approval_timeout_seconds` the incident closes as `expired` and nothing changes.

## Failure behaviour
| Failure | Result |
|---|---|
| Workflow step fails | Message on the Landing Zone topic, execution marked failed |
| EventBridge cannot start the workflow | Event kept 14 days in the `-signals-dlq` queue |
| One containment action fails | Others still run; incident is `partially_contained` |
| GCP poll fails | Messages stay in Pub/Sub for 7 days |

A failed Standard execution can be redriven from the failed state.

## Limits
- Isolation changes security groups; connections already tracked may continue until they close.
- Instances outside af-south-1 and resources in other accounts are reported, not changed.
- Detection covers what Security Hub, the chosen alarms and the chosen GCP events cover.
