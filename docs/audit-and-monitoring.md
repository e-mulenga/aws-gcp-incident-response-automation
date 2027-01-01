# Audit and monitoring

| Record | Where |
|---|---|
| Signal, plan, related events | `incidents/<id>/...-evidence.json` |
| Decision and results | `incidents/<id>/...-closure.json`, incident table |
| Who decided | CloudTrail `SendTaskSuccess` |
| Workflow steps | Log group `/aws/vendedlogs/states/<name>-incident` (without payloads) |

The Landing Zone `lambda-errors` alarm covers the primary Region only, so the copy function in eu-west-1 is not watched: check its log, or add a DR Region alarm in the Landing Zone. Containment failures are reported in the incident closure message rather than as function errors. Check the `-signals-dlq` queue in the weekly review. No alarm is created here.
