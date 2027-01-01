# FinOps and KMS

| Item | Driver | Estimate (USD per month, low volume) |
|---|---|---|
| GCP collector | About 8,600 runs at 5 minutes | 1–3 |
| Lambda, EventBridge, SNS, SQS | Per incident | under 1 |
| DynamoDB, S3 and replica | Evidence size | under 2 |
| Athena | Data scanned, 10 GB cut-off per query | 0–20 |
| Pub/Sub, Cloud Storage | Audit volume | under 2 |

These are estimates, not quotes. Raise `gcp_poll_minutes` to lower cost, or disable GCP collection.

**Keys.** Dev/Test use AWS-managed keys, Prod uses CMK where governance requires, following the LZ key_strategy. On GCP, dev and test use Google-managed keys; prod requires customer-managed keys (CMEK). No key is created here; pass `gcs_kms_key_name` and `pubsub_kms_key_name` when CMEK is on. With customer keys, the key policy must allow the roles that use them.

Customer-managed SNS keys on the Landing Zone topics must allow the incident and workflow roles to publish.
