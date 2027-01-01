# Regional availability

| Service | Region used | Source | Checked |
|---|---|---|---|
| Security Hub CSPM | af-south-1 | https://docs.aws.amazon.com/general/latest/gr/sechub.html | 2026-12-30 |
| AWS Security Incident Response (not deployed) | af-south-1, eu-west-1 available | https://docs.aws.amazon.com/general/latest/gr/securityir.html | 2026-12-30 |
| SNS to Lambda across us-east-1 and af-south-1 | af-south-1 subscriber | https://docs.aws.amazon.com/sns/latest/dg/sns-cross-region-delivery.html | 2026-12-30 |
| Step Functions, Lambda, DynamoDB, EventBridge, SQS, S3 Object Lock | af-south-1 | not confirmed per feature in this check; used as general services |
| Athena and Glue | us-east-1, beside the CloudTrail bucket | not confirmed per feature in this check |
| Pub/Sub, Cloud Storage | africa-south1 / europe-west1 | not confirmed per feature in this check |

The first plan and apply in each environment confirms the unconfirmed rows.
