# IAM and trust

| Principal | Can |
|---|---|
| `<name>-incident` | Write evidence, update incidents, publish to one topic, look up CloudTrail, update findings |
| `<name>-contain-ec2` | Snapshot, create and empty the quarantine group, change interface security groups |
| `<name>-contain-iam` | List and update access keys; attach or detach `AWSDenyAll` |
| `<name>-contain-s3` | Read and set a bucket public access block in this account |
| `<name>-intake`, `-events-start`, `-gcp-*` | Start a workflow |
| Federation `lambda-writer` | Added here: its logs and reading the evidence replica |

In GCP the federation service account gets `roles/pubsub.subscriber` on one subscription and `roles/storage.objectCreator` on one bucket. The log sink writer gets `roles/pubsub.publisher` on one topic.

The federation permissions boundary allows S3 read, KMS decrypt and CloudWatch Logs, so the functions that use it cannot change anything in AWS.
