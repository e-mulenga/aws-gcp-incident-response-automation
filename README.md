# Incident Response Automation System

`aws-gcp-incident-response-automation` turns security signals from AWS and GCP into tracked incidents: it collects evidence, asks a person, contains the threat reversibly and keeps a record that survives the loss of a Region or a cloud.

It consumes the AWS Landing Zone, the GCP Landing Zone and the AWS-GCP trust federation. It recreates none of them.

![Executive architecture](architecture/diagrams/executive-architecture.png)

## Purpose

- Each new HIGH or CRITICAL Security Hub finding in af-south-1 becomes one incident, once. Other Regions arrive only if the Landing Zone turns on finding aggregation.
- Landing Zone CIS and federation alarms start an investigation.
- Selected GCP audit events arrive in the same workflow, without any stored key.
- Containment is planned from the finding, waits for approval, and can be released.
- Evidence is kept in af-south-1, replicated to eu-west-1 and copied to Cloud Storage in europe-west1.

## Architecture overview

| Stage | What happens |
|---|---|
| Signal | Security Hub findings (EventBridge), Landing Zone alarm notifications (us-east-1 SNS), GCP audit events (log sink, Pub/Sub, pulled with Workload Identity Federation) |
| Triage | Normalise, de-duplicate in DynamoDB, plan containment |
| Evidence | Signal, plan and recent CloudTrail events written to S3 (Object Lock) |
| Decide | Message on the Landing Zone topic; a responder runs `scripts/decide.sh` |
| Contain | Isolate instance, deactivate access keys, quarantine role, block public S3 access |
| Record | Closure object, incident status, Security Hub workflow set to NOTIFIED |

![Incident workflow](architecture/diagrams/incident-workflow.png)

| Signal | Automated containment |
|---|---|
| GuardDuty finding on an EC2 instance in af-south-1 | Snapshot volumes, move interfaces to an empty security group |
| GuardDuty finding on IAM user credentials | Deactivate the active access keys |
| GuardDuty finding on role credentials | Attach `AWSDenyAll` to the role |
| Public S3 exposure finding | Turn on the bucket public access block |
| Root credentials, other accounts, alarms, GCP events | None: notify with evidence, a person follows the runbook |

## Landing Zone dependencies

| From | Used |
|---|---|
| AWS Landing Zone (contract "3") | `security_hub`, `detection`, `monitoring` (topics, alarm catalogue), `logging_buckets`, `kms`, `organisation`, `shared_services.github_oidc` |
| GCP Landing Zone (schema "1") | `landing_zone` (project, regions, labels), `monitoring.alert_catalogue`, `security.cmek_enabled` |
| Trust federation (contract "1") | `lambda-writer` role, service account and keyless credential configuration |

![Landing Zone integration](architecture/diagrams/landing-zone-integration.png)

## Shared resources consumed

Security Hub, the GuardDuty detector, the organisation CloudTrail and its bucket, every alarm and alert, the SNS topics, the state bucket, KMS keys and the federation trust. No alarm, metric filter or alert policy is created here.

## Dependencies

1. AWS Landing Zone applied, with Security Hub, GuardDuty and the shared and CIS alarms enabled.
2. GCP Landing Zone applied.
3. AWS-GCP trust federation applied.

## Prerequisites

- Terraform 1.10 or later, Python 3.13 with pip, AWS CLI v2, gcloud CLI.
- AWS rights to deploy, and to add inline policies to the federation `lambda-writer` role.
- With CMEK: grant the Pub/Sub and Cloud Storage service agents Encrypter/Decrypter on your keys first.
- GCP rights to create a log sink, Pub/Sub resources and a bucket, to enable the Pub/Sub API and to set IAM on them.

## Deployment

```bash
cp environments/common.tfvars.example environments/common.tfvars
cp environments/dev/backend.hcl.example environments/dev/backend.hcl
cp environments/dev/terraform.tfvars.example environments/dev/terraform.tfvars
scripts/build_artifacts.sh
scripts/tf.sh dev init
scripts/tf.sh dev plan -out tfplan
scripts/tf.sh dev apply tfplan
scripts/verify-deployment.sh dev
```

## Instructions

| Task | Command |
|---|---|
| Test the path end to end | `scripts/send-test-signal.sh dev` |
| Decide on containment | `scripts/decide.sh dev <incident-id> approve` |
| Release after resolution | `scripts/release.sh dev <incident-id> <action> <target>` |
| Open an incident for any finding | Security Hub console, Actions, **Send to IR** |
| Exempt an instance from isolation | Tag it `IncidentResponse=exempt` |

Attach `access.approver_policy_arn` and `access.analyst_policy_arn` (in `Outputs`) to the right permission sets. `decide.sh` and `release.sh` need only the approver policy; set `PROJECT_NAME` or `PRIMARY_REGION` if you changed the defaults. Procedures are in [runbooks](runbooks/incident-response-runbook.md).

## Security controls

- One role per function; containment roles can only do their own family of actions.
- The role function can attach only `AWSDenyAll`, so it cannot grant permissions.
- Protected roles, users and buckets are never changed; containment only accepts targets that triage planned.
- No access keys or service account keys: GCP is reached with Workload Identity Federation.
- On Cloud Storage the federation identity can only create objects; on Pub/Sub it can only consume one subscription.
- The federation `lambda-writer` role is shared: any function that runs as it can consume the GCP events and read the evidence replica. Limit who can create functions with that role.
- Dev/Test use AWS-managed keys, Prod uses CMK where governance requires, following the LZ key_strategy.
- On GCP, dev and test use Google-managed keys; prod requires customer-managed keys (CMEK).

![Security architecture](architecture/diagrams/security-architecture.png)
![Identity exchange](architecture/diagrams/identity-exchange.png)

## Recovery objectives

| Item | Objective (design target, confirm by testing) |
|---|---|
| Finding to notification | Under 5 minutes |
| GCP event to notification | Under 10 minutes with the default 5 minute poll |
| Evidence replica in eu-west-1 | Minutes (S3 replication, no time guarantee configured) |
| Evidence copy in europe-west1 | Within 60 minutes (`evidence_copy_minutes`) |

The workflow runs only in af-south-1, where the Landing Zone detects. A Region outage stops detection and response; the evidence copies remain readable.

![Resilience](architecture/diagrams/dr-resilience.png)
![Regional placement](architecture/diagrams/regional-placement.png)
![Data protection](architecture/diagrams/data-protection.png)

## Cost considerations

Estimated, excluding Security Hub, GuardDuty and CloudTrail (paid through the Landing Zones): about USD 2–10 per month in dev and USD 10–40 per month in prod at low incident volume. Athena is billed per data scanned. Check the pricing pages before deploying. Details: [FinOps and KMS](docs/finops-and-kms.md).

## When to deploy

Deploy when the Landing Zones already detect threats and someone is named to approve containment. See [When to deploy](docs/WHEN-TO-DEPLOY.md).

## Documentation

[Overview](docs/project-overview.md) · [Business case](docs/BUSINESS-CASE.md) · [Design](docs/detection-and-response-design.md) · [Decisions](docs/DECISIONS.md) · [Issues resolved](docs/ISSUES-RESOLVED.md) · [Threat model](docs/threat-model.md) · [IAM and trust](docs/iam-trust-policies.md) · [Landing Zone integration](docs/landing-zone-integration.md) · [Audit and monitoring](docs/audit-and-monitoring.md) · [Testing](docs/testing-strategy.md) · [Regional availability](docs/regional-availability.md) · [Well-Architected](docs/well-architected-mapping.md) · [Enterprise upgrade path](docs/enterprise-upgrade-path.md) · [Roadmap](docs/roadmap.md)

## 📄 Licence

See [LICENSE](LICENSE).

---

## 👤 Author

**Emmanuel Mulenga** — Multi-Cloud Engineer
- 🌐 [![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/emmanuel-mulenga)
- 💻 [![GitHub Profile](https://img.shields.io/badge/GitHub-e--mulenga-181717?style=flat&logo=github)](https://github.com/e-mulenga)

---
