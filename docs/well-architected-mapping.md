# Well-Architected mapping

AWS Well-Architected Framework update of 2026-11-16 ([release notes](https://docs.aws.amazon.com/wellarchitected/latest/framework/release-notes.html)); Google Cloud Well-Architected Framework, latest entry 2026-11-03 ([what's new](https://docs.cloud.google.com/architecture/framework/whats-new)).

## Incident response ([SEC10](https://docs.aws.amazon.com/wellarchitected/latest/framework/sec10.html))

| Practice | Here | Still yours |
|---|---|---|
| BP01 Identify key personnel and external resources | Approver and analyst policies | Name the people and vendors |
| BP02 Develop incident management plans | Runbooks, statuses, escalation on failure | Severity targets and rota |
| BP03 Develop and test playbooks | Containment as code with unit tests | Run them in your account |
| BP04 Run simulations | Test signal and game day steps | Schedule them |
| BP05 Learn from incidents | Write-once records, post-incident template | Hold the reviews |

## Pillars
| Pillar | Applied |
|---|---|
| Operational excellence | Everything as code, release path, runbooks |
| Security | Least privilege per function, keyless identity, protected targets |
| Reliability | Retries, dead letter queue, evidence in two Regions and two clouds |
| Performance efficiency | Event driven, serverless |
| Cost optimisation | No idle compute, query cut-off, lifecycle rules |
| Sustainability | Nothing runs between signals except a 5 minute poll |

Google Cloud: centralised audit signals, keyless federation, least privilege bindings on single resources, and a protected copy of evidence.
