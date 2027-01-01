# Project overview

An incident response layer on top of two Landing Zones and their trust federation. Detection stays with the Landing Zones; this repository owns what happens next: triage, evidence, decision, containment, release and record.

| Area | Content |
|---|---|
| `modules/signals` | Security Hub rule, custom action, alarm topic subscription |
| `modules/gcp_signals` | Log sink, Pub/Sub, keyless poller |
| `modules/incident_workflow` | Step Functions workflow and incident function |
| `modules/containment` | Three containment functions |
| `modules/evidence`, `modules/gcp_evidence` | Incident table, evidence buckets, off-cloud copy |
| `modules/investigation` | Athena over the Landing Zone CloudTrail bucket |
| `modules/access` | Approver and analyst policies |
