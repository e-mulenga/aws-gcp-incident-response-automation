# Decisions

| Decision | Reason |
|---|---|
| Security Hub as the only AWS finding source | GuardDuty findings already arrive there; one schema, no duplicates |
| Approval by default for every action | A false positive must not take production down |
| Only S3 public access block may be automatic | Least disruptive and fully reversible |
| `AWSDenyAll` for roles, not a generated inline policy | A function allowed to write inline policies could grant itself anything |
| Deactivate keys, do not delete | Reversible, keeps evidence |
| Subscribe to the Landing Zone security topic | Reuses its alarms; no new alarms |
| Pull from Pub/Sub | No public endpoint in AWS; identity comes from the federation |
| Poller returns events to Step Functions | The federation role boundary does not allow it to start workflows |
| Step Functions, not Incident Manager | AWS stopped accepting new Incident Manager customers on 7 November 2025 ([AWS](https://docs.aws.amazon.com/incident-manager/latest/userguide/incident-manager-availability-change.html), checked 2026-12-31) |
| No Macie, Access Analyzer or Security Hub setup | Owned by the Landing Zone |
