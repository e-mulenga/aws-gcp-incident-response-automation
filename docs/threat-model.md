# Threat model

| Threat | Control | Residual risk |
|---|---|---|
| Forged signal starts containment | Only AWS services and this repository start workflows; approval needed | Anyone with `states:StartExecution` can submit a fake finding: restrict it and read the plan before approving |
| Approver is tricked | Message and script show action and target | Human judgement |
| Containment used to cause an outage | Protected lists, exempt tag, only planned targets | `ModifyNetworkInterfaceAttribute` and key deactivation are powerful; keep deploy rights tight |
| Privilege escalation through the response role | Attach limited to `AWSDenyAll`; protected roles explicitly denied | Detaching a pre-existing `AWSDenyAll` is possible for that role function |
| Evidence altered | Versioning, Object Lock, replica, create-only copy | Governance mode can be bypassed with `s3:BypassGovernanceRetention` |
| Task token stolen | Never sent in messages; table read limited | Table readers with `SendTaskSuccess` can decide |
| Federation role shared with other workloads | Inline policies are scoped per resource | Any function using `lambda-writer` can consume and acknowledge the GCP events (hiding them) and read the evidence replica. A dedicated federation caller removes this |
| Log injection through finding text | Subjects are sanitised; values are data only | Treat message content as untrusted |
