# Testing strategy

| Level | How |
|---|---|
| Unit | `python3 -m unittest discover -s tests` (planning, containment, release, intake, config validation) |
| Posture | Same run: ownership, no alarms, pins, regions, documents |
| Terraform | `terraform fmt -check`, `terraform validate` |
| Scanners | tfsec, Checkov, Trivy, Gitleaks, Bandit |
| Deployed | `scripts/verify-deployment.sh`, `scripts/send-test-signal.sh` |

## Game day (dev or test)
1. Create sample findings: `aws guardduty create-sample-findings --detector-id <id> --finding-types ...`. Sample resources do not exist, so containment reports `failed`; this checks routing and approval.
2. Launch a throwaway instance and a test user with a key; submit findings naming them; approve; confirm isolation and deactivation.
3. Release both and confirm the original state.
4. Trigger each watched alarm in a controlled way, or subscribe check with the test signal.
5. Record time to notify and to contain.
