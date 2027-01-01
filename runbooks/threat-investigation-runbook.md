# Threat investigation runbook

1. Open the Athena workgroup `<name>-investigation` in us-east-1.
2. Run the saved query that fits: `activity-by-access-key`, `activity-by-role`, `denied-calls`, `root-activity`. Replace the placeholders; change the region filter as needed.
3. Look for new principals, policy changes, unusual Regions, data reads and attempts to stop logging.
4. For instances, attach a volume made from the incident snapshot to an isolated forensic host. Do not boot it.
5. Record findings in the review. Do not edit evidence objects.

For GCP, use Logs Explorer on the Landing Zone log bucket, filtered by the principal and time from the incident note.
