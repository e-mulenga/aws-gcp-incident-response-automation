# Landing Zone integration

`landing_zone.tf` reads three state files through `modules/lz_context`: AWS Landing Zone, GCP Landing Zone and trust federation. The apply stops with a clear message when:

- a contract or schema version differs, or Regions do not match;
- Security Hub, the detector, topics or the CloudTrail bucket are not published;
- a watched alarm is missing or does not notify the security topic;
- a selected GCP alert is not in the alert catalogue;
- CMEK is on in GCP and no key name is given.

`investigated_alarms` and `investigated_gcp_alerts` are catalogue keys. Alarm thresholds and notification channels stay in the Landing Zones.

Data-access audit logging in GCP decides whether denied impersonation appears; the Landing Zone owns that setting.
