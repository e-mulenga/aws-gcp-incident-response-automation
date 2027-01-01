# When to deploy

**Deploy when**
- The AWS Landing Zone has Security Hub and GuardDuty on, and its alarms are enabled.
- A named person can approve containment within the timeout.
- You want evidence kept outside the account's Region and cloud.

Run one active environment per account: each environment reacts to the same findings. Where dev and prod share an account, disable the dev `-findings` rule when not testing.

**Wait when**
- Nobody reads the Landing Zone alert topic.
- Findings are very noisy: tune them first, each HIGH finding opens an incident.
- You need 24x7 managed response: consider AWS Security Incident Response or a provider.

**Cost.** Estimated USD 2–10 per month in dev, USD 10–40 in prod at low volume, on top of the Landing Zone services.
