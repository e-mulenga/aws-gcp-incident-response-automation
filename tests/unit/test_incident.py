import importlib.util
import json
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
ACCOUNT, REGION = "a" * 12, "af-south-1"


def load(name, path):
    stub = sys.modules.setdefault("boto3", types.ModuleType("boto3"))
    stub.__dict__.setdefault("client", None)
    stub.__dict__.setdefault("resource", None)
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


incident = load("incident_handler", "lambdas/incident/handler.py")
intake = load("intake_handler", "lambdas/intake_alarm/handler.py")
poller = load("poller_handler", "lambdas/gcp_poller/handler.py")


def finding(resources, **extra):
    base = {"Id": "f-1", "AwsAccountId": ACCOUNT, "Region": REGION, "ProductName": "GuardDuty",
            "Severity": {"Label": "HIGH"}, "Title": "t", "Types": [], "Resources": resources}
    return {**base, **extra}


def key_resource(principal, name, issuer=None):
    details = {"PrincipalType": principal, "PrincipalName": name}
    if issuer:
        details["SessionContext"] = {"SessionIssuer": {"UserName": issuer}}
    return {"Type": "AwsIamAccessKey", "Id": "k", "Details": {"AwsIamAccessKey": details}}


class Planning(unittest.TestCase):
    def plan(self, f):
        return incident.plan_actions(f, ACCOUNT, REGION)

    def test_instance_isolation_is_proposed(self):
        res = {"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:x:y:instance/i-abc", "Region": REGION}
        self.assertEqual(self.plan(finding([res]))[0], [{"action": "ec2_isolate", "target": "i-abc"}])

    def test_other_products_do_not_isolate(self):
        res = {"Type": "AwsEc2Instance", "Id": "instance/i-abc", "Region": REGION}
        self.assertEqual(self.plan(finding([res], ProductName="Inspector"))[0], [])

    def test_other_account_is_never_touched(self):
        actions, notes = self.plan(finding([key_resource("IAMUser", "u")], AwsAccountId="b" * 12))
        self.assertEqual(actions, [])
        self.assertTrue(notes)

    def test_credentials_by_principal_type(self):
        self.assertEqual(self.plan(finding([key_resource("IAMUser", "u")]))[0][0]["action"], "iam_disable_keys")
        role = self.plan(finding([key_resource("AssumedRole", "session", issuer="app-role")]))[0]
        self.assertEqual(role, [{"action": "iam_quarantine_role", "target": "app-role"}])
        actions, notes = self.plan(finding([key_resource("Root", "root")]))
        self.assertEqual(actions, [])
        self.assertIn("root", notes[0])

    def test_only_public_buckets_are_blocked(self):
        res = {"Type": "AwsS3Bucket", "Id": "arn:aws:s3:::data"}
        self.assertEqual(self.plan(finding([res]))[0], [])
        control = finding([res], Compliance={"SecurityControlId": "S3.8", "Status": "FAILED"})
        self.assertEqual(self.plan(control)[0], [{"action": "s3_block_public_access", "target": "data"}])
        passed = finding([res], Compliance={"SecurityControlId": "S3.8", "Status": "PASSED"})
        self.assertEqual(self.plan(passed)[0], [])


class Normalising(unittest.TestCase):
    def test_same_signal_same_id_and_forced_resend_differs(self):
        signal = {"source": "aws.securityhub", "detail": {"findings": [finding([])]}}
        first = incident.normalise(signal, ACCOUNT, REGION)["incident_id"]
        self.assertEqual(first, incident.normalise(signal, ACCOUNT, REGION)["incident_id"])
        forced = incident.normalise({**signal, "requested_at": "now"}, ACCOUNT, REGION)["incident_id"]
        self.assertNotEqual(first, forced)

    def test_gcp_and_alarm_signals_never_carry_actions(self):
        gcp = incident.normalise({"source": "gcp.audit", "event": {
            "method": "google.iam.admin.v1.CreateServiceAccountKey", "insert_id": "1"}}, ACCOUNT, REGION)
        self.assertEqual((gcp["actions"], gcp["severity"]), ([], "HIGH"))
        alarm = incident.normalise({"source": "lz.alarm", "alarm": {"name": "n", "key": "root-login"}}, ACCOUNT, REGION)
        self.assertEqual((alarm["actions"], alarm["severity"]), ([], "CRITICAL"))

    def test_unknown_source_is_refused(self):
        with self.assertRaises(ValueError):
            incident.normalise({"source": "other"}, ACCOUNT, REGION)

    def test_final_status(self):
        self.assertEqual(incident.final_status("contain", [{"status": "done"}]), "contained")
        self.assertEqual(incident.final_status("contain", [{"status": "done"}, {"status": "failed"}]),
                         "partially_contained")
        self.assertEqual(incident.final_status("contain", [{"status": "skipped"}]), "not_contained")
        self.assertEqual(incident.final_status("rejected", []), "rejected")


class Intake(unittest.TestCase):
    WATCHED = {"org-root-login": "root-login"}

    def test_only_watched_alarms_in_alarm_state(self):
        def message(name, state):
            return json.dumps({"AlarmName": name, "NewStateValue": state})

        self.assertIsNotNone(intake.alarm_signal(message("org-root-login", "ALARM"), self.WATCHED))
        self.assertIsNone(intake.alarm_signal(message("org-root-login", "OK"), self.WATCHED))
        self.assertIsNone(intake.alarm_signal(message("other", "ALARM"), self.WATCHED))
        self.assertIsNone(intake.alarm_signal("not json", self.WATCHED))

    def test_custom_action_opens_one_incident_per_finding(self):
        event = {"detail-type": "Security Hub Findings - Custom Action", "time": "t",
                 "detail": {"findings": [{"Id": "1"}, {"Id": "2"}]}}
        self.assertEqual(len(list(intake.signals(event, {}))), 2)


class Poller(unittest.TestCase):
    def test_only_keyless_configuration_is_accepted(self):
        good = {"type": "external_account", "token_url": "https://sts.googleapis.com/v1/token",
                "service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/x"}
        self.assertEqual(poller.validate_config(json.dumps(good)), good)
        for bad in ({**good, "type": "service_account"}, {**good, "private_key": "x"}, {**good, "token_url": "https://x"}):
            with self.assertRaises(ValueError):
                poller.validate_config(json.dumps(bad))

    def test_bad_message_is_still_forwarded(self):
        self.assertEqual(poller.trim({"data": "!!!", "messageId": "9"})["insert_id"], "9")


if __name__ == "__main__":
    unittest.main()
