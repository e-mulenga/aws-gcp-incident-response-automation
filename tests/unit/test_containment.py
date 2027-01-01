import importlib.util
import json
import os
import pathlib
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
stub = sys.modules.setdefault("boto3", types.ModuleType("boto3"))
stub.__dict__.setdefault("client", None)
stub.__dict__.setdefault("resource", None)
spec = importlib.util.spec_from_file_location("containment_handler", ROOT / "lambdas/containment/handler.py")
containment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(containment)


class FakeTable:
    def __init__(self, item):
        self.item = item

    def get_item(self, **_):
        return {"Item": self.item} if self.item else {}

    def update_item(self, ExpressionAttributeNames, ExpressionAttributeValues, **_):
        self.item.setdefault(ExpressionAttributeNames["#k"], ExpressionAttributeValues[":v"])


class FakeIam:
    def __init__(self):
        self.status = {"KEY1": "Active", "KEY2": "Inactive"}

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": [{"AccessKeyId": k, "Status": v} for k, v in self.status.items()]}

    def update_access_key(self, UserName, AccessKeyId, Status):
        self.status[AccessKeyId] = Status


def planned(action, target):
    return {"incident_id": "i", "status": "containing", "actions": json.dumps([{"action": action, "target": target}])}


@mock.patch.dict(os.environ, {"FAMILY": "iam", "NAME_PREFIX": "ira-dev", "PROTECTED_USERS": '["breakglass"]',
                              "PROTECTED_ROLES": '["deploy"]'})
class Containment(unittest.TestCase):
    def call(self, item, iam, action="iam_disable_keys", target="bob", operation="contain"):
        with mock.patch.object(containment, "table", return_value=FakeTable(item)), \
                mock.patch.object(containment.boto3, "client", return_value=iam, create=True):
            return containment.handler({"operation": operation, "incident_id": "i", "action": action,
                                        "target": target}, None)

    def test_contain_twice_then_release_restores_only_what_was_active(self):
        item, iam = planned("iam_disable_keys", "bob"), FakeIam()
        self.assertEqual(self.call(item, iam)["status"], "done")
        self.call(item, iam)
        self.assertEqual(iam.status, {"KEY1": "Inactive", "KEY2": "Inactive"})
        self.assertEqual(self.call(item, iam, operation="release")["status"], "done")
        self.assertEqual(iam.status, {"KEY1": "Active", "KEY2": "Inactive"})

    def test_unplanned_targets_and_unknown_incidents_are_refused(self):
        self.assertEqual(self.call(planned("iam_disable_keys", "alice"), FakeIam())["status"], "skipped")
        self.assertEqual(self.call(None, FakeIam())["status"], "skipped")

    def test_protected_principals_are_skipped(self):
        self.assertEqual(self.call(planned("iam_disable_keys", "breakglass"), FakeIam(),
                                   target="breakglass")["status"], "skipped")
        for role in ("deploy", "ira-dev-incident", "AWSReservedSSO_Admin"):
            result = self.call(planned("iam_quarantine_role", role), FakeIam(), "iam_quarantine_role", role)
            self.assertEqual(result["status"], "skipped", role)

    def test_nothing_is_contained_without_a_recorded_approval(self):
        for status in ("open", "awaiting_approval", "rejected", "expired"):
            iam = FakeIam()
            item = {**planned("iam_disable_keys", "bob"), "status": status}
            self.assertEqual(self.call(item, iam)["status"], "skipped", status)
            self.assertEqual(iam.status["KEY1"], "Active")

    def test_second_isolation_keeps_the_original_groups(self):
        class Ec2:
            groups = [{"GroupId": "sg-quarantine"}]

            def describe_instances(self, **_):
                return {"Reservations": [{"Instances": [{"VpcId": "v", "NetworkInterfaces": [
                    {"NetworkInterfaceId": "eni-1", "Groups": self.groups}]}]}]}

            def describe_security_groups(self, **_):
                return {"SecurityGroups": [{"GroupId": "sg-quarantine"}]}

        item = planned("ec2_isolate", "i-1")
        with mock.patch.dict(os.environ, {"FAMILY": "ec2"}):
            result = self.call(item, Ec2(), "ec2_isolate", "i-1")
        self.assertEqual(result["status"], "done")
        self.assertNotIn("previous#ec2_isolate#i-1", item)

    def test_a_function_runs_only_its_own_family(self):
        result = self.call(planned("ec2_isolate", "i-1"), FakeIam(), "ec2_isolate", "i-1")
        self.assertEqual(result["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
