import importlib.util
import json
import os
import pathlib
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("evidence_copy", ROOT / "lambdas/evidence_copy/handler.py")
copy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(copy)

GOOD = {
    "type": "external_account",
    "token_url": "https://sts.googleapis.com/v1/token",
    "service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x:generateAccessToken",
}


def response(status, location=None):
    return mock.Mock(status_code=status, headers={"Location": location})


class Config(unittest.TestCase):
    def test_keyless_configuration_is_accepted(self):
        self.assertEqual(copy.validate_config(json.dumps(GOOD))["type"], "external_account")

    def test_keys_and_foreign_endpoints_are_refused(self):
        for bad in ({"type": "service_account"}, {"private_key": "x"}, {"token_url": "https://example.com"},
                    {"service_account_impersonation_url": "https://example.com"}):
            with self.assertRaises(ValueError):
                copy.validate_config(json.dumps({**GOOD, **bad}))


class Copy(unittest.TestCase):
    def item(self, size=3, age_minutes=0):
        return {"Key": "a/b.txt", "ETag": '"abc"', "Size": size, "LastModified": datetime.now(timezone.utc) - timedelta(minutes=age_minutes)}

    def test_existing_object_is_not_downloaded(self):
        s3, session = mock.Mock(), mock.Mock()
        session.post.return_value = response(412)
        self.assertEqual(copy.copy_object(s3, session, "src", "dst", self.item(), 10), "present")
        s3.download_fileobj.assert_not_called()
        self.assertEqual(session.post.call_args.kwargs["params"]["ifGenerationMatch"], "0")
        self.assertEqual(session.post.call_args.kwargs["params"]["name"], "s3/a/b.txt/abc")

    def test_new_object_is_uploaded(self):
        s3, session = mock.Mock(), mock.Mock()
        session.post.return_value = response(200, "https://upload.example")
        self.assertEqual(copy.copy_object(s3, session, "src", "dst", self.item(), 10), "copied")
        session.put.assert_called_once()

    def test_oversized_object_fails_loudly(self):
        with self.assertRaises(ValueError):
            copy.copy_object(mock.Mock(), mock.Mock(), "src", "dst", self.item(size=11), 10)

    @mock.patch.dict(os.environ, {"SOURCE_BUCKET": "src", "TARGET_BUCKET": "dst", "MAX_OBJECT_BYTES": "10", "LOOKBACK_MINUTES": "180"})
    def test_incremental_run_skips_old_objects_and_full_run_does_not(self):
        s3 = mock.Mock()
        s3.get_paginator.return_value.paginate.return_value = [{"Contents": [self.item(), self.item(age_minutes=600)]}]
        session = mock.Mock()
        session.post.return_value = response(412)
        context = mock.Mock()
        context.get_remaining_time_in_millis.return_value = 900_000
        with mock.patch("boto3.client", return_value=s3), mock.patch.object(copy, "gcp_session", return_value=session):
            self.assertEqual(copy.handler({"full": False}, context)["present"], 1)
            self.assertEqual(copy.handler({"full": True}, context)["present"], 2)


if __name__ == "__main__":
    unittest.main()
