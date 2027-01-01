"""Copies incident evidence from the replica bucket (eu-west-1) to a Cloud Storage bucket (europe-west1).

Credentials come from Workload Identity Federation: the Lambda role of the trust federation is exchanged
for a short-lived token of one service account. On Cloud Storage that account can only create objects, so AWS
credentials cannot read, overwrite or delete the off-site copy.
"""
import json
import logging
import os
import tempfile
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import boto3

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

UPLOAD_URL = "https://storage.googleapis.com/upload/storage/v1/b/{bucket}/o"


def validate_config(raw):
    """Refuse anything that is not a keyless external_account configuration for Google STS."""
    cfg = json.loads(raw)
    if cfg.get("type") != "external_account":
        raise ValueError("credential configuration must have type external_account")
    if any(k in cfg for k in ("private_key", "private_key_id", "client_secret", "refresh_token")):
        raise ValueError("credential configuration must not contain a secret")
    if cfg.get("token_url") != "https://sts.googleapis.com/v1/token":
        raise ValueError("token_url must be the Google STS endpoint")
    if not cfg.get("service_account_impersonation_url", "").startswith("https://iamcredentials.googleapis.com/"):
        raise ValueError("service_account_impersonation_url must be the IAM Credentials API")
    return cfg


def gcp_session():
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    cfg = validate_config(os.environ["GCP_CREDENTIAL_CONFIG"])
    creds, _ = google.auth.load_credentials_from_dict(cfg, scopes=["https://www.googleapis.com/auth/cloud-platform"])
    return AuthorizedSession(creds)


def object_name(key, etag):
    """One immutable object per version of the content."""
    return f"s3/{key}/{etag.strip(chr(34))}"


def start_upload(session, bucket, name, size):
    """Open a resumable upload. ifGenerationMatch=0 is checked here, so an existing object costs no transfer."""
    response = session.post(
        UPLOAD_URL.format(bucket=quote(bucket, safe="")),
        params={"uploadType": "resumable", "name": name, "ifGenerationMatch": "0"},
        headers={"X-Upload-Content-Length": str(size)},
        timeout=30,
    )
    if response.status_code == 412:
        return None
    response.raise_for_status()
    return response.headers["Location"]


def copy_object(s3, session, source, target, item, max_bytes):
    if item["Size"] > max_bytes:
        raise ValueError("object is larger than MAX_OBJECT_BYTES")
    upload_url = start_upload(session, target, object_name(item["Key"], item["ETag"]), item["Size"])
    if upload_url is None:
        return "present"
    with tempfile.TemporaryFile() as handle:
        s3.download_fileobj(source, item["Key"], handle)
        handle.seek(0)
        session.put(upload_url, data=handle if item["Size"] else b"", timeout=600).raise_for_status()
    return "copied"


def handler(event, context):
    source, target = os.environ["SOURCE_BUCKET"], os.environ["TARGET_BUCKET"]
    max_bytes = int(os.environ["MAX_OBJECT_BYTES"])
    full = bool(event.get("full"))
    since = datetime.now(timezone.utc) - timedelta(minutes=int(os.environ["LOOKBACK_MINUTES"]))

    s3, session = boto3.client("s3"), gcp_session()
    result = {"copied": 0, "present": 0, "failed": 0, "full": full}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=source):
        for item in page.get("Contents", []):
            if not full and item["LastModified"] < since:
                continue
            if context.get_remaining_time_in_millis() < 60_000:
                raise RuntimeError(f"out of time, run again: {json.dumps(result)}")
            try:
                result[copy_object(s3, session, source, target, item, max_bytes)] += 1
            except Exception as exc:  # one bad object must not stop the rest
                result["failed"] += 1
                LOG.error("copy failed for one object: %s", type(exc).__name__)
    LOG.info(json.dumps(result))
    if result["failed"]:
        raise RuntimeError(f"off-site copy incomplete: {json.dumps(result)}")
    return result
