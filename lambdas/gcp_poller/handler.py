"""Pulls GCP audit events from one Pub/Sub subscription, using the trust federation identity.

It runs as the shared federation role and needs no AWS permission of its own beyond logs: it returns the events to the poller state machine,
which starts the incident workflows and only then asks for the messages to be acknowledged.
"""
import base64
import json
import logging
import os

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

API = "https://pubsub.googleapis.com/v1/{subscription}:{verb}"
FORBIDDEN_KEYS = ("private_key", "private_key_id", "client_secret", "refresh_token")


def validate_config(raw):
    """Refuse anything that is not a keyless external_account configuration for Google STS."""
    cfg = json.loads(raw)
    if cfg.get("type") != "external_account":
        raise ValueError("credential configuration must have type external_account")
    if any(k in cfg for k in FORBIDDEN_KEYS):
        raise ValueError("credential configuration must not contain a secret")
    if cfg.get("token_url") != "https://sts.googleapis.com/v1/token":
        raise ValueError("token_url must be the Google STS endpoint")
    if not cfg.get("service_account_impersonation_url", "").startswith("https://iamcredentials.googleapis.com/"):
        raise ValueError("service_account_impersonation_url must be the IAM Credentials API")
    return cfg


def session():
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    cfg = validate_config(os.environ["GCP_CREDENTIAL_CONFIG"])
    creds, _ = google.auth.load_credentials_from_dict(cfg, scopes=["https://www.googleapis.com/auth/pubsub"])
    return AuthorizedSession(creds)


def trim(message):
    """Keep the fields triage needs, so the state machine payload stays small."""
    try:
        entry = json.loads(base64.b64decode(message.get("data", "")))
    except ValueError:
        return {"insert_id": message.get("messageId", ""), "method": "", "time": "", "resource": "", "caller": ""}
    payload = entry.get("protoPayload", {})
    return {
        "insert_id": entry.get("insertId", message.get("messageId", "")),
        "time": entry.get("timestamp", ""),
        "method": payload.get("methodName", ""),
        "resource": payload.get("resourceName", "")[:300],
        "caller": payload.get("authenticationInfo", {}).get("principalEmail", "")[:200],
    }


def pull(http, subscription):
    response = http.post(API.format(subscription=subscription, verb="pull"), json={"maxMessages": 20}, timeout=30)
    response.raise_for_status()
    received = response.json().get("receivedMessages", [])
    return {"events": [trim(m["message"]) for m in received], "ack_ids": [m["ackId"] for m in received],
            "count": len(received)}


def ack(http, subscription, ack_ids):
    if ack_ids:
        http.post(API.format(subscription=subscription, verb="acknowledge"), json={"ackIds": ack_ids},
                  timeout=30).raise_for_status()
    return {"acknowledged": len(ack_ids)}


def handler(event, context):
    subscription, http = os.environ["SUBSCRIPTION"], session()
    if event.get("op") == "ack":
        return ack(http, subscription, event.get("ack_ids", []))
    result = pull(http, subscription)
    LOG.info(json.dumps({"pulled": result["count"]}))
    return result
