"""Incident workflow tasks: triage, evidence, approval request, notification and closure.

One function, one operation per call ("op"), called only by the Step Functions state machine.
"""
import hashlib
import json
import logging
import os
import re
from datetime import datetime, timezone

import boto3

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

GCP_METHODS = (
    ("sa-key-created", re.compile(r"CreateServiceAccountKey$"), "HIGH"),
    ("kms-key-destroy", re.compile(r"DestroyCryptoKeyVersion$"), "HIGH"),
    ("firewall-change", re.compile(r"compute\.firewalls\.(insert|patch|update|delete)$"), "MEDIUM"),
    ("impersonation-denied", re.compile(r"Generate(AccessToken|IdToken)$|Sign(Blob|Jwt)$"), "HIGH"),
)
PUBLIC_S3_TYPES = re.compile(r"Bucket(PublicAccessGranted|AnonymousAccessGranted)")
PUBLIC_S3_CONTROLS = {"S3.2", "S3.3", "S3.8"}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def incident_id(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]


def _is_guardduty(finding):
    return finding.get("ProductName") == "GuardDuty" or "/aws/guardduty" in finding.get("ProductArn", "")


def plan_actions(finding, account_id, region):
    """Containment proposals for one Security Hub finding. Returns (actions, notes)."""
    actions, notes = [], []
    if finding.get("AwsAccountId") != account_id:
        return [], ["finding belongs to another account: investigate there"]
    control = finding.get("Compliance", {}).get("SecurityControlId", "")
    public_s3 = bool(PUBLIC_S3_TYPES.search(" ".join(finding.get("Types", [])))) or (
        control in PUBLIC_S3_CONTROLS and finding.get("Compliance", {}).get("Status") == "FAILED")

    for res in finding.get("Resources", []):
        kind, rid = res.get("Type"), res.get("Id", "")
        if kind == "AwsEc2Instance" and _is_guardduty(finding):
            if res.get("Region", finding.get("Region")) != region:
                notes.append("instance is outside the primary Region: isolate by hand")
                continue
            actions.append({"action": "ec2_isolate", "target": rid.rsplit("/", 1)[-1]})
        elif kind == "AwsIamAccessKey" and _is_guardduty(finding):
            key = res.get("Details", {}).get("AwsIamAccessKey", {})
            principal = key.get("PrincipalType", "")
            issuer = key.get("SessionContext", {}).get("SessionIssuer", {}).get("UserName")
            name = issuer or key.get("PrincipalName", "")
            if principal == "Root":
                notes.append("root credentials: follow the root compromise steps in the runbook")
            elif principal == "IAMUser" and name:
                actions.append({"action": "iam_disable_keys", "target": name})
            elif principal == "AssumedRole" and name:
                actions.append({"action": "iam_quarantine_role", "target": name})
        elif kind == "AwsS3Bucket" and public_s3:
            actions.append({"action": "s3_block_public_access", "target": rid.split(":::", 1)[-1]})

    unique = {(a["action"], a["target"]): a for a in actions}
    return list(unique.values()), notes


def normalise(signal, account_id, region):
    """Turn any of the three signal types into one incident shape."""
    source = signal.get("source", "")
    if source == "aws.securityhub":
        finding = signal["detail"]["findings"][0]
        actions, notes = plan_actions(finding, account_id, region)
        force = signal.get("requested_at", "")
        return {
            "incident_id": incident_id("securityhub", finding["Id"], force),
            "source": "securityhub",
            "severity": finding.get("Severity", {}).get("Label", "MEDIUM"),
            "title": finding.get("Title", "Security Hub finding")[:200],
            "finding_id": finding["Id"],
            "product_arn": finding.get("ProductArn", ""),
            "lookup": [r.get("Id", "").rsplit("/", 1)[-1].rsplit(":", 1)[-1] for r in finding.get("Resources", [])][:3],
            "actions": actions,
            "notes": notes,
        }
    if source == "lz.alarm":
        alarm = signal["alarm"]
        return {
            "incident_id": incident_id("alarm", alarm["name"], alarm.get("time", "")),
            "source": "landing-zone-alarm",
            "severity": "CRITICAL" if alarm["key"] == "root-login" else "HIGH",
            "title": f"Landing Zone alarm: {alarm['key']}",
            "finding_id": "",
            "product_arn": "",
            "lookup": [],
            "actions": [],
            "notes": [alarm.get("reason", "")[:500]],
        }
    if source == "gcp.audit":
        event = signal["event"]
        method = event.get("method", "")
        key, severity = "unclassified", "MEDIUM"
        for name, pattern, level in GCP_METHODS:
            if pattern.search(method):
                key, severity = name, level
                break
        return {
            "incident_id": incident_id("gcp", event.get("insert_id", ""), event.get("time", "")),
            "source": "gcp-audit",
            "severity": severity,
            "title": f"GCP audit event: {key}",
            "finding_id": "",
            "product_arn": "",
            "lookup": [],
            "actions": [],
            "notes": [f"method={method} resource={event.get('resource', '')} caller={event.get('caller', '')}"[:500]],
        }
    raise ValueError(f"unknown signal source: {source!r}")


def table():
    return boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def put_evidence(incident, stage, body):
    """Evidence objects are written once and never overwritten: the key carries the write time."""
    key = f"incidents/{incident}/{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}-{stage}.json"
    boto3.client("s3").put_object(
        Bucket=os.environ["EVIDENCE_BUCKET"], Key=key,
        Body=json.dumps(body, default=str).encode(), ContentType="application/json")
    return key


def publish(subject, message):
    topic = os.environ["TOPIC_ARN"]
    boto3.client("sns", region_name=topic.split(":")[3]).publish(
        TopicArn=topic, Subject=re.sub(r"[^\x20-\x7e]", " ", subject)[:99], Message=message)


def summary(item):
    lines = [f"Incident  : {item['incident_id']}", f"Severity  : {item['severity']}", f"Source    : {item['source']}",
             f"Title     : {item['title']}"]
    lines += [f"Proposed  : {a['action']} -> {a['target']}" for a in item["actions"]]
    lines += [f"Note      : {n}" for n in item["notes"] if n]
    return "\n".join(lines)


def op_triage(event):
    item = normalise(event["signal"], os.environ["ACCOUNT_ID"], os.environ["AWS_REGION"])
    table_ = table()
    try:
        table_.put_item(
            Item={**{k: item[k] for k in ("incident_id", "source", "severity", "title", "finding_id")},
                  "status": "open", "created_at": now(), "execution": event["execution"],
                  "actions": json.dumps(item["actions"])},
            ConditionExpression="attribute_not_exists(incident_id) OR execution = :e",
            ExpressionAttributeValues={":e": event["execution"]})
    except table_.meta.client.exceptions.ConditionalCheckFailedException:
        return {**item, "duplicate": True}

    functions = json.loads(os.environ["CONTAINMENT_FUNCTIONS"])
    for action in item["actions"]:
        action["function"] = functions[action["action"].split("_", 1)[0]]
    automatic = set(json.loads(os.environ["AUTO_ACTIONS"]))
    item["duplicate"] = False
    item["needs_approval"] = any(a["action"] not in automatic for a in item["actions"])
    item["has_actions"] = bool(item["actions"])
    return item


def related_events(names):
    """Recent management events for the affected resources, from the Region and from us-east-1 (global services)."""
    events = []
    for region in {os.environ["AWS_REGION"], "us-east-1"}:
        trail = boto3.client("cloudtrail", region_name=region)
        for name in [n for n in names if n]:
            try:
                found = trail.lookup_events(
                    LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": name}], MaxResults=25)
                events += [json.loads(e["CloudTrailEvent"]) for e in found.get("Events", [])]
            except Exception as exc:  # evidence gathering must not block the response
                events.append({"lookup_error": type(exc).__name__, "region": region, "resource": name})
    return events


def op_evidence(event):
    item = event["incident"]
    body = {"collected_at": now(), "signal": event["signal"], "incident": item,
            "cloudtrail": related_events(item.get("lookup", []))}
    return {"key": put_evidence(item["incident_id"], "evidence", body)}


def op_notify(event):
    item = event["incident"]
    publish(f"[{item['severity']}] {item['title']}", summary(item))
    return {"notified": True}


def op_request_approval(event):
    item = event["incident"]
    table().update_item(
        Key={"incident_id": item["incident_id"]},
        UpdateExpression="SET task_token = :t, #s = :s",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":t": event["task_token"], ":s": "awaiting_approval"})
    publish(
        f"[APPROVAL NEEDED][{item['severity']}] {item['title']}",
        summary(item)
        + f"\n\nApprove : scripts/decide.sh <env> {item['incident_id']} approve"
        + f"\nReject  : scripts/decide.sh <env> {item['incident_id']} reject"
        + f"\n\nNothing changes until someone decides. The request expires after {os.environ['APPROVAL_TIMEOUT']} seconds.")
    return {}


def op_authorise(event):
    """Called by the workflow after approval (or for automatic actions). Containment refuses to run without it."""
    table().update_item(
        Key={"incident_id": event["incident"]["incident_id"]},
        UpdateExpression="SET #s = :s REMOVE task_token",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":s": "containing"})
    return {}


def final_status(outcome, results):
    if outcome != "contain":
        return outcome
    states = {r.get("status") for r in results}
    if states <= {"done"}:
        return "contained"
    return "partially_contained" if "done" in states else "not_contained"


def op_close(event):
    item = event["incident"]
    results = event.get("results") or []
    status = final_status(event["outcome"], results)
    approval = event.get("approval") or {}
    put_evidence(item["incident_id"], "closure",
                 {"closed_at": now(), "status": status, "approval": approval, "results": results})
    table().update_item(
        Key={"incident_id": item["incident_id"]},
        UpdateExpression="SET #s = :s, closed_at = :c, approver = :a REMOVE task_token",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":s": status, ":c": now(), ":a": approval.get("approver", "none")})
    if item.get("finding_id") and item.get("product_arn"):
        boto3.client("securityhub").batch_update_findings(
            FindingIdentifiers=[{"Id": item["finding_id"], "ProductArn": item["product_arn"]}],
            Workflow={"Status": "NOTIFIED"},
            Note={"Text": f"Incident {item['incident_id']}: {status}", "UpdatedBy": "incident-response-automation"})
    if status not in ("triaged",):
        lines = [f"{r.get('action')} -> {r.get('target')}: {r.get('status')} {r.get('detail', '')}" for r in results]
        publish(f"[{status.upper()}] {item['title']}", summary(item) + "\n\n" + "\n".join(lines))
    return {"status": status}


OPS = {"triage": op_triage, "evidence": op_evidence, "notify": op_notify,
       "request_approval": op_request_approval,
       "authorise": op_authorise, "close": op_close}


def handler(event, context):
    LOG.info(json.dumps({"op": event["op"], "incident": event.get("incident", {}).get("incident_id")}))
    return OPS[event["op"]](event)
