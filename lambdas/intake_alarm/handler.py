"""Starts incident workflows from Landing Zone alarm notifications and from the Security Hub custom action."""
import hashlib
import json
import logging
import os

import boto3

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)


def alarm_signal(message, watched):
    """The signal for a watched alarm entering ALARM, otherwise None."""
    try:
        body = json.loads(message)
        name = body["AlarmName"]
    except (ValueError, KeyError, TypeError):
        return None
    if name not in watched or body.get("NewStateValue") != "ALARM":
        return None
    return {"source": "lz.alarm", "alarm": {"name": name, "key": watched[name],
                                            "time": body.get("StateChangeTime", ""),
                                            "reason": body.get("NewStateReason", "")[:500]}}


def signals(event, watched):
    for record in event.get("Records", []):
        signal = alarm_signal(record.get("Sns", {}).get("Message", ""), watched)
        if signal:
            yield signal
    if event.get("detail-type") == "Security Hub Findings - Custom Action":
        for finding in event["detail"].get("findings", []):
            yield {"source": "aws.securityhub", "requested_at": event.get("time", ""),
                   "detail": {"findings": [finding]}}


def handler(event, context):
    watched = json.loads(os.environ["WATCHED_ALARMS"])
    client = boto3.client("stepfunctions")
    started = 0
    for signal in signals(event, watched):
        body = json.dumps(signal)
        try:
            client.start_execution(stateMachineArn=os.environ["STATE_MACHINE_ARN"],
                                   name=hashlib.sha256(body.encode()).hexdigest()[:40], input=body)
            started += 1
        except client.exceptions.ExecutionAlreadyExists:
            LOG.info("signal already being handled")
    return {"started": started}
