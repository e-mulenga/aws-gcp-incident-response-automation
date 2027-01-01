"""Reversible containment actions and their release.

The same code runs as three functions (ec2, iam, s3), each with its own narrow role. A call is honoured only
for an action that triage planned, and containment only while the workflow has the incident in "containing". State from before the action is saved once, so
release restores it.
"""
import json
import logging
import os
from datetime import datetime, timezone

import boto3

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

DENY_ALL = "arn:aws:iam::aws:policy/AWSDenyAll"


class Skip(Exception):
    """The action must not run against this target."""


def table():
    return boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def listed(name):
    return json.loads(os.environ.get(name, "[]"))


def state_key(action, target):
    return f"previous#{action}#{target}"


def load(incident, action, target):
    item = table().get_item(Key={"incident_id": incident}, ConsistentRead=True).get("Item")
    if not item:
        raise Skip("unknown incident")
    if not any(a["action"] == action and a["target"] == target for a in json.loads(item.get("actions", "[]"))):
        raise Skip("action was not planned for this incident")
    return item


def save_previous(incident, action, target, value):
    """First write wins: running an action twice must not record the contained state as the original one."""
    table().update_item(
        Key={"incident_id": incident},
        UpdateExpression="SET #k = if_not_exists(#k, :v)",
        ExpressionAttributeNames={"#k": state_key(action, target)},
        ExpressionAttributeValues={":v": json.dumps(value)})


def quarantine_group(ec2, vpc_id):
    name = f"{os.environ['NAME_PREFIX']}-quarantine"
    found = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": [name]}])["SecurityGroups"]
    if found:
        group = found[0]
    else:
        group_id = ec2.create_security_group(
            GroupName=name, Description="Incident quarantine: no inbound and no outbound rules", VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": [{"Key": "Purpose", "Value": "ir-quarantine"}]}])["GroupId"]
        group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    if group.get("IpPermissionsEgress"):
        ec2.revoke_security_group_egress(GroupId=group["GroupId"], IpPermissions=group["IpPermissionsEgress"])
    if group.get("IpPermissions"):
        raise RuntimeError("quarantine group has inbound rules: remove them before isolating")
    return group["GroupId"]


def ec2_isolate(incident, target, previous=None):
    ec2 = boto3.client("ec2")
    if previous is not None:
        for eni, groups in previous.items():
            ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, Groups=groups)
        return f"restored security groups on {len(previous)} interface(s)"

    instance = ec2.describe_instances(InstanceIds=[target])["Reservations"][0]["Instances"][0]
    if any(t["Key"] == "IncidentResponse" and t["Value"] == "exempt" for t in instance.get("Tags", [])):
        raise Skip("instance is tagged IncidentResponse=exempt")
    snapshots = []
    for mapping in instance.get("BlockDeviceMappings", []):
        if "Ebs" in mapping:
            snapshots.append(ec2.create_snapshot(
                VolumeId=mapping["Ebs"]["VolumeId"], Description=f"Evidence for incident {incident}",
                TagSpecifications=[{"ResourceType": "snapshot",
                                    "Tags": [{"Key": "Incident", "Value": incident}]}])["SnapshotId"])
    group = quarantine_group(ec2, instance["VpcId"])
    enis = {n["NetworkInterfaceId"]: [g["GroupId"] for g in n["Groups"]] for n in instance["NetworkInterfaces"]}
    enis = {eni: groups for eni, groups in enis.items() if groups != [group]}
    if not enis:
        return "already isolated by an earlier incident: release it there"
    save_previous(incident, "ec2_isolate", target, enis)
    for eni in enis:
        ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, Groups=[group])
    ec2.create_tags(Resources=[target], Tags=[{"Key": "Incident", "Value": incident}])
    return f"isolated, snapshots: {', '.join(snapshots) or 'none'}"


def iam_disable_keys(incident, target, previous=None):
    iam = boto3.client("iam")
    if target in listed("PROTECTED_USERS"):
        raise Skip("protected user")
    if previous is not None:
        for key_id in previous:
            iam.update_access_key(UserName=target, AccessKeyId=key_id, Status="Active")
        return f"reactivated {len(previous)} key(s)"
    active = [k["AccessKeyId"] for k in iam.list_access_keys(UserName=target)["AccessKeyMetadata"]
              if k["Status"] == "Active"]
    if not active:
        return "no active access keys"
    save_previous(incident, "iam_disable_keys", target, active)
    for key_id in active:
        iam.update_access_key(UserName=target, AccessKeyId=key_id, Status="Inactive")
    return f"deactivated {len(active)} key(s)"


def iam_quarantine_role(incident, target, previous=None):
    iam = boto3.client("iam")
    if target in listed("PROTECTED_ROLES") or target.startswith(("AWSServiceRole", "AWSReservedSSO", os.environ["NAME_PREFIX"])):
        raise Skip("protected role")
    if previous is not None:
        if previous["attached_before"]:
            return "AWSDenyAll was attached before the incident and stays"
        iam.detach_role_policy(RoleName=target, PolicyArn=DENY_ALL)
        return "AWSDenyAll detached"
    attached = iam.list_attached_role_policies(RoleName=target)["AttachedPolicies"]
    save_previous(incident, "iam_quarantine_role", target,
                  {"attached_before": any(p["PolicyArn"] == DENY_ALL for p in attached)})
    iam.attach_role_policy(RoleName=target, PolicyArn=DENY_ALL)
    return "AWSDenyAll attached"


def s3_block_public_access(incident, target, previous=None):
    s3 = boto3.client("s3")
    if target in listed("PROTECTED_BUCKETS"):
        raise Skip("protected bucket")
    if previous is not None:
        if previous:
            s3.put_public_access_block(Bucket=target, PublicAccessBlockConfiguration=previous)
        else:
            s3.delete_public_access_block(Bucket=target)
        return "previous public access settings restored"
    try:
        current = s3.get_public_access_block(Bucket=target)["PublicAccessBlockConfiguration"]
    except s3.exceptions.ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        current = {}
    save_previous(incident, "s3_block_public_access", target, current)
    s3.put_public_access_block(Bucket=target, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    return "public access blocked"


ACTIONS = {f.__name__: f for f in (ec2_isolate, iam_disable_keys, iam_quarantine_role, s3_block_public_access)}


def handler(event, context):
    operation = event.get("operation", "contain")
    incident, action, target = event["incident_id"], event["action"], event["target"]
    result = {"operation": operation, "action": action, "target": target,
              "at": datetime.now(timezone.utc).isoformat()}
    try:
        if operation not in ("contain", "release"):
            raise Skip("unknown operation")
        if action.split("_", 1)[0] != os.environ["FAMILY"]:
            raise Skip("action does not belong to this function")
        item = load(incident, action, target)
        if operation == "contain" and item.get("status") != "containing":
            raise Skip("containment has not been approved for this incident")
        previous = None
        if operation == "release":
            saved = item.get(state_key(action, target))
            if saved is None:
                raise Skip("nothing was recorded for this action")
            previous = json.loads(saved)
        result.update(
            status="done", 
            detail=ACTIONS[action](incident, target, previous)
        )
    except Skip as reason:
        result.update(
            status="skipped", 
            detail=str(reason)
        )
    except Exception as exc:  # reported to the workflow so the other actions still run
        LOG.exception("containment failed")
        result.update(status="failed", detail=type(exc).__name__)
    LOG.info(json.dumps(result))
    return result
