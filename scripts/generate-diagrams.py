#!/usr/bin/env python3
"""Generate architecture/diagrams/*.png (pip install diagrams; needs graphviz `dot`).

Colour convention: blue = consumed from a Landing Zone or the trust federation (read, never recreated),
amber = created by this repository, green = DR or global Region, grey = GCP.
"""
import os

from diagrams import Cluster, Diagram, Edge
from diagrams.aws.analytics import Athena
from diagrams.aws.compute import EC2, Lambda
from diagrams.aws.database import DynamodbTable
from diagrams.aws.integration import SNS, SQS, Eventbridge, StepFunctions
from diagrams.aws.management import Cloudtrail, Cloudwatch
from diagrams.aws.security import Guardduty, IAMRole, SecurityHub
from diagrams.aws.storage import S3
from diagrams.gcp.analytics import PubSub
from diagrams.gcp.operations import Logging
from diagrams.gcp.security import Iam
from diagrams.gcp.storage import GCS
from diagrams.onprem.client import User

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "architecture", "diagrams")
os.makedirs(OUT, exist_ok=True)
LZ = {"bgcolor": "#E8F0FE", "pencolor": "#1A73E8", "style": "rounded", "fontsize": "13"}
NEW = {"bgcolor": "#FFF4E0", "pencolor": "#FF9900", "style": "rounded", "fontsize": "13"}
DR = {"bgcolor": "#EAF7EA", "pencolor": "#2E7D32", "style": "rounded", "fontsize": "13"}
GCP = {"bgcolor": "#F1F3F4", "pencolor": "#5F6368", "style": "rounded", "fontsize": "13"}
G = {"fontsize": "20", "pad": "0.5", "nodesep": "0.7", "ranksep": "1.0"}


def d(name, title, direction="LR"):
    return Diagram(title, filename=os.path.join(OUT, name), show=False, direction=direction, graph_attr=G, outformat="png")


with d("executive-architecture", "Incident response automation"):
    with Cluster("Signals (Landing Zones)", graph_attr=LZ):
        hub = SecurityHub("Security Hub")
        alarms = Cloudwatch("CIS + federation\nalarms")
        audit = Logging("GCP audit events")
    with Cluster("Response: af-south-1", graph_attr=NEW):
        flow = StepFunctions("Incident workflow")
        contain = Lambda("Containment")
        ev = S3("Evidence")
    person = User("Responder")
    with Cluster("Copies", graph_attr=DR):
        rep = S3("Replica\neu-west-1")
        gcs = GCS("Create-only copy\neurope-west1")
    [hub, alarms, audit] >> flow
    flow >> Edge(label="approval") >> person
    person >> Edge(style="dashed", label="decision") >> flow
    flow >> contain
    flow >> ev >> rep >> gcs

with d("landing-zone-integration", "Consumed from the Landing Zones and federation, created here"):
    with Cluster("AWS Landing Zone (consumed)", graph_attr=LZ):
        hub = SecurityHub("Security Hub")
        gd = Guardduty("GuardDuty")
        al = Cloudwatch("Alarm catalogue")
        topic = SNS("Alert topics")
        trail = Cloudtrail("Org trail + bucket")
    with Cluster("Trust federation (consumed)", graph_attr=LZ):
        role = IAMRole("lambda-writer")
        sa = Iam("Service account")
    with Cluster("GCP Landing Zone (consumed)", graph_attr=LZ):
        cat = Logging("Project + alert\ncatalogue")
    with Cluster("Created here", graph_attr=NEW):
        rule = Eventbridge("Rules")
        flow = StepFunctions("Workflow")
        q = Athena("Saved queries")
        ps = PubSub("Sink + Pub/Sub")
        poll = Lambda("Poller")
    gd >> hub >> rule >> flow
    al >> topic >> flow
    trail >> q
    cat >> Edge(style="dashed") >> ps
    ps >> poll >> flow
    role >> poll
    sa >> ps
    flow >> Edge(label="publish") >> topic

with d("security-architecture", "One narrow role per function", direction="TB"):
    person = User("Approver\n(approver policy)")
    with Cluster("Workflow", graph_attr=NEW):
        flow = StepFunctions("State machine")
        inc = Lambda("Incident\nno change rights")
    with Cluster("Containment roles", graph_attr=NEW):
        e = Lambda("ec2\nisolate")
        i = Lambda("iam\nkeys, deny-all")
        s = Lambda("s3\nblock public")
    table = DynamodbTable("Planned targets\nsaved state")
    person >> Edge(label="task token") >> flow
    flow >> inc
    flow >> [e, i, s]
    inc >> table
    [e, i, s] >> table

with d("identity-exchange", "Keyless access from AWS to GCP"):
    with Cluster("AWS", graph_attr=NEW):
        fn = Lambda("Poller / copy")
        role = IAMRole("lambda-writer\n(boundary)")
    with Cluster("GCP", graph_attr=GCP):
        pool = Iam("Workload identity\npool")
        sa = Iam("Service account")
        ps = PubSub("subscriber:\none subscription")
        gcs = GCS("objectCreator:\none bucket")
    fn >> role >> Edge(label="signed STS request") >> pool >> Edge(label="short-lived token") >> sa
    sa >> ps
    sa >> gcs

with d("dr-resilience", "What survives an outage"):
    with Cluster("af-south-1: detection and response", graph_attr=NEW):
        flow = StepFunctions("Workflow")
        table = DynamodbTable("Incidents (PITR)")
        ev = S3("Evidence\nObject Lock")
        dlq = SQS("Signal DLQ")
    with Cluster("eu-west-1", graph_attr=DR):
        rep = S3("Replica")
        cp = Lambda("Copy job")
    with Cluster("europe-west1", graph_attr=GCP):
        gcs = GCS("Third copy")
    dlq << flow
    flow >> table
    flow >> ev >> Edge(label="replication") >> rep >> cp >> gcs

with d("incident-workflow", "Incident workflow", direction="TB"):
    triage = Lambda("Triage + dedupe")
    evidence = S3("Collect evidence")
    ask = SNS("Ask a person\n(wait, with timeout)")
    contain = Lambda("Contain")
    close = DynamodbTable("Record + close")
    note = SNS("Notify only")
    fail = SNS("Report failure")
    triage >> evidence >> Edge(label="actions planned") >> ask >> Edge(label="approve") >> contain >> close
    evidence >> Edge(label="no action") >> note >> close
    ask >> Edge(label="reject / expire") >> close
    evidence >> Edge(label="any error", style="dashed") >> fail

with d("regional-placement", "Where things run"):
    with Cluster("af-south-1", graph_attr=NEW):
        a1 = Eventbridge("Rules")
        a2 = StepFunctions("Workflows + functions")
        a3 = S3("Evidence")
    with Cluster("eu-west-1", graph_attr=DR):
        b1 = S3("Replica")
        b2 = Lambda("Evidence copy")
    with Cluster("us-east-1 (Landing Zone global)", graph_attr=DR):
        c1 = SNS("Security topic")
        c2 = Athena("Athena on\nCloudTrail bucket")
    with Cluster("GCP africa-south1 / europe-west1", graph_attr=GCP):
        d1 = PubSub("Audit events")
        d2 = GCS("Evidence copy (europe-west1)")
    c1 >> a2
    d1 >> a2
    a1 >> a2 >> a3 >> b1 >> b2 >> d2

with d("data-protection", "Evidence protection"):
    fn = Lambda("Incident function\nput only")
    with Cluster("S3, af-south-1", graph_attr=NEW):
        ev = S3("Versioned, Object Lock,\nTLS only, no public access")
    with Cluster("eu-west-1", graph_attr=DR):
        rep = S3("Replica, locked")
    with Cluster("europe-west1", graph_attr=GCP):
        gcs = GCS("Versioned, soft delete,\ncreate-only writer")
    analyst = User("Analyst\nread only")
    fn >> ev >> rep >> gcs
    analyst >> Edge(label="read") >> ev
