"""Static posture checks for the repository (no cloud access, no Terraform needed)."""
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {"__pycache__", ".git", "tests", ".terraform", "build"}
FORBIDDEN_TOOL = "open" + "tofu"
FORBIDDEN_CLI = "to" + "fu"
AUTHOR = """---

## 👤 Author

**Emmanuel Mulenga** — Multi-Cloud Engineer
- 🌐 [![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/emmanuel-mulenga)
- 💻 [![GitHub Profile](https://img.shields.io/badge/GitHub-e--mulenga-181717?style=flat&logo=github)](https://github.com/e-mulenga)

---
"""
AWS_ENC = "Dev/Test use AWS-managed keys, Prod uses CMK where governance requires, following the LZ key_strategy."
GCP_ENC = "dev and test use Google-managed keys; prod requires customer-managed keys (CMEK)"
DOCS = [
    "BUSINESS-CASE", "DECISIONS", "ISSUES-RESOLVED", "project-overview", "WHEN-TO-DEPLOY", "detection-and-response-design", "threat-model",
    "finops-and-kms", "testing-strategy", "roadmap", "regional-availability", "landing-zone-integration",
    "iam-trust-policies", "audit-and-monitoring", "enterprise-upgrade-path", "well-architected-mapping",
]
DIAGRAMS = [
    "executive-architecture", "landing-zone-integration", "security-architecture", "identity-exchange",
    "dr-resilience", "incident-workflow", "regional-placement", "data-protection",
]
# Resources the Landing Zones or the trust federation own: this repository must never create them
FOREIGN_OWNED = [
    "aws_vpc", "aws_subnet", "aws_internet_gateway", "aws_nat_gateway", "aws_route_table", "aws_db_subnet_group",
    "aws_kms_key", "aws_route53_zone", "aws_cloudtrail", "aws_config_configuration_recorder", "aws_guardduty_detector",
    "aws_iam_openid_connect_provider",
    "aws_securityhub_account", "aws_securityhub_finding_aggregator", "aws_macie2_account", "aws_accessanalyzer_analyzer",
    "aws_sns_topic", "google_project", "google_compute_network",
    "google_kms_crypto_key", "google_service_account", "google_iam_workload_identity_pool",
    "google_iam_workload_identity_pool_provider", "google_service_account_key", "aws_iam_access_key",
]
ALARMS = ["aws_cloudwatch_metric_alarm", "aws_cloudwatch_composite_alarm", "aws_cloudwatch_log_metric_filter",
          "google_monitoring_alert_policy", "google_logging_metric"]


def text_files():
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & SKIP_DIRS):
            if p.suffix in {".tf", ".md", ".sh", ".py", ".yml", ".yaml", ".example", ".json", ".txt"} or p.name in {".gitignore"}:
                yield p


def tf_files():
    return [p for p in ROOT.rglob("*.tf") if ".terraform" not in p.parts]


def read(p):
    return pathlib.Path(p).read_text(encoding="utf-8")


class Terraform(unittest.TestCase):
    def assert_not_declared(self, kinds):
        for p in tf_files():
            for kind in kinds:
                self.assertIsNone(re.search(r'^resource\s+"' + kind + r'"', read(p), re.M), f"{kind} in {p}")

    def test_provider_file_and_pins(self):
        t = read(ROOT / "provider.tf")
        for needle in ('version = ">= 6.27.0, < 7.0"', 'version = ">= 6.40, < 8.0"', 'required_version = ">= 1.10.0"', 'backend "s3" {}'):
            self.assertIn(needle, t)
        for name in ("versions.tf", "backend.tf"):
            self.assertEqual(list(ROOT.rglob(name)), [])

    def test_only_the_approved_tool_and_no_real_identifiers(self):
        pattern = re.compile(r"\b\d{12}\b")
        banned = ("citric-plexus", "mulengae-terraform", "ssoins-", "emulenga.com", "mulenga-emmanuel", "764849147936", "325634874941")
        for p in text_files():
            t = read(p)
            low = t.lower()
            self.assertNotIn(FORBIDDEN_TOOL, low, p)
            self.assertIsNone(re.search(r"\b" + FORBIDDEN_CLI + r"\b", low), p)
            self.assertIsNone(pattern.search(t), f"12-digit number in {p}")
            for b in banned:
                self.assertNotIn(b, t, f"{b} in {p}")

    def test_nothing_owned_elsewhere_is_created(self):
        self.assert_not_declared(FOREIGN_OWNED)

    def test_no_alarms_are_created_here(self):
        self.assert_not_declared(ALARMS)
        self.assertIn("alarm_catalogue", read(ROOT / "landing_zone.tf"))

    def test_off_cloud_writer_can_only_create(self):
        t = read(ROOT / "modules/gcp_evidence/main.tf")
        self.assertEqual(re.findall(r'role\s+=\s+"(roles/[^"]+)"', t), ["roles/storage.objectCreator"])
        self.assertIn('public_access_prevention    = "enforced"', t)
        for action in ("s3:PutObject", "s3:DeleteObject", "s3:*"):
            self.assertNotIn(action, t)

    def test_containment_needs_a_person_by_default(self):
        v = read(ROOT / "variables.tf")
        block = v[v.index('variable "auto_contain_actions"'):][:300]
        self.assertRegex(block, r"default\s+= \[\]")
        for e in ("dev", "test", "prod"):
            self.assertRegex(read(ROOT / f"environments/{e}/terraform.tfvars.example"), r"auto_contain_actions\s+= \[\]")

    def test_role_containment_cannot_grant_permissions(self):
        t = read(ROOT / "modules/containment/main.tf")
        for action in ("iam:PutRolePolicy", "iam:CreatePolicy", "iam:*", "iam:PassRole"):
            self.assertNotIn(action, t)
        self.assertIn('variable = "iam:PolicyARN"', t)

    def test_only_approved_regions(self):
        regions = re.compile(r"\b(?:us|eu|ap|af|sa|me|ca)-[a-z]+-\d\b|\b(?:africa|europe|us|asia)-[a-z]+\d\b")
        allowed = {"af-south-1", "eu-west-1", "africa-south1", "europe-west1", "us-east-1"}  # us-east-1: Landing Zone global resources
        for p in text_files():
            if p.suffix in {".tf", ".example"} or p.name == "tf.sh":
                for r in regions.findall(read(p)):
                    self.assertIn(r, allowed, f"{r} in {p}")

    def test_contract_versions(self):
        v = read(ROOT / "variables.tf")
        for name, value in (("expected_landing_zone_contract_version", "3"), ("expected_gcp_landing_zone_schema_version", "1"),
                            ("expected_trust_contract_version", "1")):
            block = v[v.index(f'variable "{name}"'):][:300]
            self.assertIn(f'= "{value}"', block)

    def test_scanner_skips_carry_reasons(self):
        for p in tf_files():
            for line in read(p).splitlines():
                if "#checkov:skip" in line or "#tfsec:ignore" in line:
                    self.assertRegex(line, r"(skip=[A-Z0-9_]+:\S.{10,}|tfsec:ignore:\S+\s+\S.{10,})", f"{p}: {line}")

    def test_workflow_definition_is_complete(self):
        for path in ("modules/incident_workflow/incident.asl.json.tftpl", "modules/gcp_signals/collect.asl.json.tftpl"):
            self.check_machine(json.loads(read(ROOT / path).replace("${approval_timeout}", "300")))

    def check_machine(self, asl):
        states = asl["States"]
        targets = [asl["StartAt"]]
        for s in states.values():
            targets += [s.get("Next"), s.get("Default")]
            targets += [c["Next"] for c in s.get("Choices", [])] + [c["Next"] for c in s.get("Catch", [])]
        self.assertEqual({t for t in targets if t} - set(states), set())
        self.assertEqual(set(states) - set(targets), set(), "unreachable states")


class Repository(unittest.TestCase):
    def test_environment_files(self):
        for e in ("dev", "test", "prod"):
            self.assertTrue((ROOT / f"environments/{e}/terraform.tfvars.example").exists())
            self.assertTrue((ROOT / f"environments/{e}/backend.hcl.example").exists())
        self.assertTrue((ROOT / "environments/common.tfvars.example").exists())
        self.assertFalse((ROOT / "publish_repo.sh").exists())
        gi = read(ROOT / ".gitignore")
        for needle in ("*.tfstate", "backend.hcl", "terraform.tfvars", "common.tfvars", "build/"):
            self.assertIn(needle, gi)

    def test_readme(self):
        r = read(ROOT / "README.md")
        self.assertIn(AWS_ENC, r)
        self.assertIn(GCP_ENC, r)
        self.assertTrue(r.rstrip().endswith(AUTHOR.rstrip()), "README must end with the author section")
        self.assertLess(r.index("## 📄 Licence"), r.index("## 👤 Author"))
        for section in ("Architecture overview", "Purpose", "Prerequisites", "Dependencies", "Deployment", "Instructions",
                        "Landing Zone dependencies", "Shared resources consumed", "Security controls", "Cost considerations",
                        "When to deploy", "Recovery objectives"):
            self.assertIn(section, r, section)
        self.assertIn("docs/WHEN-TO-DEPLOY.md", r)

    def test_required_docs_and_diagrams(self):
        for d in DOCS:
            self.assertTrue((ROOT / "docs" / f"{d}.md").exists(), d)
        for g in DIAGRAMS:
            f = ROOT / "architecture/diagrams" / f"{g}.png"
            self.assertTrue(f.exists() and f.stat().st_size > 5000, g)
        self.assertEqual(len(list((ROOT / "architecture/diagrams").glob("*.png"))), 8)
        for f in ("LICENSE", "SECURITY.md"):
            self.assertTrue((ROOT / f).exists())

    def test_costs_are_documented(self):
        for f in ("README.md", "docs/finops-and-kms.md", "docs/WHEN-TO-DEPLOY.md"):
            self.assertIn("USD", read(ROOT / f), f)

    def test_markdown_links_resolve(self):
        link = re.compile(r"!?\[[^\]]*\]\(([^)#]+)(?:#[^)]*)?\)")
        for p in [ROOT / "README.md"] + sorted((ROOT / "docs").glob("*.md")):
            for target in link.findall(read(p)):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                self.assertTrue((p.parent / target).resolve().exists(), f"{p}: {target}")
        self.assertGreaterEqual(len(re.findall(r"!\[[^\]]*\]\(architecture/diagrams/", read(ROOT / "README.md"))), 5)

    def test_workflows_do_not_use_stale_actions(self):
        for p in (ROOT / ".github/workflows").glob("*.yml"):
            t = read(p)
            self.assertNotIn("checkout@v4", t)
            self.assertIn("permissions:", t)


if __name__ == "__main__":
    unittest.main()
