#!/usr/bin/env python3
"""Tests for iam_analyzer.py. Run: python3 -m unittest -v"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from iam_analyzer import (
    action_matches,
    analyze_file,
    analyze_policy,
    grants,
    main,
    render_json,
)

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(actions, resources="*", **extra):
    stmt = {"Effect": "Allow", "Action": actions, "Resource": resources}
    stmt.update(extra)
    return stmt


def check_ids(findings):
    return {f.check_id for f in findings}


class TestWildcardAdmin(unittest.TestCase):
    def test_star_star_is_critical_admin(self):
        findings = analyze_policy(policy(allow("*:*", "*")))
        self.assertIn("WILDCARD_ADMIN", check_ids(findings))
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_service_wildcard_on_all_resources(self):
        findings = analyze_policy(policy(allow("iam:*", "*")))
        self.assertIn("SERVICE_WILDCARD", check_ids(findings))
        svc = [f for f in findings if f.check_id == "SERVICE_WILDCARD"][0]
        self.assertEqual(svc.severity, "HIGH")

    def test_deny_statement_is_not_flagged(self):
        findings = analyze_policy(policy(
            {"Effect": "Deny", "Action": "*", "Resource": "*"}))
        self.assertEqual(findings, [])

    def test_action_matching_wildcards(self):
        self.assertTrue(action_matches("*", "iam:PassRole"))
        self.assertTrue(action_matches("iam:*", "iam:PassRole"))
        self.assertTrue(action_matches("iam:Create*", "iam:CreateUser"))
        self.assertFalse(action_matches("s3:GetObject", "s3:PutObject"))
        self.assertTrue(grants(["ec2:Describe*"], "ec2:DescribeInstances"))


class TestPrivesc(unittest.TestCase):
    def test_passrole_plus_ec2(self):
        findings = analyze_policy(policy(
            allow("iam:PassRole"), allow("ec2:RunInstances")))
        self.assertIn("PRIVESC_PASSROLE_EC2", check_ids(findings))

    def test_passrole_plus_lambda(self):
        findings = analyze_policy(policy(
            allow(["iam:PassRole", "lambda:CreateFunction"])))
        self.assertIn("PRIVESC_PASSROLE_LAMBDA", check_ids(findings))

    def test_create_policy_version_and_attach(self):
        findings = analyze_policy(policy(allow(
            ["iam:CreatePolicyVersion", "iam:AttachUserPolicy"])))
        ids = check_ids(findings)
        self.assertIn("PRIVESC_CREATE_POLICY_VERSION", ids)
        self.assertIn("PRIVESC_ATTACH_USER_POLICY", ids)

    def test_wildcard_iam_expands_to_privesc(self):
        # iam:* must satisfy the individual iam privesc primitives.
        findings = analyze_policy(policy(allow("iam:*", "*")))
        ids = check_ids(findings)
        self.assertIn("PRIVESC_ATTACH_USER_POLICY", ids)
        self.assertIn("PRIVESC_UPDATE_ASSUME_ROLE_POLICY", ids)

    def test_passrole_alone_warns(self):
        findings = analyze_policy(policy(allow("iam:PassRole", "*")))
        self.assertIn("PASSROLE_BROAD", check_ids(findings))


class TestPublicS3AndAssumeRole(unittest.TestCase):
    def test_public_bucket_no_condition(self):
        findings = analyze_policy(policy(allow(
            ["s3:GetObject", "s3:PutObject"],
            "arn:aws:s3:::bucket/*", Principal="*")))
        pub = [f for f in findings if f.check_id == "PUBLIC_S3_BUCKET"]
        self.assertEqual(len(pub), 1)
        self.assertEqual(pub[0].severity, "CRITICAL")  # write is public

    def test_public_principal_with_org_condition_is_low(self):
        findings = analyze_policy(policy(allow(
            "s3:GetObject", "arn:aws:s3:::bucket/*", Principal={"AWS": "*"},
            Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}})))
        ids = check_ids(findings)
        self.assertIn("PUBLIC_PRINCIPAL_WITH_CONDITION", ids)
        self.assertNotIn("PUBLIC_S3_BUCKET", ids)

    def test_assume_role_wildcard_and_trust_takeover(self):
        findings = analyze_policy(policy(
            allow("sts:AssumeRole", "arn:aws:iam::123456789012:role/*"),
            allow("iam:UpdateAssumeRolePolicy",
                  "arn:aws:iam::123456789012:role/*")))
        ids = check_ids(findings)
        self.assertIn("ASSUME_ROLE_WILDCARD", ids)
        self.assertIn("ASSUME_ROLE_TRUST_TAKEOVER", ids)

    def test_assume_role_chain_multiple_roles(self):
        findings = analyze_policy(policy(allow(
            "sts:AssumeRole",
            ["arn:aws:iam::123456789012:role/a",
             "arn:aws:iam::123456789012:role/b"])))
        self.assertIn("ASSUME_ROLE_CHAIN", check_ids(findings))


class TestSamplesAndCli(unittest.TestCase):
    def test_safe_readonly_sample_has_no_findings(self):
        report = analyze_file(SAMPLES / "safe_readonly.json")
        self.assertIsNone(report.error)
        self.assertEqual(report.findings, [])

    def test_each_dangerous_sample_is_flagged(self):
        expected = {
            "admin_wildcard.json": "WILDCARD_ADMIN",
            "privesc_passrole.json": "PRIVESC_PASSROLE_EC2",
            "s3_public_bucket.json": "PUBLIC_S3_BUCKET",
            "assume_role_chain.json": "ASSUME_ROLE_CHAIN",
        }
        for name, check_id in expected.items():
            with self.subTest(sample=name):
                report = analyze_file(SAMPLES / name)
                self.assertIsNone(report.error)
                self.assertIn(check_id, check_ids(report.findings))
                for finding in report.findings:
                    self.assertTrue(finding.explanation)
                    self.assertTrue(finding.fix)

    def test_json_output_is_valid(self):
        reports = [analyze_file(SAMPLES / "admin_wildcard.json")]
        payload = json.loads(render_json(reports))
        self.assertEqual(payload["files"][0]["max_severity"], "CRITICAL")
        self.assertGreater(payload["files"][0]["risk_score"], 0)

    def test_cli_exit_codes(self):
        # Safe policy -> 0, dangerous policy -> 1.
        self.assertEqual(main([str(SAMPLES / "safe_readonly.json")]), 0)
        self.assertEqual(main([str(SAMPLES / "admin_wildcard.json")]), 1)

    def test_cli_subprocess_json(self):
        proc = subprocess.run(
            [sys.executable, str(HERE / "iam_analyzer.py"),
             str(SAMPLES / "s3_public_bucket.json"), "--json"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        ids = {f["check_id"] for f in payload["files"][0]["findings"]}
        self.assertIn("PUBLIC_S3_BUCKET", ids)

    def test_invalid_json_reports_error(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            fh.write("{not json")
            path = fh.name
        report = analyze_file(path)
        self.assertIsNotNone(report.error)
        self.assertEqual(main([path]), 2)


if __name__ == "__main__":
    unittest.main()
