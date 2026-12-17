#!/usr/bin/env python3
"""
iam_analyzer.py - Offline AWS IAM policy analyzer.

Analyzes IAM identity policies, resource policies (for example S3 bucket
policies) and trust-style statements from local JSON files. It performs no
network calls and needs no AWS credentials: every check is static analysis
of the policy document you give it.

Detects:
  1. Wildcard admin (``*:*`` / ``*`` on ``*``, and ``service:*`` on ``*``).
  2. Known privilege-escalation paths, including iam:PassRole combined with
     a service that can run code or launch compute, policy-version and
     policy-attachment abuse, credential creation for other users, and
     sts:AssumeRole chains / trust-policy rewriting.
  3. Public S3 bucket policies (Principal ``*`` with no restricting
     Condition).
  4. A dangerous-combinations report: every finding carries a severity, an
     explanation of the attack, and a concrete fix.

Usage:
    python3 iam_analyzer.py samples/*.json
    python3 iam_analyzer.py samples/*.json --json
    python3 iam_analyzer.py policy.json --min-severity HIGH

Exit codes:
    0  no HIGH or CRITICAL finding
    1  at least one HIGH or CRITICAL finding
    2  a file could not be read or parsed

Author: Priyanshu Kumar Thakur
License: MIT
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

__version__ = "1.0.0"
__author__ = "Priyanshu Kumar Thakur"

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Services where full control is effectively account takeover or data loss.
SENSITIVE_SERVICES = {
    "iam", "sts", "organizations", "account", "kms", "secretsmanager",
    "ssm", "ec2", "lambda", "s3", "rds", "dynamodb", "cloudformation",
    "ecs", "eks", "glue", "sagemaker",
}


@dataclass
class Finding:
    """One dangerous pattern found in a policy."""

    check_id: str
    severity: str
    title: str
    explanation: str
    fix: str
    evidence: str = ""


@dataclass
class FileReport:
    """Analysis result for one policy file."""

    file: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def max_severity(self) -> str | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for finding in self.findings:
            out[finding.severity] = out.get(finding.severity, 0) + 1
        return out


# --------------------------------------------------------------------------
# Policy normalisation helpers
# --------------------------------------------------------------------------

def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def extract_statements(policy: Any) -> list[dict[str, Any]]:
    """Return the Statement list from common policy JSON shapes.

    Accepts a plain policy document, a single statement, a bare list of
    statements, or wrappers such as ``{"PolicyDocument": {...}}`` and
    ``{"Policy": {"Document": {...}}}`` as returned by some AWS APIs.
    """
    if isinstance(policy, list):
        return [s for s in policy if isinstance(s, dict)]
    if not isinstance(policy, dict):
        raise ValueError("policy JSON must be an object or a list of statements")
    for key in ("PolicyDocument", "Document", "policy", "Policy"):
        inner = policy.get(key)
        if isinstance(inner, (dict, list)):
            try:
                return extract_statements(inner)
            except ValueError:
                pass
    statements = policy.get("Statement")
    if statements is None:
        # A single statement object with no wrapper.
        if "Effect" in policy or "Action" in policy or "NotAction" in policy:
            return [policy]
        raise ValueError("no 'Statement' element found in policy JSON")
    return [s for s in _as_list(statements) if isinstance(s, dict)]


def _strings(value: Any) -> list[str]:
    return [str(v) for v in _as_list(value)]


def statement_actions(stmt: dict[str, Any]) -> list[str]:
    return _strings(stmt.get("Action"))


def statement_resources(stmt: dict[str, Any]) -> list[str]:
    # A missing Resource in a resource policy means "this resource".
    return _strings(stmt.get("Resource")) or ["*"]


def is_allow(stmt: dict[str, Any]) -> bool:
    return str(stmt.get("Effect", "Allow")).lower() == "allow"


def action_matches(pattern: str, target: str) -> bool:
    """True if a policy action pattern grants ``target`` (e.g. iam:PassRole).

    Handles ``*``, ``*:*``, ``iam:*`` and prefix wildcards such as
    ``iam:Create*`` case-insensitively, as IAM itself does.
    """
    pattern = pattern.strip().lower()
    target = target.strip().lower()
    if pattern in ("*", "*:*"):
        return True
    return fnmatch.fnmatchcase(target, pattern)


def grants(actions: Iterable[str], target: str) -> bool:
    return any(action_matches(a, target) for a in actions)


def grants_all(actions: list[str], targets: Iterable[str]) -> bool:
    return all(grants(actions, t) for t in targets)


def is_wildcard_resource(resource: str) -> bool:
    return resource.strip() in ("*", "arn:aws:*:*:*:*")


def has_wildcard_resource(resources: Iterable[str]) -> bool:
    return any(r.strip() == "*" for r in resources)


def has_broad_resource(resources: Iterable[str]) -> bool:
    """Wildcard resource, or an ARN whose resource part is a wildcard."""
    for r in resources:
        r = r.strip()
        if r == "*" or r.endswith("/*") and ":role/" in r or r.endswith(":*"):
            return True
        # arn:aws:iam::123456789012:role/* , arn:aws:s3:::* and similar.
        if "*" in r.split(":")[-1]:
            return True
    return False


# --------------------------------------------------------------------------
# Privilege-escalation catalogue
# --------------------------------------------------------------------------
# Each entry: (check_id, severity, required actions, title, explanation, fix)
# A single required action means that action alone is a known escalation
# primitive when it is not tightly scoped; combinations need every action.

PRIVESC_RULES: list[tuple[str, str, tuple[str, ...], str, str, str]] = [
    (
        "PRIVESC_PASSROLE_EC2", "CRITICAL",
        ("iam:PassRole", "ec2:RunInstances"),
        "iam:PassRole + ec2:RunInstances",
        "The principal can launch an EC2 instance with any IAM role attached "
        "(PassRole) and then read that role's temporary credentials from the "
        "instance metadata service, inheriting the role's full permissions.",
        "Scope iam:PassRole to specific role ARNs with an iam:PassedToService "
        "condition (ec2.amazonaws.com), and restrict ec2:RunInstances to "
        "approved AMIs, subnets and instance profiles.",
    ),
    (
        "PRIVESC_PASSROLE_LAMBDA", "CRITICAL",
        ("iam:PassRole", "lambda:CreateFunction"),
        "iam:PassRole + lambda:CreateFunction",
        "The principal can create a Lambda function running under any IAM "
        "role (PassRole) with attacker-chosen code, then invoke it to act "
        "with that role's permissions.",
        "Scope iam:PassRole to specific role ARNs with iam:PassedToService="
        "lambda.amazonaws.com, and restrict lambda:CreateFunction to "
        "approved function names and code sources.",
    ),
    (
        "PRIVESC_PASSROLE_CLOUDFORMATION", "CRITICAL",
        ("iam:PassRole", "cloudformation:CreateStack"),
        "iam:PassRole + cloudformation:CreateStack",
        "The principal can create a CloudFormation stack that runs under a "
        "passed, more privileged role and provisions arbitrary resources "
        "with that role's permissions.",
        "Scope iam:PassRole to specific role ARNs with iam:PassedToService="
        "cloudformation.amazonaws.com, and limit stack creation to reviewed "
        "templates.",
    ),
    (
        "PRIVESC_PASSROLE_ECS", "HIGH",
        ("iam:PassRole", "ecs:RunTask"),
        "iam:PassRole + ecs:RunTask",
        "The principal can run an ECS task under a passed task role and use "
        "the task credentials exposed to the container to act as that role.",
        "Scope iam:PassRole to specific task-role ARNs with "
        "iam:PassedToService=ecs-tasks.amazonaws.com, and restrict "
        "ecs:RunTask to approved clusters and task definitions.",
    ),
    (
        "PRIVESC_PASSROLE_GLUE", "HIGH",
        ("iam:PassRole", "glue:CreateDevEndpoint"),
        "iam:PassRole + glue:CreateDevEndpoint",
        "A Glue dev endpoint runs under a passed role; the principal can "
        "connect to it and use that role's credentials.",
        "Scope iam:PassRole to specific role ARNs with iam:PassedToService="
        "glue.amazonaws.com, or remove glue:CreateDevEndpoint if unused.",
    ),
    (
        "PRIVESC_PASSROLE_SAGEMAKER", "HIGH",
        ("iam:PassRole", "sagemaker:CreateNotebookInstance"),
        "iam:PassRole + sagemaker:CreateNotebookInstance",
        "A SageMaker notebook instance runs under a passed execution role; "
        "code run in the notebook inherits that role's permissions.",
        "Scope iam:PassRole to specific role ARNs with iam:PassedToService="
        "sagemaker.amazonaws.com, and restrict notebook creation.",
    ),
    (
        "PRIVESC_CREATE_POLICY_VERSION", "CRITICAL",
        ("iam:CreatePolicyVersion",),
        "iam:CreatePolicyVersion",
        "The principal can create a new version of a customer managed policy "
        "attached to themselves (or others) and set it as default, rewriting "
        "their own permissions to administrator.",
        "Remove iam:CreatePolicyVersion from non-admin principals, or scope "
        "it to policies they cannot attach to themselves and require change "
        "approval.",
    ),
    (
        "PRIVESC_SET_DEFAULT_POLICY_VERSION", "HIGH",
        ("iam:SetDefaultPolicyVersion",),
        "iam:SetDefaultPolicyVersion",
        "The principal can roll a managed policy back to an older, possibly "
        "more permissive version, regaining permissions that were removed.",
        "Remove iam:SetDefaultPolicyVersion from non-admin principals or "
        "scope it to specific policy ARNs.",
    ),
    (
        "PRIVESC_ATTACH_USER_POLICY", "CRITICAL",
        ("iam:AttachUserPolicy",),
        "iam:AttachUserPolicy",
        "The principal can attach any managed policy, including "
        "AdministratorAccess, directly to their own IAM user.",
        "Remove iam:AttachUserPolicy, or constrain it with an "
        "iam:PolicyARN condition to an allow-list of safe policies and a "
        "specific user resource.",
    ),
    (
        "PRIVESC_ATTACH_ROLE_POLICY", "CRITICAL",
        ("iam:AttachRolePolicy",),
        "iam:AttachRolePolicy",
        "The principal can attach any managed policy, including "
        "AdministratorAccess, to a role they can assume or that a service "
        "runs under.",
        "Remove iam:AttachRolePolicy, or constrain it with an iam:PolicyARN "
        "condition and specific role resources.",
    ),
    (
        "PRIVESC_ATTACH_GROUP_POLICY", "HIGH",
        ("iam:AttachGroupPolicy",),
        "iam:AttachGroupPolicy",
        "The principal can attach any managed policy, including "
        "AdministratorAccess, to a group they belong to.",
        "Remove iam:AttachGroupPolicy, or constrain it with an iam:PolicyARN "
        "condition and specific group resources.",
    ),
    (
        "PRIVESC_PUT_USER_POLICY", "CRITICAL",
        ("iam:PutUserPolicy",),
        "iam:PutUserPolicy",
        "The principal can write an inline policy granting any permissions "
        "directly onto their own IAM user.",
        "Remove iam:PutUserPolicy from non-admin principals; inline policies "
        "should only be written by an identity-admin role.",
    ),
    (
        "PRIVESC_PUT_ROLE_POLICY", "CRITICAL",
        ("iam:PutRolePolicy",),
        "iam:PutRolePolicy",
        "The principal can write an inline policy granting any permissions "
        "onto a role they can assume or that a service runs under.",
        "Remove iam:PutRolePolicy from non-admin principals or scope it to "
        "specific roles with a permissions boundary.",
    ),
    (
        "PRIVESC_PUT_GROUP_POLICY", "HIGH",
        ("iam:PutGroupPolicy",),
        "iam:PutGroupPolicy",
        "The principal can write an inline policy granting any permissions "
        "onto a group they belong to.",
        "Remove iam:PutGroupPolicy from non-admin principals.",
    ),
    (
        "PRIVESC_CREATE_ACCESS_KEY", "HIGH",
        ("iam:CreateAccessKey",),
        "iam:CreateAccessKey",
        "The principal can mint access keys for other IAM users (if the "
        "resource is not limited to themselves) and sign in as those users.",
        "Scope iam:CreateAccessKey to the caller's own user ARN "
        "(arn:aws:iam::ACCOUNT:user/${aws:username}) or remove it.",
    ),
    (
        "PRIVESC_CREATE_LOGIN_PROFILE", "HIGH",
        ("iam:CreateLoginProfile",),
        "iam:CreateLoginProfile",
        "The principal can set a console password for another IAM user who "
        "has none and sign in to the console as that user.",
        "Remove iam:CreateLoginProfile / iam:UpdateLoginProfile from "
        "non-admin principals.",
    ),
    (
        "PRIVESC_UPDATE_LOGIN_PROFILE", "HIGH",
        ("iam:UpdateLoginProfile",),
        "iam:UpdateLoginProfile",
        "The principal can reset another IAM user's console password and "
        "sign in as that user.",
        "Scope iam:UpdateLoginProfile to the caller's own user ARN or "
        "remove it.",
    ),
    (
        "PRIVESC_UPDATE_ASSUME_ROLE_POLICY", "CRITICAL",
        ("iam:UpdateAssumeRolePolicy",),
        "iam:UpdateAssumeRolePolicy",
        "The principal can rewrite a role's trust policy to trust themselves, "
        "then sts:AssumeRole into that role and inherit its permissions. "
        "This is the classic trust-policy takeover.",
        "Remove iam:UpdateAssumeRolePolicy from non-admin principals; trust "
        "policies should only change through reviewed infrastructure code.",
    ),
    (
        "PRIVESC_ADD_USER_TO_GROUP", "HIGH",
        ("iam:AddUserToGroup",),
        "iam:AddUserToGroup",
        "The principal can add themselves to a more privileged IAM group and "
        "inherit that group's policies.",
        "Remove iam:AddUserToGroup, or scope it to specific low-privilege "
        "groups and the caller's own user.",
    ),
    (
        "PRIVESC_LAMBDA_UPDATE_CODE", "HIGH",
        ("lambda:UpdateFunctionCode",),
        "lambda:UpdateFunctionCode",
        "The principal can replace the code of an existing Lambda function; "
        "when it next runs, the new code executes under the function's "
        "(often privileged) execution role.",
        "Scope lambda:UpdateFunctionCode to specific function ARNs the "
        "principal owns, and keep execution roles least-privilege.",
    ),
    (
        "PRIVESC_CREATE_USER_ATTACH", "CRITICAL",
        ("iam:CreateUser", "iam:AttachUserPolicy"),
        "iam:CreateUser + iam:AttachUserPolicy",
        "The principal can create a brand-new IAM user and attach "
        "AdministratorAccess to it, creating a persistent admin identity "
        "outside normal provisioning.",
        "Remove user creation and policy attachment from non-admin "
        "principals; provision identities through reviewed automation.",
    ),
]


# --------------------------------------------------------------------------
# Individual checks
# --------------------------------------------------------------------------

def check_wildcards(statements: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for idx, stmt in enumerate(statements):
        if not is_allow(stmt):
            continue
        actions = statement_actions(stmt)
        resources = statement_resources(stmt)
        broad = has_wildcard_resource(resources)
        for action in actions:
            a = action.strip().lower()
            if a in ("*", "*:*"):
                findings.append(Finding(
                    check_id="WILDCARD_ADMIN" if broad else "WILDCARD_ACTION",
                    severity="CRITICAL" if broad else "HIGH",
                    title=f"Wildcard admin action '{action}'"
                          + (" on all resources" if broad else ""),
                    explanation=(
                        "Action '*' grants every AWS API action. Combined with "
                        "Resource '*' this is full administrator access: the "
                        "principal can read, modify and delete anything in "
                        "the account, create new identities, and disable "
                        "logging."
                        if broad else
                        "Action '*' grants every AWS API action on the listed "
                        "resources, far beyond least privilege."
                    ),
                    fix="Replace '*' with the specific actions the workload "
                        "needs and scope Resource to exact ARNs. Use an IAM "
                        "permissions boundary as a guardrail.",
                    evidence=f"Statement[{idx}] Action={action} Resource={resources}",
                ))
            elif a.endswith(":*"):
                service = a.split(":", 1)[0]
                severity = "HIGH" if (broad and service in SENSITIVE_SERVICES) else (
                    "MEDIUM" if broad else "LOW")
                findings.append(Finding(
                    check_id="SERVICE_WILDCARD",
                    severity=severity,
                    title=f"Full service wildcard '{action}'"
                          + (" on all resources" if broad else ""),
                    explanation=(
                        f"'{action}' grants every {service} action, including "
                        "destructive and privilege-changing ones, "
                        + ("on every resource in the account." if broad
                           else "on the listed resources.")
                        + (" This service can be used to escalate privileges "
                           "or destroy data." if service in SENSITIVE_SERVICES else "")
                    ),
                    fix=f"Enumerate only the {service} actions actually used "
                        "and scope Resource to exact ARNs.",
                    evidence=f"Statement[{idx}] Action={action} Resource={resources}",
                ))
        if stmt.get("NotAction") and broad:
            findings.append(Finding(
                check_id="NOTACTION_WILDCARD",
                severity="HIGH",
                title="Allow with NotAction on all resources",
                explanation="Allow + NotAction grants everything except the "
                            "listed actions, which silently includes future "
                            "AWS actions and is almost always broader than "
                            "intended.",
                fix="Rewrite as an explicit Allow list of required actions.",
                evidence=f"Statement[{idx}] NotAction={stmt.get('NotAction')}",
            ))
    return findings


def check_privesc(statements: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    allow_stmts = [s for s in statements if is_allow(s)]
    all_actions: list[str] = []
    for stmt in allow_stmts:
        all_actions.extend(statement_actions(stmt))
    if not all_actions:
        return findings

    # A full wildcard already implies every combo; report the root cause
    # once instead of flooding the report with every derived path.
    if any(a.strip().lower() in ("*", "*:*") for a in all_actions):
        return findings

    all_resources: list[str] = []
    for stmt in allow_stmts:
        all_resources.extend(statement_resources(stmt))
    broad = has_broad_resource(all_resources)

    for check_id, severity, required, title, explanation, fix in PRIVESC_RULES:
        if grants_all(all_actions, required):
            # Single-action primitives are only escalations when they are
            # not tightly scoped to one resource; keep severity but note it.
            note = ""
            if len(required) == 1 and not broad:
                note = (" Resource scope looks narrow in this policy; verify "
                        "the listed ARN is not the caller's own identity or a "
                        "role they can assume.")
            findings.append(Finding(
                check_id=check_id,
                severity=severity,
                title=f"Privilege escalation: {title}",
                explanation=explanation + note,
                fix=fix,
                evidence=f"Granted actions include {', '.join(required)}"
                         + (" on broad/wildcard resources" if broad else ""),
            ))

    # iam:PassRole on its own is dangerous even before a compute action is
    # spotted: any one service permission added later completes the path.
    if grants(all_actions, "iam:PassRole") and not any(
        f.check_id.startswith("PRIVESC_PASSROLE") for f in findings
    ):
        findings.append(Finding(
            check_id="PASSROLE_BROAD",
            severity="HIGH" if broad else "MEDIUM",
            title="iam:PassRole granted"
                  + (" on broad/wildcard resources" if broad else ""),
            explanation="iam:PassRole lets the principal hand an IAM role to "
                        "an AWS service. On wildcard resources it can pass "
                        "the most privileged role in the account; combined "
                        "with any compute-creating permission (EC2, Lambda, "
                        "ECS, Glue, CloudFormation) it becomes full "
                        "privilege escalation.",
            fix="Scope iam:PassRole to exact role ARNs and add an "
                "iam:PassedToService condition naming the one service that "
                "may receive the role.",
            evidence=f"iam:PassRole granted; resources={all_resources}",
        ))
    return findings


def _principal_is_public(stmt: dict[str, Any]) -> bool:
    principal = stmt.get("Principal")
    if principal is None:
        return False
    if isinstance(principal, str):
        return principal.strip() == "*"
    if isinstance(principal, dict):
        for value in principal.values():
            if any(str(v).strip() == "*" for v in _as_list(value)):
                return True
    return False


# Condition keys that genuinely restrict a public principal.
RESTRICTING_CONDITION_KEYS = {
    "aws:principalorgid", "aws:principalorgpaths", "aws:sourcearn",
    "aws:sourceaccount", "aws:principalarn", "aws:principalaccount",
    "aws:sourcevpc", "aws:sourcevpce", "aws:principaltype",
}


def _has_restricting_condition(stmt: dict[str, Any]) -> bool:
    condition = stmt.get("Condition")
    if not isinstance(condition, dict):
        return False
    for operator_block in condition.values():
        if isinstance(operator_block, dict):
            for key in operator_block:
                if key.strip().lower() in RESTRICTING_CONDITION_KEYS:
                    return True
    return False


def check_public_s3(statements: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for idx, stmt in enumerate(statements):
        if not is_allow(stmt) or not _principal_is_public(stmt):
            continue
        actions = statement_actions(stmt)
        resources = statement_resources(stmt)
        is_s3 = any(a.lower().startswith("s3:") or a.strip() in ("*", "*:*")
                    for a in actions) or any("arn:aws:s3" in r for r in resources)
        if _has_restricting_condition(stmt):
            findings.append(Finding(
                check_id="PUBLIC_PRINCIPAL_WITH_CONDITION",
                severity="LOW",
                title="Principal '*' with a restricting Condition",
                explanation="The policy names Principal '*' but a Condition "
                            "(for example aws:PrincipalOrgID or "
                            "aws:SourceArn) appears to restrict who can use "
                            "it. Verify the condition values are correct; a "
                            "typo here silently makes the resource public.",
                fix="Prefer naming the exact principal ARNs instead of '*' "
                    "plus a condition, and test with IAM Access Analyzer.",
                evidence=f"Statement[{idx}] Action={actions} Resource={resources}",
            ))
            continue
        write = any(
            grants(actions, a)
            for a in ("s3:PutObject", "s3:DeleteObject", "s3:PutBucketPolicy")
        )
        findings.append(Finding(
            check_id="PUBLIC_S3_BUCKET" if is_s3 else "PUBLIC_PRINCIPAL",
            severity="CRITICAL" if write else "HIGH",
            title=("Public S3 bucket policy (Principal '*', no Condition)"
                   if is_s3 else "Public resource policy (Principal '*', no Condition)"),
            explanation=(
                "Principal '*' with no restricting Condition means anyone on "
                "the internet, with no AWS account at all, can use these "
                "permissions. "
                + ("Write/delete actions are included, so objects can be "
                   "overwritten, deleted or replaced with malicious content."
                   if write else
                   "Objects can be listed and downloaded by anyone, a common "
                   "cause of large-scale data leaks.")
            ),
            fix="Remove Principal '*'; grant access to exact principal ARNs, "
                "or add a restricting Condition such as aws:PrincipalOrgID. "
                "Enable S3 Block Public Access at bucket and account level.",
            evidence=f"Statement[{idx}] Action={actions} Resource={resources}",
        ))
    return findings


def check_assume_role(statements: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    allow_stmts = [s for s in statements if is_allow(s)]
    assume_resources: list[str] = []
    all_actions: list[str] = []
    for stmt in allow_stmts:
        actions = statement_actions(stmt)
        all_actions.extend(actions)
        if grants(actions, "sts:AssumeRole"):
            assume_resources.extend(statement_resources(stmt))
    if not assume_resources:
        return findings
    # Full wildcard admin already reports the root cause; do not flood the
    # report with every derived AssumeRole path it implies.
    if any(a.strip().lower() in ("*", "*:*") for a in all_actions):
        return findings

    broad = [r for r in assume_resources if has_broad_resource([r])]
    distinct_roles = sorted(set(assume_resources))

    if broad:
        findings.append(Finding(
            check_id="ASSUME_ROLE_WILDCARD",
            severity="CRITICAL",
            title="sts:AssumeRole on wildcard/broad role resources",
            explanation="The principal can assume any role matching "
                        f"{broad}, including administrative roles, as long as "
                        "the role's trust policy allows it. Broad AssumeRole "
                        "is a direct privilege-escalation and lateral-"
                        "movement path.",
            fix="Scope sts:AssumeRole to the exact role ARN(s) required and "
                "require MFA / an external ID in the role trust policy.",
            evidence=f"AssumeRole resources={distinct_roles}",
        ))
    elif len(distinct_roles) >= 2:
        findings.append(Finding(
            check_id="ASSUME_ROLE_CHAIN",
            severity="MEDIUM",
            title=f"sts:AssumeRole chain across {len(distinct_roles)} roles",
            explanation="The principal can assume multiple roles "
                        f"({', '.join(distinct_roles)}). Role chaining hides "
                        "the original identity in logs and lets permissions "
                        "accumulate across hops; if any one role can assume "
                        "further roles, the chain can reach far beyond the "
                        "intended privilege.",
            fix="Grant AssumeRole only to the single role actually needed, "
                "avoid role-to-role chaining, and alert on AssumeRole calls "
                "in CloudTrail.",
            evidence=f"AssumeRole resources={distinct_roles}",
        ))

    if grants(all_actions, "sts:AssumeRole") and grants(
        all_actions, "iam:UpdateAssumeRolePolicy"
    ):
        findings.append(Finding(
            check_id="ASSUME_ROLE_TRUST_TAKEOVER",
            severity="CRITICAL",
            title="sts:AssumeRole + iam:UpdateAssumeRolePolicy (trust takeover)",
            explanation="The principal can rewrite a target role's trust "
                        "policy to trust themselves and then immediately "
                        "assume that role, inheriting all of its permissions "
                        "even if it never trusted them before.",
            fix="Remove iam:UpdateAssumeRolePolicy; trust policy changes "
                "belong in reviewed infrastructure code only.",
            evidence="Both sts:AssumeRole and iam:UpdateAssumeRolePolicy granted",
        ))
    return findings


def check_no_condition_sensitive(statements: list[dict[str, Any]]) -> list[Finding]:
    """Flag sensitive identity actions with no MFA / source condition."""
    findings: list[Finding] = []
    for idx, stmt in enumerate(statements):
        if not is_allow(stmt):
            continue
        actions = statement_actions(stmt)
        if any(a.strip().lower() in ("*", "*:*") for a in actions):
            continue  # already reported as wildcard admin
        sensitive = [
            a for a in actions
            if a.strip().lower().startswith(("iam:", "sts:assumerole"))
            and not a.strip().lower().endswith(
                (":get*", ":list*", ":describe*"))
            and a.strip().lower() not in ("iam:getuser", "iam:listroles")
        ]
        if sensitive and not stmt.get("Condition"):
            # Only worth a LOW note; the privesc checks carry the real risk.
            findings.append(Finding(
                check_id="SENSITIVE_NO_CONDITION",
                severity="LOW",
                title="Sensitive IAM/STS actions without any Condition",
                explanation="Identity-changing actions are granted with no "
                            "Condition (no MFA requirement, no source or "
                            "tag restriction), so stolen credentials can use "
                            "them from anywhere.",
                fix="Add conditions such as aws:MultiFactorAuthPresent=true "
                    "and scope resources to exact ARNs.",
                evidence=f"Statement[{idx}] Action={sensitive}",
            ))
            break
    return findings


# --------------------------------------------------------------------------
# Top-level analysis
# --------------------------------------------------------------------------

def analyze_policy(policy: Any) -> list[Finding]:
    """Run every check over a parsed policy document."""
    statements = extract_statements(policy)
    findings: list[Finding] = []
    findings.extend(check_wildcards(statements))
    findings.extend(check_privesc(statements))
    findings.extend(check_public_s3(statements))
    findings.extend(check_assume_role(statements))
    findings.extend(check_no_condition_sensitive(statements))
    # De-duplicate identical checks, keep the highest severity first.
    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.check_id, finding.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    unique.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.check_id))
    return unique


def analyze_file(path: str | Path) -> FileReport:
    report = FileReport(file=str(path))
    try:
        text = Path(path).read_text(encoding="utf-8")
        policy = json.loads(text)
    except (OSError, json.JSONDecodeError) as exc:
        report.error = f"could not parse policy JSON: {exc}"
        return report
    try:
        report.findings = analyze_policy(policy)
    except ValueError as exc:
        report.error = str(exc)
    return report


def risk_score(findings: list[Finding]) -> int:
    """Simple 0-100 score: worst finding dominates, others add a little."""
    if not findings:
        return 0
    if any(f.check_id == "WILDCARD_ADMIN" for f in findings):
        return 100  # full administrator access
    weights = {"CRITICAL": 60, "HIGH": 35, "MEDIUM": 15, "LOW": 5, "INFO": 1}
    score = max(weights[f.severity] for f in findings)
    score += sum(weights[f.severity] // 4 for f in findings[1:])
    return min(score, 100)


# --------------------------------------------------------------------------
# Reporting / CLI
# --------------------------------------------------------------------------

def render_text(reports: list[FileReport], min_severity: str = "INFO") -> str:
    threshold = SEVERITY_ORDER[min_severity]
    lines: list[str] = []
    for report in reports:
        lines.append(f"=== {report.file} ===")
        if report.error:
            lines.append(f"  ERROR: {report.error}")
            lines.append("")
            continue
        shown = [f for f in report.findings
                  if SEVERITY_ORDER[f.severity] >= threshold]
        counts = report.counts()
        summary = ", ".join(
            f"{counts[s]} {s}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            if counts.get(s)
        ) or "no findings"
        lines.append(f"  Risk score: {risk_score(report.findings)}/100  ({summary})")
        if not shown:
            lines.append("  OK: no dangerous patterns at or above "
                         f"{min_severity} severity.")
        for finding in shown:
            lines.append(f"  [{finding.severity}] {finding.check_id}: {finding.title}")
            lines.append(f"      Why: {finding.explanation}")
            lines.append(f"      Fix: {finding.fix}")
            if finding.evidence:
                lines.append(f"      Evidence: {finding.evidence}")
        lines.append("")
    total = sum(len(r.findings) for r in reports)
    lines.append(f"Analyzed {len(reports)} file(s), {total} finding(s) total.")
    return "\n".join(lines)


def render_json(reports: list[FileReport], min_severity: str = "INFO") -> str:
    threshold = SEVERITY_ORDER[min_severity]
    payload = {
        "tool": "iam_analyzer",
        "version": __version__,
        "author": __author__,
        "files": [
            {
                "file": r.file,
                "error": r.error,
                "risk_score": risk_score(r.findings),
                "max_severity": r.max_severity,
                "counts": r.counts(),
                "findings": [
                    asdict(f) for f in r.findings
                    if SEVERITY_ORDER[f.severity] >= threshold
                ],
            }
            for r in reports
        ],
    }
    return json.dumps(payload, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="iam_analyzer.py",
        description="Offline AWS IAM policy analyzer: wildcard admin, "
                    "privilege-escalation paths and public S3 policies.",
    )
    parser.add_argument("policies", nargs="+", metavar="POLICY.json",
                        help="one or more IAM policy JSON files")
    parser.add_argument("--json", action="store_true",
                        help="emit the report as JSON")
    parser.add_argument("--min-severity", default="INFO",
                        choices=list(SEVERITY_ORDER),
                        help="only show findings at or above this severity")
    parser.add_argument("--version", action="version",
                        version=f"iam_analyzer {__version__} by {__author__}")
    args = parser.parse_args(argv)

    reports = [analyze_file(p) for p in args.policies]
    print(render_json(reports, args.min_severity) if args.json
          else render_text(reports, args.min_severity))

    if any(r.error for r in reports):
        return 2
    if any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["HIGH"]
           for r in reports for f in r.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
