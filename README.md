# iam_analyzer.py — Offline AWS IAM Policy Analyzer

**Offline AWS IAM policy analysis — privilege-escalation combinations, wildcard admin and public S3 bucket policies flagged before deployment.**

A dependency-free (Python standard library only) static analyzer for AWS IAM
policy JSON. It runs fully offline, needs no AWS credentials, and makes no
network calls: give it policy files, and it reports wildcard admin,
known privilege-escalation paths, public S3 bucket policies, and dangerous
action combinations — each with a severity, an explanation of the attack,
and a concrete fix.

Author: **Priyanshu Kumar Thakur** · License: MIT

## Attack background

### IAM privilege escalation

An IAM principal rarely needs `AdministratorAccess` to become an
administrator. Many single permissions, and many pairs of permissions, are
well-known escalation primitives:

- **Policy rewriting** — `iam:CreatePolicyVersion` (plus setting it as
  default), `iam:AttachUserPolicy` / `AttachRolePolicy` /
  `AttachGroupPolicy`, and `iam:PutUserPolicy` / `PutRolePolicy` /
  `PutGroupPolicy` let a principal grant themselves any permission,
  including attaching `AdministratorAccess` directly.
- **Credential takeover** — `iam:CreateAccessKey`,
  `iam:CreateLoginProfile`, and `iam:UpdateLoginProfile` on other users
  let a principal sign in as a more privileged user.
- **Group and trust abuse** — `iam:AddUserToGroup` inherits a privileged
  group's policies; `iam:UpdateAssumeRolePolicy` rewrites a role's trust
  policy so the attacker can `sts:AssumeRole` into it. Broad
  `sts:AssumeRole` (wildcard role ARNs) and multi-role assume chains are
  direct lateral-movement paths and also hide the original identity in
  logs.

### PassRole abuse

`iam:PassRole` is the permission to hand an IAM role to an AWS service.
On its own it looks harmless; combined with any service that runs
attacker-chosen code or compute, it is full escalation:

- `iam:PassRole` + `ec2:RunInstances` — launch an instance with a
  privileged role attached, then read that role's temporary credentials
  from the instance metadata service.
- `iam:PassRole` + `lambda:CreateFunction` — create a function running
  under a privileged execution role, invoke it, and act as that role.
- The same pattern works with `cloudformation:CreateStack`,
  `ecs:RunTask`, `glue:CreateDevEndpoint`, and
  `sagemaker:CreateNotebookInstance`.

The fix is never "remove PassRole" in the abstract — it is to scope it to
exact role ARNs and add an `iam:PassedToService` condition naming the one
service allowed to receive the role.

### Public S3 buckets

A bucket policy with `"Principal": "*"` and no restricting `Condition`
grants the listed actions to **anyone on the internet, with no AWS account
at all**. Public `s3:GetObject` / `s3:ListBucket` is a classic data-leak
cause; public `s3:PutObject` / `s3:DeleteObject` additionally allows
overwriting or destroying objects. A `Principal: "*"` guarded by a real
condition such as `aws:PrincipalOrgID` or `aws:SourceArn` is different —
the analyzer reports that at LOW severity for manual verification instead
of calling it public. Defense in depth: enable S3 Block Public Access at
bucket and account level.

### Wildcard admin

`"Action": "*:*", "Resource": "*"` is full administrator access. The
quieter variant, `"Action": "iam:*"` (or `ec2:*`, `lambda:*`, …) on `"*"`,
grants every action of a sensitive service — which, for IAM, includes
every escalation primitive above. The analyzer expands wildcards
(`*`, `service:*`, prefix patterns like `iam:Create*`) when checking
escalation combinations, so `iam:*` correctly triggers the individual
IAM privesc findings.

## What it checks

| Area | Examples |
|---|---|
| Wildcard admin | `*:*` / `*` on `*` (CRITICAL), `service:*` on `*`, `Allow` + `NotAction` on `*` |
| Privilege escalation | PassRole + EC2/Lambda/CloudFormation/ECS/Glue/SageMaker, `CreatePolicyVersion`, `Attach*Policy`, `Put*Policy`, `CreateAccessKey`, login-profile abuse, `UpdateAssumeRolePolicy`, `AddUserToGroup`, `lambda:UpdateFunctionCode`, `CreateUser` + `AttachUserPolicy` |
| Public S3 / resource policies | `Principal: "*"` with no restricting Condition (CRITICAL if write actions are public) |
| AssumeRole risk | Wildcard role ARNs, multi-role chains, AssumeRole + trust-policy rewrite |
| Hygiene | Sensitive IAM/STS actions with no Condition (no MFA/source restriction) |

Every finding includes severity (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`),
why it is dangerous, a fix, and the evidence (statement and actions).
Each file also gets a 0–100 risk score. `Deny` statements are not flagged.
Identity policies, resource/bucket policies, a bare statement list, and
`{"PolicyDocument": {...}}` wrappers are all accepted.

## Usage

Requires Python 3.10+. No installation, no dependencies.

```bash
# Analyze one or more policies
python3 iam_analyzer.py samples/*.json

# Machine-readable report (for CI or other tooling)
python3 iam_analyzer.py samples/*.json --json

# Only show serious findings
python3 iam_analyzer.py policy.json --min-severity HIGH
```

Exit codes: `0` = no HIGH/CRITICAL finding, `1` = at least one
HIGH/CRITICAL finding, `2` = a file could not be read or parsed. That
makes it usable as a CI gate over policy files in a repository.

## Samples

| File | What it demonstrates |
|---|---|
| `samples/admin_wildcard.json` | `*:*` on `*` — full admin |
| `samples/privesc_passrole.json` | `iam:PassRole` + EC2 and Lambda escalation |
| `samples/s3_public_bucket.json` | Public bucket policy with public write |
| `samples/assume_role_chain.json` | Multi-role AssumeRole chain + trust rewrite |
| `samples/safe_readonly.json` | Scoped read-only policy — no findings |

## Sample output

Real output from this repository's samples (trimmed):

```text
$ python3 iam_analyzer.py samples/privesc_passrole.json samples/safe_readonly.json
=== samples/privesc_passrole.json ===
  Risk score: 76/100  (2 CRITICAL, 1 LOW)
  [CRITICAL] PRIVESC_PASSROLE_EC2: Privilege escalation: iam:PassRole + ec2:RunInstances
      Why: The principal can launch an EC2 instance with any IAM role attached
      (PassRole) and then read that role's temporary credentials from the
      instance metadata service, inheriting the role's full permissions.
      Fix: Scope iam:PassRole to specific role ARNs with an iam:PassedToService
      condition (ec2.amazonaws.com), and restrict ec2:RunInstances to approved
      AMIs, subnets and instance profiles.
      Evidence: Granted actions include iam:PassRole, ec2:RunInstances on
      broad/wildcard resources
  [CRITICAL] PRIVESC_PASSROLE_LAMBDA: Privilege escalation: iam:PassRole + lambda:CreateFunction
      Why: The principal can create a Lambda function running under any IAM
      role (PassRole) with attacker-chosen code, then invoke it to act with
      that role's permissions.
      Fix: Scope iam:PassRole to specific role ARNs with
      iam:PassedToService=lambda.amazonaws.com, and restrict
      lambda:CreateFunction to approved function names and code sources.
      ...

=== samples/safe_readonly.json ===
  Risk score: 0/100  (no findings)
  OK: no dangerous patterns at or above INFO severity.

Analyzed 2 file(s), 3 finding(s) total.
```

## Tests

```bash
python3 -m unittest -v
```

19 tests cover wildcard admin, service wildcards, Deny handling, wildcard
action matching, the PassRole combinations, policy-version/attachment
escalation, public-bucket detection (with and without a restricting
condition), AssumeRole wildcard/chain/trust-takeover, every bundled
sample, JSON output, CLI exit codes, and invalid-JSON handling.

## Limitations

This is static analysis of the policy document alone. It does not evaluate
permissions boundaries, SCPs, session policies, resource policies on the
target side, or whether a named role actually trusts the principal — a
finding means "this policy grants a known dangerous pattern", and the fix
text says what to scope down. It is a defensive review tool for policies
you own or are authorized to audit.

## Who is this for

Cloud engineers reviewing IAM policies pre-deploy and security auditors who need privesc paths explained, not just listed.

**Keywords:** AWS IAM policy analysis, IAM privilege escalation, PassRole, AssumeRole, wildcard admin, public S3 bucket, cloud security audit.

Built by Priyanshu Kumar Thakur — https://gravion-ux.github.io/portfolio/
