# IaC / Cloud Misconfiguration Scanner

A small Infrastructure-as-Code security scanner I built in Python to
learn how tools like Checkov, tfsec and Prowler actually work — by
writing the checks myself. It statically analyses **local** Terraform
JSON and generic JSON cloud-resource files for the misconfigurations
behind most real cloud breaches, maps every finding to a **CIS AWS
Foundations Benchmark** control, and produces a prioritised report with
evidence and a remediation for each issue.

It ships with two sample sets: a deliberately **misconfigured** one and
a **hardened** one describing the same kinds of resources configured
safely — so you can watch the scanner fire, and watch it stay silent.

> **Scope — read this first:** this is *offline static analysis of local
> files only*. The scanner reads the files you point it at and nothing
> else. It has no network code, no cloud SDK and no credentials, and it
> can never scan a live cloud account. Findings are only as complete as
> the files you feed it.

---

## What it checks

14 checks across storage, network, identity and database resources:

| Check | What it catches | CIS control | Severity |
|-------|-----------------|-------------|----------|
| `S3_PUBLIC_ACCESS` | Bucket ACL `public-read` / `public-read-write`, or a grant to the AllUsers group | 2.1.5 | High |
| `S3_PUBLIC_POLICY` | Bucket policy with `Principal: "*"` and no scoping condition | 2.1.5 | High |
| `S3_ENCRYPTION_DISABLED` | No server-side encryption configuration on a bucket | 2.1.1 | Medium |
| `S3_LOGGING_DISABLED` | No access-logging target bucket configured | 3.6 | Low |
| `SG_WORLD_ALL_PORTS` | Ingress from `0.0.0.0/0` / `::/0` on all ports (protocol `-1` or 0–65535) | 5.2 / 5.3 | Critical |
| `SG_WORLD_ADMIN_PORT` | SSH (22) or RDP (3389) open to `0.0.0.0/0` | 5.2 / 5.3 | High |
| `SG_WORLD_SENSITIVE_PORT` | MySQL, PostgreSQL, MSSQL, Redis, MongoDB, Elasticsearch and similar ports open to `0.0.0.0/0` | 5.2 | High |
| `IAM_WILDCARD_ADMIN` | Policy statement allowing `Action: "*"` on `Resource: "*"` | 1.22 | Critical |
| `IAM_WILDCARD_SERVICE` | Whole-service wildcard (e.g. `s3:*`) on `Resource: "*"` | 1.22 | High |
| `IAM_WILDCARD_RESOURCE` | Any allow statement scoped to `Resource: "*"` | 1.22 | Medium |
| `RDS_PUBLIC` | Database instance with `publicly_accessible = true` | 2.3.3 | High |
| `RDS_UNENCRYPTED` | Database storage encryption not enabled | 2.3.1 | Medium |
| `EBS_UNENCRYPTED` | EBS volume without `encrypted = true` | 2.2.1 | Medium |
| `SNAPSHOT_PUBLIC` | EBS/RDS snapshot shared publicly (`group = "all"` / `public = true`) | 2.3.3 | High |

Control IDs follow the CIS AWS Foundations Benchmark numbering. Every
finding includes the resource, file and line, the evidence that
triggered the check, and a concrete remediation.

## Quick start

No dependencies — Python 3 standard library only.

```bash
# Scan a directory (recursively finds .tf.json and .json files)
python3 iac_scan.py samples/misconfigured

# JSON report, saved to a file
python3 iac_scan.py samples/misconfigured --format json -o report.json

# Scan individual files; fail CI at Medium and above
python3 iac_scan.py main.tf.json extra.json --fail-on Medium
```

Exit code is `1` when any finding is at or above the `--fail-on`
severity (default: High), `0` when the scan is clean at that threshold,
and `2` on a usage/input error — so the scanner drops straight into a
CI pipeline or a pre-commit hook.

## Input formats

Two JSON shapes are understood, so the scanner works with real
Terraform output as well as hand-written resource inventories:

1. **Terraform JSON** (`.tf.json`) — the standard
   `{"resource": {"aws_s3_bucket": {"name": {...attributes...}}}}`
   structure.
2. **Generic JSON** — `{"resources": [{"type": ..., "name": ...,
   "values": {...}}]}` (attributes may also sit under `properties` or
   inline).

Recognised resource types: `aws_s3_bucket`, `aws_security_group`,
`aws_security_group_rule`, `aws_iam_policy` / `aws_iam_role_policy`,
`aws_db_instance`, `aws_ebs_volume`, `aws_ebs_snapshot`,
`aws_db_snapshot`, `aws_snapshot_create_volume_permission`, plus their
generic aliases (`s3_bucket`, `security_group`, `iam_policy`,
`rds_instance`, `snapshot`, …).

## Demo results

Full reports are committed under [`demo/`](demo/).

**Misconfigured sample set** (`samples/misconfigured/` — 2 files,
10 resources): **15 findings — overall risk: Critical**
(2 Critical, 8 High, 4 Medium, 1 Low). Every one of the 14 checks fires:

| Severity | Finding |
|----------|---------|
| Critical | IAM policy grants full admin (`*` on `*`); security group open on **all** ports |
| High | Public S3 bucket (ACL *and* bucket policy); SSH and RDP open to `0.0.0.0/0`; MySQL open to `0.0.0.0/0`; `s3:*` wildcard policy; public RDS instance; publicly shared snapshot |
| Medium | Unencrypted S3 bucket, RDS storage and EBS volume; IAM policy on `Resource: "*"` |
| Low | S3 access logging not enabled |

**Hardened sample set** (`samples/hardened/` — same resource kinds,
configured safely: private bucket with KMS encryption and access
logging, security groups scoped to corporate/app-tier CIDRs with only
HTTPS public, least-privilege IAM, private encrypted database,
encrypted volume, snapshot shared with one named account):
**0 findings.** The test suite asserts this explicitly — a scanner that
flags everything proves nothing.

## How it works

- **Normalisation first.** Both input formats are converted into one
  internal resource model (type, name, attributes, file, line), so each
  check is written once and works on either format.
- **Line references.** Because `json.load` discards positions, the
  loader tracks down each resource's name in the raw file text and
  records its line, so findings point at the resource block that caused
  them.
- **Precedence in security-group checks.** An all-ports rule reports
  once as Critical instead of also re-reporting the admin and database
  ports inside it — findings stay actionable, not noisy.
- **Conditioned policies are not flagged.** A bucket policy that grants
  `Principal: "*"` *with* a scoping `Condition` is treated as scoped,
  matching how the hardened sample's account-restricted policy passes.

## Tests

25 tests: each check fires on its bad fixture, the hardened set stays
completely silent, severity ordering, file/line references, both output
formats, and the CLI exit-code contract.

```bash
python3 -m pytest tests/ -v     # 25 passed
python3 tests/test_iac_scan.py  # same suite, no pytest required
```

## Project layout

```
iac-scanner/
├── iac_scan.py                  # the scanner CLI (stdlib only)
├── samples/
│   ├── misconfigured/           # deliberately insecure fixtures
│   │   ├── main.tf.json         # Terraform JSON: bad bucket, SGs, IAM, RDS, EBS
│   │   └── extra.json           # generic JSON: public snapshot, open RDP rule
│   └── hardened/
│       └── main.tf.json         # the same resources, configured safely
├── tests/
│   └── test_iac_scan.py         # fires-on-bad / silent-on-clean suite
├── demo/
│   ├── scan-misconfigured.md    # real scan of the bad sample set
│   ├── scan-misconfigured.json
│   └── scan-hardened.md         # real scan of the hardened set (0 findings)
└── README.md
```

## Skills demonstrated

Cloud security posture review · Infrastructure as Code (Terraform) ·
CIS AWS Foundations Benchmark controls · IAM least-privilege analysis ·
network security groups · Python (standard library only) · pytest ·
secure-by-default configuration review.

## Limitations & what I learned

- **Static and file-bound.** The scanner sees only what is written in
  the files: it cannot see account-level settings (e.g. S3 Block Public
  Access defaults), resources created outside IaC, or runtime state.
  Pair it with a CSPM/runtime tool for full coverage.
- **HCL (`.tf`) is not parsed** — only Terraform JSON and generic JSON.
  Converting HCL to JSON (`terraform show -json` / `terraform-config-inspect`)
  is the natural next step, along with AWS Config-style rules for
  account-level controls.
- The hardest part was the same as with every scanner: false-positive
  discipline. Scoped-but-public-looking constructs (a conditioned
  bucket policy, HTTPS open to the world on purpose, a snapshot shared
  with one named account) must pass, or nobody trusts the Critical
  findings. The hardened fixture exists to keep that honest.

## Author

Sagar Dahiya — final-year BSc Cyber Security student. Built as a
portfolio project while preparing for SOC / cloud-security roles.
