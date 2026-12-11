#!/usr/bin/env python3
"""
iac_scan.py -- IaC Scan: an offline Infrastructure-as-Code misconfiguration
scanner.

Built as a learning/portfolio project. It statically analyses LOCAL
Terraform JSON (`.tf.json`) and generic JSON cloud-resource descriptions
for the misconfigurations that show up again and again in cloud breaches:

  * S3 buckets that are publicly readable/writable (ACL or bucket policy)
  * S3 buckets without encryption at rest or without access logging
  * Security groups open to 0.0.0.0/0 on admin / database / all ports
  * IAM policies with wildcard actions or wildcard resources
  * RDS databases that are publicly accessible or unencrypted
  * EBS volumes without encryption, and publicly shared snapshots

Every check is mapped to a CIS AWS Foundations Benchmark control and a
severity, and every finding carries the file, an approximate line number,
evidence, and a concrete remediation.

Usage:
    python3 iac_scan.py samples/misconfigured
    python3 iac_scan.py samples/hardened --format json -o report.json
    python3 iac_scan.py file1.tf.json file2.json --fail-on Medium

Only Python's standard library is used, so there is nothing to install.
The scanner is OFFLINE by design: it only reads local files passed on the
command line. It never calls a cloud API, never touches the network, and
can therefore never scan a live account.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

TOOL_NAME = "IaC Scan"
TOOL_VERSION = "1.0"

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

# Ports whose exposure to the internet is treated as sensitive even when
# they are not classic admin ports (databases, caches, search clusters).
SENSITIVE_PORTS = {
    1433: "MSSQL", 1521: "Oracle DB", 3306: "MySQL", 5432: "PostgreSQL",
    5985: "WinRM", 5986: "WinRM (TLS)", 6379: "Redis", 9200: "Elasticsearch",
    9300: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}

WORLD_CIDRS = {"0.0.0.0/0", "::/0"}
PUBLIC_ACLS = {"public-read", "public-read-write"}

# Terraform / generic resource-type aliases -> canonical kinds.
TYPE_ALIASES = {
    "aws_s3_bucket": "s3_bucket", "s3_bucket": "s3_bucket", "s3": "s3_bucket",
    "aws_security_group": "security_group", "security_group": "security_group",
    "aws_security_group_rule": "security_group_rule",
    "security_group_rule": "security_group_rule",
    "aws_iam_policy": "iam_policy", "iam_policy": "iam_policy",
    "aws_iam_role_policy": "iam_policy",
    "aws_db_instance": "db_instance", "rds_instance": "db_instance",
    "db_instance": "db_instance", "database": "db_instance",
    "aws_ebs_volume": "ebs_volume", "ebs_volume": "ebs_volume",
    "volume": "ebs_volume",
    "aws_ebs_snapshot": "snapshot", "aws_db_snapshot": "snapshot",
    "ebs_snapshot": "snapshot", "snapshot": "snapshot",
    "aws_snapshot_create_volume_permission": "snapshot_permission",
    "snapshot_permission": "snapshot_permission",
}


# ---------------------------------------------------------------------------
# Loading: files -> normalised Resource objects
# ---------------------------------------------------------------------------

class Resource:
    def __init__(self, rtype, name, attrs, file, line):
        self.type = rtype            # canonical kind, e.g. "s3_bucket"
        self.raw_type = None         # as written in the source file
        self.name = name
        self.attrs = attrs or {}
        self.file = file             # str path
        self.line = line             # 1-based line of the resource name

    @property
    def ref(self):
        return f"{self.raw_type or self.type}.{self.name}"


def _find_line(text, needle, cursor):
    """Return (line_number, new_cursor) for the next occurrence of needle."""
    idx = text.find(needle, cursor)
    if idx == -1:
        idx = text.find(needle)
    if idx == -1:
        return 1, cursor
    return text.count("\n", 0, idx) + 1, idx + len(needle)


def _iter_tf_json(data, source, text):
    """Yield Resources from a Terraform JSON document."""
    resources = []
    cursor = 0
    blocks = data.get("resource") or {}
    if isinstance(blocks, dict):
        for raw_type, named in blocks.items():
            if not isinstance(named, dict):
                continue
            for name, attrs in named.items():
                line, cursor = _find_line(text, f'"{name}"', cursor)
                r = Resource(TYPE_ALIASES.get(raw_type, raw_type), name,
                             attrs if isinstance(attrs, dict) else {},
                             source, line)
                r.raw_type = raw_type
                resources.append(r)
    return resources


def _iter_generic(data, source, text):
    """Yield Resources from a generic {"resources": [...]} document."""
    resources = []
    cursor = 0
    items = data.get("resources") if isinstance(data, dict) else data
    if not isinstance(items, list):
        return resources
    for item in items:
        if not isinstance(item, dict) or "type" not in item:
            continue
        raw_type = str(item.get("type"))
        name = str(item.get("name") or item.get("id") or "unnamed")
        attrs = {}
        for key in ("values", "properties", "attributes"):
            if isinstance(item.get(key), dict):
                attrs.update(item[key])
        for key, value in item.items():
            if key not in ("type", "name", "id", "values", "properties",
                           "attributes"):
                attrs.setdefault(key, value)
        line, cursor = _find_line(text, f'"{name}"', cursor)
        r = Resource(TYPE_ALIASES.get(raw_type, raw_type), name, attrs,
                     source, line)
        r.raw_type = raw_type
        resources.append(r)
    return resources


def load_resources(path):
    """Load every supported resource from one JSON file."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, (dict, list)):
        return []
    if isinstance(data, dict) and isinstance(data.get("resource"), dict):
        return _iter_tf_json(data, str(path), text)
    return _iter_generic(data, str(path), text)


def collect_files(paths):
    """Expand files/directories into a sorted list of JSON files to scan."""
    files = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            files.extend(sorted(p.rglob("*.tf.json")))
            files.extend(sorted(
                f for f in p.rglob("*.json") if not f.name.endswith(".tf.json")))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"no such file or directory: {raw}")
    return files


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

class Finding:
    def __init__(self, check_id, title, severity, cis, resource, evidence,
                 remediation):
        self.check_id = check_id
        self.title = title
        self.severity = severity
        self.cis = cis
        self.resource = resource.ref
        self.file = resource.file
        self.line = resource.line
        self.evidence = evidence
        self.remediation = remediation

    def sort_key(self):
        return (SEVERITY_ORDER[self.severity], self.file, self.line,
                self.check_id)

    def to_dict(self):
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "cis_control": self.cis,
            "resource": self.resource,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


# ---------------------------------------------------------------------------
# Helpers shared by checks
# ---------------------------------------------------------------------------

def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _parse_policy(raw):
    """Accept a policy as dict or JSON string; return dict or None."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def _truthy(value):
    return value is True or (isinstance(value, str)
                             and value.lower() in ("true", "yes"))


# ---------------------------------------------------------------------------
# Checks -- S3
# ---------------------------------------------------------------------------

def check_s3_public_access(res):
    findings = []
    acl = str(res.attrs.get("acl") or "").lower()
    if acl in PUBLIC_ACLS:
        findings.append(Finding(
            "S3_PUBLIC_ACCESS", "S3 bucket is publicly accessible via ACL",
            "High", "CIS 2.1.5", res,
            f'Bucket ACL is "{acl}", which grants access to everyone '
            "on the internet.",
            "Set the bucket ACL to \"private\", enable S3 Block Public "
            "Access at the account and bucket level, and audit bucket "
            "policies for public grants."))
    for grant in _as_list(res.attrs.get("grants")):
        if isinstance(grant, dict) and "AllUsers" in str(
                grant.get("uri") or grant.get("grantee") or ""):
            findings.append(Finding(
                "S3_PUBLIC_ACCESS",
                "S3 bucket grants access to the public (AllUsers group)",
                "High", "CIS 2.1.5", res,
                "An ACL grant targets the AllUsers group, making objects "
                "accessible to anyone.",
                "Remove the AllUsers grant, set the ACL to \"private\" and "
                "enable S3 Block Public Access."))
    return findings


def check_s3_public_policy(res):
    findings = []
    policy = _parse_policy(res.attrs.get("policy"))
    if not policy:
        return findings
    for stmt in _as_list(policy.get("Statement")):
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "Allow")).lower() != "allow":
            continue
        principal = stmt.get("Principal")
        principals = []
        if principal == "*":
            principals = ["*"]
        elif isinstance(principal, dict):
            for value in principal.values():
                principals.extend(str(v) for v in _as_list(value))
        if "*" not in principals:
            continue
        if "Condition" in stmt:
            continue  # conditioned public grants are scoped; not flagged
        actions = ", ".join(str(a) for a in _as_list(stmt.get("Action")))
        findings.append(Finding(
            "S3_PUBLIC_POLICY",
            "S3 bucket policy grants public access (Principal \"*\")",
            "High", "CIS 2.1.5", res,
            f"Bucket policy allows principal * to perform: {actions}.",
            "Restrict the bucket policy Principal to specific AWS "
            "accounts or IAM principals, and enable S3 Block Public "
            "Access as a guardrail."))
    return findings


def check_s3_encryption(res):
    a = res.attrs
    encrypted = (
        isinstance(a.get("server_side_encryption_configuration"), dict)
        or _truthy(a.get("encryption_enabled"))
        or _truthy(a.get("encrypted"))
        or bool(a.get("sse_algorithm"))
        or isinstance(a.get("server_side_encryption"), dict))
    if encrypted:
        return []
    return [Finding(
        "S3_ENCRYPTION_DISABLED",
        "S3 bucket does not enforce encryption at rest",
        "Medium", "CIS 2.1.1", res,
        "No server-side encryption configuration (SSE-S3 or SSE-KMS) "
        "is defined for the bucket.",
        "Enable default server-side encryption on the bucket "
        "(SSE-S3 at minimum, SSE-KMS for regulated data).")]


def check_s3_logging(res):
    a = res.attrs
    logging_on = (isinstance(a.get("logging"), dict)
                  and bool(a["logging"].get("target_bucket"))
                  or _truthy(a.get("logging_enabled"))
                  or bool(a.get("log_bucket")))
    if logging_on:
        return []
    return [Finding(
        "S3_LOGGING_DISABLED", "S3 bucket access logging is not enabled",
        "Low", "CIS 3.6", res,
        "No access-logging target bucket is configured, so reads and "
        "writes to this bucket leave no audit trail.",
        "Enable S3 server access logging and deliver logs to a "
        "separate, access-controlled log bucket.")]


# ---------------------------------------------------------------------------
# Checks -- Security groups
# ---------------------------------------------------------------------------

def _ingress_rules(res):
    """Normalise a security group (or single SG rule) into rule dicts."""
    if res.type == "security_group":
        rules = _as_list(res.attrs.get("ingress")
                         or res.attrs.get("ingress_rules"))
        return [r for r in rules if isinstance(r, dict)]
    if res.type == "security_group_rule":
        if str(res.attrs.get("type", "ingress")).lower() == "ingress":
            return [res.attrs]
    return []


def _rule_world_open(rule):
    cidrs = [str(c) for c in _as_list(rule.get("cidr_blocks"))]
    cidrs += [str(c) for c in _as_list(rule.get("ipv6_cidr_blocks"))]
    cidrs += [str(c) for c in _as_list(rule.get("cidrs"))]
    return any(c in WORLD_CIDRS for c in cidrs)


def _rule_port_range(rule):
    protocol = str(rule.get("protocol") or rule.get("ip_protocol")
                   or "tcp").lower()
    if protocol in ("-1", "all"):
        return 0, 65535, True
    try:
        low = int(rule.get("from_port", 0))
        high = int(rule.get("to_port", low))
    except (TypeError, ValueError):
        return 0, 0, False
    return low, high, (low <= 0 and high >= 65535)


def check_sg_world_open(res):
    findings = []
    for rule in _ingress_rules(res):
        if not _rule_world_open(rule):
            continue
        low, high, all_ports = _rule_port_range(rule)
        cidr = "0.0.0.0/0"
        if all_ports:
            findings.append(Finding(
                "SG_WORLD_ALL_PORTS",
                "Security group allows ingress from 0.0.0.0/0 on ALL ports",
                "Critical", "CIS 5.2 / 5.3", res,
                "Ingress rule exposes every port (protocol \"-1\" or "
                "range 0-65535) to the entire internet.",
                "Restrict ingress to the specific ports the service "
                "needs and to known source CIDR ranges or security "
                "groups. Never expose all ports to 0.0.0.0/0."))
            continue
        admin_hit = [p for p in ADMIN_PORTS if low <= p <= high]
        if admin_hit:
            names = ", ".join(f"{ADMIN_PORTS[p]} ({p})" for p in admin_hit)
            findings.append(Finding(
                "SG_WORLD_ADMIN_PORT",
                "Security group exposes an admin port to 0.0.0.0/0",
                "High", "CIS 5.2 / 5.3", res,
                f"Ingress rule exposes {names} to the entire internet.",
                "Remove the public rule. Reach admin ports through a "
                "bastion host, VPN, or SSM Session Manager, and scope "
                "any direct rule to your own IP range."))
            continue
        sensitive_hit = [p for p in SENSITIVE_PORTS if low <= p <= high]
        if sensitive_hit:
            names = ", ".join(
                f"{SENSITIVE_PORTS[p]} ({p})" for p in sensitive_hit)
            findings.append(Finding(
                "SG_WORLD_SENSITIVE_PORT",
                "Security group exposes a database/service port to "
                "0.0.0.0/0",
                "High", "CIS 5.2", res,
                f"Ingress rule exposes {names} to the entire internet.",
                "Databases and internal services must never be "
                "internet-facing. Restrict the rule to the application "
                "tier's security group or a private CIDR range."))
    return findings


# ---------------------------------------------------------------------------
# Checks -- IAM
# ---------------------------------------------------------------------------

def _policy_statements(res):
    policy = _parse_policy(res.attrs.get("policy")
                           or res.attrs.get("policy_document"))
    if policy is None and isinstance(res.attrs.get("Statement"), list):
        policy = res.attrs
    if not policy:
        return []
    return [s for s in _as_list(policy.get("Statement"))
            if isinstance(s, dict)]


def check_iam_wildcards(res):
    findings = []
    for stmt in _policy_statements(res):
        if str(stmt.get("Effect", "Allow")).lower() != "allow":
            continue
        actions = [str(a) for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource") or "*")]
        if not actions:
            continue
        if any(a in ("*", "*:*") for a in actions) and "*" in resources:
            findings.append(Finding(
                "IAM_WILDCARD_ADMIN",
                "IAM policy grants full administrative access (* on *)",
                "Critical", "CIS 1.22", res,
                "Policy statement allows Action \"*\" on Resource "
                "\"*\" -- unrestricted access to the whole account.",
                "Replace the wildcard with the specific actions and "
                "resource ARNs the workload actually needs "
                "(least privilege)."))
            continue
        wildcard_actions = [a for a in actions if a.endswith(":*")
                            or a == "*"]
        if wildcard_actions and "*" in resources:
            findings.append(Finding(
                "IAM_WILDCARD_SERVICE",
                "IAM policy grants a whole service wildcard on all "
                "resources",
                "High", "CIS 1.22", res,
                f"Policy allows {', '.join(wildcard_actions)} on "
                "Resource \"*\".",
                "Scope the policy to the individual actions required "
                "and to specific resource ARNs."))
            continue
        if "*" in resources:
            findings.append(Finding(
                "IAM_WILDCARD_RESOURCE",
                "IAM policy applies to all resources (Resource \"*\")",
                "Medium", "CIS 1.22", res,
                f"Policy allows {', '.join(actions)} on every resource "
                "in the account (Resource \"*\").",
                "Replace Resource \"*\" with the specific ARNs the "
                "policy is meant to cover."))
    return findings


# ---------------------------------------------------------------------------
# Checks -- Databases, volumes, snapshots
# ---------------------------------------------------------------------------

def check_rds_public(res):
    if _truthy(res.attrs.get("publicly_accessible")):
        return [Finding(
            "RDS_PUBLIC", "RDS database instance is publicly accessible",
            "High", "CIS 2.3.3", res,
            "The instance sets publicly_accessible = true, giving it a "
            "public IP address reachable from the internet.",
            "Set publicly_accessible = false, place the instance in "
            "private subnets, and reach it through the application tier "
            "or a bastion/VPN.")]
    return []


def check_rds_encryption(res):
    if _truthy(res.attrs.get("storage_encrypted")):
        return []
    return [Finding(
        "RDS_UNENCRYPTED", "RDS database storage is not encrypted",
        "Medium", "CIS 2.3.1", res,
        "storage_encrypted is not enabled, so database files, backups "
        "and snapshots are stored in plaintext.",
        "Enable storage encryption (KMS) -- note this requires "
        "recreating the instance from an encrypted snapshot copy.")]


def check_ebs_encryption(res):
    if _truthy(res.attrs.get("encrypted")):
        return []
    return [Finding(
        "EBS_UNENCRYPTED", "EBS volume is not encrypted",
        "Medium", "CIS 2.2.1", res,
        "The volume does not set encrypted = true.",
        "Enable EBS encryption (ideally account-wide by default) and "
        "recreate existing volumes from encrypted snapshot copies.")]


def check_snapshot_public(res):
    findings = []
    if res.type == "snapshot":
        shared = [str(s).lower() for s in _as_list(
            res.attrs.get("shared_with") or res.attrs.get("shared_accounts"))]
        if _truthy(res.attrs.get("public")) or "all" in shared:
            findings.append(Finding(
                "SNAPSHOT_PUBLIC", "Snapshot is shared publicly",
                "High", "CIS 2.3.3", res,
                "The snapshot is shared with \"all\", so anyone with an "
                "AWS account can copy it and read the data on it.",
                "Remove the public share. Share snapshots only with "
                "specific account IDs, and audit existing shares."))
    if res.type == "snapshot_permission":
        if str(res.attrs.get("group") or "").lower() == "all":
            findings.append(Finding(
                "SNAPSHOT_PUBLIC", "Snapshot is shared publicly",
                "High", "CIS 2.3.3", res,
                "A create-volume permission grants group \"all\" -- the "
                "snapshot is public.",
                "Remove the public permission and share only with "
                "specific AWS account IDs."))
    return findings


# ---------------------------------------------------------------------------
# Check registry
# ---------------------------------------------------------------------------

CHECKS = [
    ("s3_bucket", check_s3_public_access),
    ("s3_bucket", check_s3_public_policy),
    ("s3_bucket", check_s3_encryption),
    ("s3_bucket", check_s3_logging),
    ("security_group", check_sg_world_open),
    ("security_group_rule", check_sg_world_open),
    ("iam_policy", check_iam_wildcards),
    ("db_instance", check_rds_public),
    ("db_instance", check_rds_encryption),
    ("ebs_volume", check_ebs_encryption),
    ("snapshot", check_snapshot_public),
    ("snapshot_permission", check_snapshot_public),
]

ALL_CHECK_IDS = [
    "S3_PUBLIC_ACCESS", "S3_PUBLIC_POLICY", "S3_ENCRYPTION_DISABLED",
    "S3_LOGGING_DISABLED", "SG_WORLD_ALL_PORTS", "SG_WORLD_ADMIN_PORT",
    "SG_WORLD_SENSITIVE_PORT", "IAM_WILDCARD_ADMIN", "IAM_WILDCARD_SERVICE",
    "IAM_WILDCARD_RESOURCE", "RDS_PUBLIC", "RDS_UNENCRYPTED",
    "EBS_UNENCRYPTED", "SNAPSHOT_PUBLIC",
]


def scan_resources(resources):
    findings = []
    for res in resources:
        for kind, check in CHECKS:
            if res.type == kind:
                findings.extend(check(res))
    findings.sort(key=lambda f: f.sort_key())
    return findings


def scan_paths(paths):
    """Scan files/directories; return (findings, files, resource_count)."""
    files = collect_files(paths)
    resources = []
    for f in files:
        resources.extend(load_resources(f))
    return scan_resources(resources), files, len(resources)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def summarise(findings):
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    return counts


def overall_risk(findings):
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        if any(f.severity == sev for f in findings):
            return sev
    return "None"


def render_json(findings, files, resource_count):
    counts = summarise(findings)
    return json.dumps({
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files_scanned": [str(f) for f in files],
        "resources_scanned": resource_count,
        "summary": {**counts, "total": len(findings),
                    "overall_risk": overall_risk(findings)},
        "findings": [f.to_dict() for f in findings],
    }, indent=2)


def render_markdown(findings, files, resource_count):
    counts = summarise(findings)
    lines = [
        f"# {TOOL_NAME} report",
        "",
        f"**Files scanned:** {len(files)}  ",
        f"**Resources scanned:** {resource_count}  ",
        f"**Findings:** {len(findings)} — overall risk: "
        f"**{overall_risk(findings)}** "
        f"({counts['Critical']} Critical, {counts['High']} High, "
        f"{counts['Medium']} Medium, {counts['Low']} Low)",
        "",
    ]
    if not findings:
        lines += ["No misconfigurations found. ✅", ""]
        return "\n".join(lines)
    lines += ["| # | Severity | Check | Resource | Location | CIS |",
              "|---|----------|-------|----------|----------|-----|"]
    for i, f in enumerate(findings, 1):
        loc = f"{Path(f.file).name}:{f.line}"
        lines.append(f"| {i} | {f.severity} | {f.check_id} | "
                     f"`{f.resource}` | {loc} | {f.cis} |")
    lines.append("")
    lines.append("## Details")
    for i, f in enumerate(findings, 1):
        lines += [
            "",
            f"### {i}. [{f.severity}] {f.title}",
            "",
            f"- **Check:** {f.check_id} ({f.cis})",
            f"- **Resource:** `{f.resource}`",
            f"- **Location:** {f.file}:{f.line}",
            f"- **Evidence:** {f.evidence}",
            f"- **Remediation:** {f.remediation}",
        ]
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Offline IaC / cloud misconfiguration scanner "
                    "(Terraform JSON + generic JSON).")
    parser.add_argument("paths", nargs="+",
                        help="IaC files or directories to scan")
    parser.add_argument("--format", choices=("md", "json"), default="md",
                        help="report format (default: md)")
    parser.add_argument("-o", "--output",
                        help="write the report to this file instead of "
                             "stdout")
    parser.add_argument("--fail-on", default="High",
                        choices=list(SEVERITY_ORDER),
                        help="exit 1 if any finding is at or above this "
                             "severity (default: High)")
    args = parser.parse_args(argv)

    try:
        findings, files, resource_count = scan_paths(args.paths)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        report = render_json(findings, files, resource_count)
    else:
        report = render_markdown(findings, files, resource_count)

    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
        counts = summarise(findings)
        print(f"{len(findings)} findings "
              f"({counts['Critical']} Critical, {counts['High']} High, "
              f"{counts['Medium']} Medium, {counts['Low']} Low) "
              f"across {resource_count} resources -> {args.output}")
    else:
        print(report)

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f.severity] <= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
