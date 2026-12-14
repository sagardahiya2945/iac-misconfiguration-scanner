"""
Tests for IaC Scan.

Strategy: scan the two bundled sample sets and assert BOTH directions:

  * every check in the catalogue fires on the deliberately
    misconfigured sample set, and
  * the hardened sample set produces ZERO findings -- proving the
    scanner discriminates instead of flagging everything it touches.

Plus unit-level tests for severity ordering, the Markdown/JSON output
formats, file/line references, and the CLI exit code.

Run with:  python3 -m pytest tests/ -v
       or:  python3 tests/test_iac_scan.py     (no pytest needed)
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import iac_scan  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BAD_DIR = ROOT / "samples" / "misconfigured"
GOOD_DIR = ROOT / "samples" / "hardened"

BAD_FINDINGS, BAD_FILES, BAD_COUNT = iac_scan.scan_paths([str(BAD_DIR)])
GOOD_FINDINGS, GOOD_FILES, GOOD_COUNT = iac_scan.scan_paths([str(GOOD_DIR)])
BAD_IDS = {f.check_id for f in BAD_FINDINGS}


# ---------------------------------------------------------------------------
# Every check fires on the misconfigured set
# ---------------------------------------------------------------------------

def test_all_checks_fire_on_misconfigured():
    missing = set(iac_scan.ALL_CHECK_IDS) - BAD_IDS
    assert not missing, f"checks that never fired: {missing}"


def test_s3_public_access_fires():
    hits = [f for f in BAD_FINDINGS if f.check_id == "S3_PUBLIC_ACCESS"]
    assert hits and "customer_uploads" in hits[0].resource


def test_s3_public_policy_fires():
    assert "S3_PUBLIC_POLICY" in BAD_IDS


def test_s3_encryption_and_logging_fire():
    assert "S3_ENCRYPTION_DISABLED" in BAD_IDS
    assert "S3_LOGGING_DISABLED" in BAD_IDS


def test_sg_admin_port_fires_for_ssh_and_rdp():
    hits = [f for f in BAD_FINDINGS if f.check_id == "SG_WORLD_ADMIN_PORT"]
    assert len(hits) == 2  # SSH in main.tf.json, RDP in extra.json


def test_sg_all_ports_is_critical():
    hits = [f for f in BAD_FINDINGS if f.check_id == "SG_WORLD_ALL_PORTS"]
    assert len(hits) == 1 and hits[0].severity == "Critical"


def test_sg_sensitive_port_fires():
    hits = [f for f in BAD_FINDINGS
            if f.check_id == "SG_WORLD_SENSITIVE_PORT"]
    assert hits and "3306" in hits[0].evidence


def test_iam_wildcard_admin_is_critical():
    hits = [f for f in BAD_FINDINGS if f.check_id == "IAM_WILDCARD_ADMIN"]
    assert len(hits) == 1 and hits[0].severity == "Critical"


def test_iam_service_and_resource_wildcards_fire():
    assert "IAM_WILDCARD_SERVICE" in BAD_IDS
    assert "IAM_WILDCARD_RESOURCE" in BAD_IDS


def test_rds_public_and_unencrypted_fire():
    assert "RDS_PUBLIC" in BAD_IDS
    assert "RDS_UNENCRYPTED" in BAD_IDS


def test_ebs_unencrypted_fires():
    assert "EBS_UNENCRYPTED" in BAD_IDS


def test_snapshot_public_fires():
    assert "SNAPSHOT_PUBLIC" in BAD_IDS


# ---------------------------------------------------------------------------
# The hardened set stays silent
# ---------------------------------------------------------------------------

def test_hardened_set_has_zero_findings():
    assert GOOD_FINDINGS == [], (
        "hardened sample must be clean, got: "
        + ", ".join(f.check_id for f in GOOD_FINDINGS))


def test_hardened_set_has_zero_high_or_critical():
    bad = [f for f in GOOD_FINDINGS
           if f.severity in ("Critical", "High")]
    assert bad == []


# ---------------------------------------------------------------------------
# Counts, ordering, references
# ---------------------------------------------------------------------------

def test_misconfigured_counts():
    assert len(BAD_FINDINGS) == 15
    counts = iac_scan.summarise(BAD_FINDINGS)
    assert counts == {"Critical": 2, "High": 8, "Medium": 4,
                      "Low": 1, "Info": 0}
    assert BAD_COUNT == 10  # resources across both sample files
    assert len(BAD_FILES) == 2


def test_findings_sorted_by_severity():
    ranks = [iac_scan.SEVERITY_ORDER[f.severity] for f in BAD_FINDINGS]
    assert ranks == sorted(ranks)
    assert BAD_FINDINGS[0].severity == "Critical"
    assert BAD_FINDINGS[-1].severity == "Low"


def test_every_finding_has_cis_remediation_and_location():
    for f in BAD_FINDINGS:
        assert f.cis.startswith("CIS ")
        assert f.remediation.strip()
        assert f.evidence.strip()
        assert f.line >= 1
        assert Path(f.file).exists()


def test_line_numbers_point_at_the_resource():
    # The S3 finding's line must be the line where the bucket block opens
    # in the pretty-printed fixture (its name appears there).
    f = next(x for x in BAD_FINDINGS if x.check_id == "S3_PUBLIC_ACCESS")
    lines = Path(f.file).read_text().splitlines()
    assert "customer_uploads" in lines[f.line - 1]


# ---------------------------------------------------------------------------
# Output formats
# ---------------------------------------------------------------------------

def test_json_output_is_valid_and_complete():
    data = json.loads(iac_scan.render_json(BAD_FINDINGS, BAD_FILES,
                                           BAD_COUNT))
    assert data["summary"]["total"] == 15
    assert data["summary"]["overall_risk"] == "Critical"
    assert data["resources_scanned"] == 10
    first = data["findings"][0]
    for key in ("check_id", "severity", "cis_control", "resource",
                "file", "line", "evidence", "remediation"):
        assert key in first


def test_markdown_output_shape():
    md = iac_scan.render_markdown(BAD_FINDINGS, BAD_FILES, BAD_COUNT)
    assert md.startswith("# IaC Scan report")
    assert "overall risk: **Critical**" in md
    assert "IAM_WILDCARD_ADMIN" in md
    assert "## Details" in md


def test_markdown_output_clean_set():
    md = iac_scan.render_markdown(GOOD_FINDINGS, GOOD_FILES, GOOD_COUNT)
    assert "No misconfigurations found" in md


# ---------------------------------------------------------------------------
# CLI behaviour
# ---------------------------------------------------------------------------

def test_cli_exit_code_flags_bad_set():
    assert iac_scan.main([str(BAD_DIR)]) == 1


def test_cli_exit_code_passes_clean_set():
    assert iac_scan.main([str(GOOD_DIR)]) == 0


def test_cli_fail_on_threshold():
    # Only Low findings exist below Medium in the bad set's tail; with
    # --fail-on Critical the two Critical findings still trip it.
    assert iac_scan.main([str(BAD_DIR), "--fail-on", "Critical"]) == 1
    assert iac_scan.main([str(GOOD_DIR), "--fail-on", "Low"]) == 0


def test_cli_missing_path_is_an_error():
    assert iac_scan.main(["/nonexistent/path/xyz"]) == 2


# ---------------------------------------------------------------------------
# Standalone runner (no pytest required)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    failures = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except AssertionError as exc:
            failures += 1
            print(f"FAIL {name}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
