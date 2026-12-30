"""Tests for AccessAudit. Pytest-style; also runnable directly:
python3 tests/test_access_audit.py"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import access_audit as aa  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
DATA = aa.load_dataset(HERE / "sample_iam.json")
QUERIES = aa.parse_queries((HERE / "queries.sql").read_text(encoding="utf-8"))
FINDINGS, SUMMARY = aa.run_audit(DATA, QUERIES)


def subjects(check):
    return {f["subject"] for f in FINDINGS if f["check"] == check}


def test_queries_parsed():
    assert len(QUERIES) == 10
    assert "admin_without_mfa" in QUERIES


def test_admin_without_mfa_critical():
    assert subjects("admin_without_mfa") == {"ava.admin"}
    f = [x for x in FINDINGS if x["check"] == "admin_without_mfa"][0]
    assert f["severity"] == "critical"


def test_admin_not_double_reported():
    assert "ava.admin" not in subjects("users_without_mfa")
    assert subjects("users_without_mfa") == {"erin.exited", "gwen.growth"}


def test_service_account_excluded_from_mfa():
    assert "svc.backup" not in subjects("users_without_mfa")


def test_dormant_accounts():
    assert subjects("dormant_accounts") == {"dan.dormant", "erin.exited"}


def test_old_access_keys():
    old = subjects("old_access_keys")
    assert "AKIAEXAMPLESVC00006" in old and "AKIAEXAMPLEAVA00001" in old
    assert "AKIAEXAMPLEBEN00002" not in old          # 34 days: clean
    assert "AKIAEXAMPLEOLD00008" not in old          # inactive: excluded


def test_unused_access_keys_grouped():
    assert subjects("unused_access_keys") == {"dan.dormant", "erin.exited"}


def test_wildcard_policies():
    assert subjects("wildcard_policies") == {"LegacyWildcardS3"}


def test_direct_user_policies_humans_only():
    assert subjects("direct_user_policies") == {
        "gwen.growth", "ivy.intern", "erin.exited"}


def test_public_resources_severity_split():
    pub = {f["subject"]: f["severity"] for f in FINDINGS
           if f["check"] == "public_resources"}
    assert pub == {"customer-exports": "critical",
                   "public-website-assets": "medium"}


def test_privilege_escalation():
    assert subjects("privilege_escalation_paths") == {"ivy.intern"}


def test_clean_user_has_no_findings():
    assert all(f["subject"] != "cara.clean" for f in FINDINGS)


def test_findings_sorted_critical_first():
    ranks = [aa.SEVERITY_ORDER[f["severity"]] for f in FINDINGS]
    assert ranks == sorted(ranks)
    assert aa.summarize(FINDINGS)["critical"] >= 3


def test_department_summary_sql():
    depts = {r["department"] for r in SUMMARY}
    assert "Operations" in depts and "Sales" in depts
    assert "Data" not in depts  # clean department filtered by HAVING


def test_markdown_report():
    md = aa.markdown_report(FINDINGS, SUMMARY, DATA["metadata"])
    assert "ava.admin" in md and "CRITICAL" in md
    assert "simulated" in md.lower()


def test_clean_dataset_no_findings():
    clean = {"users": [{"username": "ok.user", "department": "Eng",
                        "mfa_enabled": 1, "last_login_days_ago": 1,
                        "is_service_account": 0}],
             "groups": [{"name": "devs", "description": ""}],
             "user_groups": [{"username": "ok.user", "group_name": "devs"}],
             "policies": [{"name": "ReadOnly", "effect": "Allow",
                           "actions": "s3:GetObject",
                           "resources": "arn:example:s3:::x/*"}],
             "group_policies": [{"group_name": "devs",
                                 "policy_name": "ReadOnly"}],
             "user_policies": [], "access_keys": [], "resources": []}
    findings, _ = aa.run_audit(clean, QUERIES)
    assert findings == []


def test_cli_json_and_exit_code(capsys=None):
    code = aa.main([str(HERE / "sample_iam.json"), "--json"])
    assert code == 2  # critical findings present


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAIL {name}: {exc}")
    print(f"{len(tests) - failed}/{len(tests)} passed")
    raise SystemExit(1 if failed else 0)
