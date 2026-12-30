#!/usr/bin/env python3
"""AccessAudit — IAM access review + SQL security queries.

Loads a SIMULATED cloud IAM dataset (modeled on AWS IAM concepts:
users, groups, policies, access keys, MFA, least privilege) into
SQLite, runs the documented SQL queries in queries.sql, and turns
the rows into explainable findings with severity and remediation.

Pure Python stdlib (sqlite3, json, argparse). No real accounts are
touched; the concepts transfer directly to AWS IAM credential
reports / Access Analyzer and GCP IAM policy reviews.

Usage:
    python3 access_audit.py sample_iam.json
    python3 access_audit.py sample_iam.json --json
    python3 access_audit.py sample_iam.json --report reports/access-review.md
Exit codes: 0 = no high/critical, 1 = high present, 2 = critical present.
"""
import argparse
import json
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

SCHEMA = """
CREATE TABLE users (username TEXT PRIMARY KEY, department TEXT,
  mfa_enabled INTEGER, last_login_days_ago INTEGER, is_service_account INTEGER);
CREATE TABLE groups (name TEXT PRIMARY KEY, description TEXT);
CREATE TABLE user_groups (username TEXT, group_name TEXT);
CREATE TABLE policies (name TEXT PRIMARY KEY, effect TEXT, actions TEXT, resources TEXT);
CREATE TABLE group_policies (group_name TEXT, policy_name TEXT);
CREATE TABLE user_policies (username TEXT, policy_name TEXT);
CREATE TABLE access_keys (key_id TEXT PRIMARY KEY, username TEXT,
  age_days INTEGER, last_used_days_ago INTEGER, status TEXT);
CREATE TABLE resources (name TEXT PRIMARY KEY, type TEXT, public INTEGER,
  contains_sensitive_data INTEGER, owner_department TEXT);
"""

# check_id -> (severity, title, why it matters, remediation, subject key)
CHECKS = {
    "admin_without_mfa": (
        "critical", "Admin user without MFA",
        "Full admin power protected by a password alone; one phished "
        "credential means full account takeover.",
        "Require MFA immediately; enforce with a policy that denies "
        "actions until MFA is present. Prefer short-lived role access.",
        "username"),
    "users_without_mfa": (
        "high", "User without MFA",
        "Password-only access is the easiest account-takeover path.",
        "Enroll the user in MFA (authenticator app or security key) "
        "and enforce it in policy.",
        "username"),
    "dormant_accounts": (
        "high", "Dormant account (>90 days)",
        "Forgotten accounts keep working credentials nobody monitors.",
        "Confirm with the owner/manager, then disable login and keys; "
        "delete if the person has left or the need is gone.",
        "username"),
    "old_access_keys": (
        "high", "Old active access key (>90 days)",
        "Long-lived keys leak into repos, laptops, and logs, and stay "
        "valid until someone rotates them.",
        "Create a new key, deploy it, then deactivate and delete the "
        "old one. Prefer roles/short-lived credentials over keys.",
        "key_id"),
    "unused_access_keys": (
        "medium", "Unused active access key (>90 days)",
        "A key nobody uses is pure attack surface with no benefit.",
        "Deactivate, watch for breakage, then delete.",
        "username"),
    "wildcard_policies": (
        "high", "Wildcard policy (service:* on *)",
        "Grants every current and future action in a service on every "
        "resource — the opposite of least privilege.",
        "Scope actions to the few actually used and resources to the "
        "specific ARNs needed; test with access-advisor data.",
        "name"),
    "direct_user_policies": (
        "medium", "Policy attached directly to a user",
        "Direct attachments drift and survive role changes; they are "
        "hard to see in access reviews.",
        "Move the policy to a group/role matching the job function "
        "and remove the direct attachment.",
        "username"),
    "public_resources": (
        "critical", "Public resource",
        "Anyone on the internet can reach it; if it holds sensitive "
        "data this is a breach waiting to be found by scanners.",
        "Block public access, scope the policy to named principals, "
        "and review what was exposed and for how long.",
        "name"),
    "privilege_escalation_paths": (
        "critical", "Privilege-escalation path (IAM/STS actions)",
        "iam:PassRole / AttachUserPolicy / sts:AssumeRole can be "
        "chained by a non-admin into full admin.",
        "Remove or tightly scope these actions (specific role ARNs, "
        "conditions, permission boundaries); alert on their use.",
        "username"),
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def load_dataset(path):
    """Read the simulated IAM JSON dataset."""
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def build_db(data):
    """Load dataset dict into an in-memory SQLite database."""
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    tables = ["users", "groups", "user_groups", "policies",
              "group_policies", "user_policies", "access_keys", "resources"]
    for table in tables:
        for row in data.get(table, []):
            cols = list(row.keys())
            con.execute(
                f"INSERT INTO {table} ({','.join(cols)}) "
                f"VALUES ({','.join('?' * len(cols))})",
                [row[c] for c in cols])
    con.commit()
    return con


def parse_queries(sql_text):
    """Split queries.sql into {name: sql} using '-- name:' markers."""
    queries, current, buf = {}, None, []
    for line in sql_text.splitlines():
        if line.strip().startswith("-- name:"):
            if current:
                queries[current] = "\n".join(buf).strip()
            current = line.split(":", 1)[1].strip()
            buf = []
        elif current:
            buf.append(line)
    if current:
        queries[current] = "\n".join(buf).strip()
    return queries


def run_audit(data, queries):
    """Run every check query; return (findings, department_summary)."""
    con = build_db(data)
    findings = []
    admin_no_mfa = set()
    for check_id, (severity, title, why, fix, subject_key) in CHECKS.items():
        if check_id not in queries:
            continue
        for row in con.execute(queries[check_id]):
            row = dict(row)
            subject = str(row.get(subject_key, "?"))
            # public but non-sensitive = medium, not critical
            sev = severity
            if check_id == "public_resources" and not row.get("contains_sensitive_data"):
                sev = "medium"
            # admins already critical; don't double-report as high
            if check_id == "users_without_mfa" and subject in admin_no_mfa:
                continue
            if check_id == "admin_without_mfa":
                admin_no_mfa.add(subject)
            findings.append({
                "check": check_id, "severity": sev, "title": title,
                "subject": subject, "evidence": row,
                "why": why, "remediation": fix})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                 f["check"], f["subject"]))
    summary = []
    if "department_risk_summary" in queries:
        summary = [dict(r) for r in con.execute(queries["department_risk_summary"])]
    con.close()
    return findings, summary


def summarize(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def markdown_report(findings, summary, meta=None):
    counts = summarize(findings)
    lines = ["# AccessAudit — IAM Access Review (simulated data)", ""]
    if meta:
        lines += [f"_{meta.get('dataset', '')}_  ",
                  f"Modeled on: {meta.get('modeled_on', '')} · As of: {meta.get('as_of', '')}", ""]
    lines += [f"**Findings:** {len(findings)} — "
              f"{counts['critical']} critical, {counts['high']} high, "
              f"{counts['medium']} medium", ""]
    if summary:
        lines += ["## Risk by department", "",
                  "| Department | Users | No MFA | Dormant |",
                  "|---|---|---|---|"]
        for r in summary:
            lines.append(f"| {r['department']} | {r['users']} | "
                         f"{r['no_mfa']} | {r['dormant']} |")
        lines.append("")
    lines += ["## Findings", "",
              "| Severity | Check | Subject | Remediation |",
              "|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f['severity'].upper()} | {f['title']} | "
                     f"`{f['subject']}` | {f['remediation']} |")
    lines += ["", "## Detail", ""]
    for f in findings:
        lines += [f"### [{f['severity'].upper()}] {f['title']} — `{f['subject']}`",
                  f"- Evidence: `{json.dumps(f['evidence'], sort_keys=True)}`",
                  f"- Why it matters: {f['why']}",
                  f"- Remediation: {f['remediation']}", ""]
    lines.append("_Simulated dataset for education. Concepts transfer to "
                 "AWS IAM credential reports / Access Analyzer and GCP "
                 "IAM policy reviews._")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dataset", nargs="?", default=str(HERE / "sample_iam.json"))
    ap.add_argument("--queries", default=str(HERE / "queries.sql"))
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--report", help="also write a markdown report to this path")
    args = ap.parse_args(argv)

    data = load_dataset(args.dataset)
    queries = parse_queries(Path(args.queries).read_text(encoding="utf-8"))
    findings, summary = run_audit(data, queries)
    counts = summarize(findings)

    if args.json:
        print(json.dumps({"counts": counts, "findings": findings,
                          "department_risk_summary": summary}, indent=2))
    else:
        print(f"AccessAudit: {len(findings)} findings — "
              f"{counts['critical']} critical, {counts['high']} high, "
              f"{counts['medium']} medium (simulated data)")
        for f in findings:
            print(f"[{f['severity'].upper():8}] {f['title']}: {f['subject']}")
            print(f"           fix: {f['remediation']}")
    if args.report:
        out = Path(args.report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown_report(findings, summary, data.get("metadata")),
                       encoding="utf-8")
        print(f"Report written to {out}", file=sys.stderr)
    if counts["critical"]:
        return 2
    if counts["high"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
