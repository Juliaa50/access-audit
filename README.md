# AccessAudit — IAM Access Review + SQL Security Queries

An identity-and-access-management (IAM) access-review tool in pure
Python + SQLite (standard library only, zero dependencies). It loads
a **simulated** cloud IAM dataset — modeled on AWS IAM concepts —
into SQLite, runs documented SQL security queries, and produces
explainable findings with severity and remediation steps.

> **Honest scope:** the dataset is simulated for education. No real
> accounts, people, keys, or resources are touched. The checks and
> SQL mirror real access-review work (AWS IAM credential reports,
> IAM Access Analyzer, GCP IAM policy reviews), so the concepts
> transfer directly to auditing a real cloud account.

## Why this exists

Most cloud breaches are identity breaches: an admin without MFA, a
forgotten dormant account, a years-old access key in a repo, a
public storage bucket, or a quiet privilege-escalation path. Access
reviews are how security teams find those before attackers do. This
project practices that workflow end to end: model the IAM data,
query it with SQL, rank findings, and write remediations a team
could actually act on.

## IAM concepts, in plain words

- **Least privilege** — give each identity only the permissions its
  job needs, nothing more. Wildcard policies (`s3:*` on `*`) are the
  opposite.
- **Groups over direct policies** — attach policies to groups/roles
  by job function. Direct user attachments drift and survive role
  changes.
- **MFA** — a second factor so a stolen password alone is not
  enough. Non-negotiable for admins.
- **Access-key hygiene** — keys are long-lived passwords for
  machines. Rotate them, delete unused ones, prefer short-lived
  role credentials.
- **Dormant accounts** — identities nobody uses still authenticate.
  Disable or delete them.
- **Privilege escalation** — actions like `iam:PassRole`,
  `iam:AttachUserPolicy`, and `sts:AssumeRole` can be chained by a
  non-admin into full admin if granted broadly.
- **Public resources** — storage exposed to the internet; critical
  when the data is sensitive.

## How it works

```
sample_iam.json ──► SQLite tables ──► queries.sql (10 named queries)
                                          │
                                          ▼
                            findings (severity + evidence +
                            why it matters + remediation)
                                          │
                              console / JSON / markdown report
```

- `access_audit.py` — loader, query runner, findings engine, CLI
- `queries.sql` — the SQL itself, documented query by query
  (JOINs across users/groups/policies, GROUP BY + HAVING reporting)
- `sample_iam.json` — simulated users, groups, policies, keys, and
  resources, including clean users as false-positive control
- `tests/test_access_audit.py` — 17 tests
- `reports/access-review.md` — generated sample report

## Checks

| Severity | Check | What it catches |
|---|---|---|
| Critical | Admin without MFA | Full admin, password only |
| Critical | Privilege-escalation path | Non-admin with PassRole/AttachUserPolicy/AssumeRole |
| Critical | Public sensitive resource | Internet-reachable bucket with sensitive data |
| High | User without MFA | Password-only human access |
| High | Dormant account >90d | Forgotten identities |
| High | Old active access key >90d | Rotation overdue |
| High | Wildcard policy | `service:*` on `*` |
| Medium | Direct user policy | Attachments that should be group-based |
| Medium | Unused active key >90d | Deletion candidates |
| Medium | Public non-sensitive resource | Review exposure anyway |

Plus a department risk summary (SQL `GROUP BY`/`HAVING`) to
prioritize the review.

## SQL examples

Admins without MFA — effective permissions via group **or** direct
policy, which is exactly the join an access review needs:

```sql
SELECT DISTINCT u.username, u.department
FROM users u
LEFT JOIN user_groups ug   ON ug.username = u.username
LEFT JOIN group_policies gp ON gp.group_name = ug.group_name
LEFT JOIN user_policies up  ON up.username = u.username
JOIN policies p ON p.name IN (gp.policy_name, up.policy_name)
WHERE p.actions = '*' AND u.mfa_enabled = 0
  AND u.is_service_account = 0;
```

Risk by department for prioritization:

```sql
SELECT department, COUNT(*) AS users,
  SUM(CASE WHEN mfa_enabled = 0 THEN 1 ELSE 0 END) AS no_mfa,
  SUM(CASE WHEN last_login_days_ago > 90 THEN 1 ELSE 0 END) AS dormant
FROM users GROUP BY department
HAVING no_mfa > 0 OR dormant > 0;
```

Full set in [`queries.sql`](queries.sql).

## Run it

```bash
python3 access_audit.py sample_iam.json
python3 access_audit.py sample_iam.json --json
python3 access_audit.py sample_iam.json --report reports/access-review.md
python3 tests/test_access_audit.py   # or: python3 -m pytest tests/ -q
```

Sample run: **18 findings — 3 critical, 9 high, 6 medium**
(admin without MFA, an intern with a privilege-escalation path, and
a public sensitive bucket are the criticals). Exit codes: `0` clean,
`1` high present, `2` critical present — CI-friendly.

## Skills demonstrated

IAM access reviews · least-privilege analysis · SQL (joins,
aggregation, HAVING) · SQLite · Python automation · severity ranking
and remediation writing · testing with false-positive control.

## Roadmap

- Ingest a real AWS IAM credential report / `boto3` account summary
  (read-only) and run the same checks on a lab account
- GCP IAM policy bindings as a second data source
- Permission-boundary and role-trust-policy checks
- Diff mode: findings fixed/new since the last review
