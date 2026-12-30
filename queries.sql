-- AccessAudit SQL security queries (SQLite dialect)
-- Each query is introduced by a "-- name: <id>" marker; access_audit.py
-- parses this file and runs every named query against the IAM dataset
-- loaded into SQLite. Concepts modeled on AWS IAM access reviews:
-- least privilege, MFA, key rotation, dormant accounts, public exposure.

-- name: admin_without_mfa
-- CRITICAL: human users who effectively hold AdministratorAccess
-- (via group OR direct policy) but have no MFA. One stolen password
-- away from full account takeover.
SELECT DISTINCT u.username, u.department
FROM users u
LEFT JOIN user_groups ug ON ug.username = u.username
LEFT JOIN group_policies gp ON gp.group_name = ug.group_name
LEFT JOIN user_policies up ON up.username = u.username
JOIN policies p ON p.name IN (gp.policy_name, up.policy_name)
WHERE p.actions = '*'
  AND u.mfa_enabled = 0
  AND u.is_service_account = 0
ORDER BY u.username;

-- name: users_without_mfa
-- HIGH: any human user without MFA (admins also appear above;
-- the tool de-duplicates severity by keeping the worst finding).
SELECT username, department, last_login_days_ago
FROM users
WHERE mfa_enabled = 0 AND is_service_account = 0
ORDER BY last_login_days_ago DESC;

-- name: dormant_accounts
-- HIGH: accounts with no login in >90 days. Dormant credentials are
-- forgotten attack surface; disable or delete after owner review.
SELECT username, department, last_login_days_ago
FROM users
WHERE last_login_days_ago > 90
ORDER BY last_login_days_ago DESC;

-- name: old_access_keys
-- HIGH: active access keys older than 90 days. Long-lived keys leak
-- into repos, laptops and logs; rotate on a schedule.
SELECT k.key_id, k.username, k.age_days, k.last_used_days_ago
FROM access_keys k
WHERE k.status = 'Active' AND k.age_days > 90
ORDER BY k.age_days DESC;

-- name: unused_access_keys
-- MEDIUM: active keys unused for >90 days — safe rotation/deletion
-- candidates (GROUP BY + HAVING shows per-user key hygiene).
SELECT username, COUNT(*) AS stale_keys, MAX(last_used_days_ago) AS most_stale_days
FROM access_keys
WHERE status = 'Active' AND last_used_days_ago > 90
GROUP BY username
HAVING COUNT(*) >= 1
ORDER BY most_stale_days DESC;

-- name: wildcard_policies
-- HIGH: policies granting service-wide wildcards (s3:*) on all
-- resources (*). AdministratorAccess itself is excluded here; it is
-- governed by the admin checks above.
SELECT name, actions, resources
FROM policies
WHERE actions LIKE '%:*%' AND resources = '*' AND actions <> '*'
ORDER BY name;

-- name: direct_user_policies
-- MEDIUM: policies attached directly to users instead of groups.
-- Direct attachments drift, are hard to audit, and survive role
-- changes; group-based access is easier to review (least privilege).
SELECT up.username, up.policy_name, u.department
FROM user_policies up
JOIN users u ON u.username = up.username
WHERE u.is_service_account = 0
ORDER BY up.username;

-- name: public_resources
-- CRITICAL when sensitive, else review: resources exposed publicly.
SELECT name, type, contains_sensitive_data, owner_department
FROM resources
WHERE public = 1
ORDER BY contains_sensitive_data DESC, name;

-- name: privilege_escalation_paths
-- CRITICAL: non-admin users holding IAM/STS actions that can be
-- chained into admin (PassRole, AttachUserPolicy, AssumeRole).
SELECT DISTINCT u.username, u.department, p.name AS policy_name, p.actions
FROM users u
LEFT JOIN user_groups ug ON ug.username = u.username
LEFT JOIN group_policies gp ON gp.group_name = ug.group_name
LEFT JOIN user_policies up ON up.username = u.username
JOIN policies p ON p.name IN (gp.policy_name, up.policy_name)
WHERE (p.actions LIKE '%iam:PassRole%'
    OR p.actions LIKE '%iam:AttachUserPolicy%'
    OR p.actions LIKE '%sts:AssumeRole%')
  AND p.actions <> '*'
ORDER BY u.username;

-- name: department_risk_summary
-- Reporting query: risky-account counts per department
-- (JOIN + GROUP BY + HAVING) for access-review prioritization.
SELECT u.department,
       COUNT(DISTINCT u.username) AS users,
       SUM(CASE WHEN u.mfa_enabled = 0 AND u.is_service_account = 0 THEN 1 ELSE 0 END) AS no_mfa,
       SUM(CASE WHEN u.last_login_days_ago > 90 THEN 1 ELSE 0 END) AS dormant
FROM users u
GROUP BY u.department
HAVING no_mfa > 0 OR dormant > 0
ORDER BY no_mfa DESC, dormant DESC;
