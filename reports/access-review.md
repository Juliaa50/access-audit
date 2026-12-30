# AccessAudit — IAM Access Review (simulated data)

_SIMULATED IAM data for education — no real accounts, people, keys, or resources_  
Modeled on: AWS IAM concepts: users, groups, roles, policies, access keys, MFA, least privilege · As of: 2026-12-30

**Findings:** 18 — 3 critical, 9 high, 6 medium

## Risk by department

| Department | Users | No MFA | Dormant |
|---|---|---|---|
| Operations | 1 | 1 | 1 |
| Engineering | 4 | 1 | 0 |
| Marketing | 1 | 1 | 0 |
| Sales | 1 | 0 | 1 |

## Findings

| Severity | Check | Subject | Remediation |
|---|---|---|---|
| CRITICAL | Admin user without MFA | `ava.admin` | Require MFA immediately; enforce with a policy that denies actions until MFA is present. Prefer short-lived role access. |
| CRITICAL | Privilege-escalation path (IAM/STS actions) | `ivy.intern` | Remove or tightly scope these actions (specific role ARNs, conditions, permission boundaries); alert on their use. |
| CRITICAL | Public resource | `customer-exports` | Block public access, scope the policy to named principals, and review what was exposed and for how long. |
| HIGH | Dormant account (>90 days) | `dan.dormant` | Confirm with the owner/manager, then disable login and keys; delete if the person has left or the need is gone. |
| HIGH | Dormant account (>90 days) | `erin.exited` | Confirm with the owner/manager, then disable login and keys; delete if the person has left or the need is gone. |
| HIGH | Old active access key (>90 days) | `AKIAEXAMPLEAVA00001` | Create a new key, deploy it, then deactivate and delete the old one. Prefer roles/short-lived credentials over keys. |
| HIGH | Old active access key (>90 days) | `AKIAEXAMPLEDAN00004` | Create a new key, deploy it, then deactivate and delete the old one. Prefer roles/short-lived credentials over keys. |
| HIGH | Old active access key (>90 days) | `AKIAEXAMPLEERIN0005` | Create a new key, deploy it, then deactivate and delete the old one. Prefer roles/short-lived credentials over keys. |
| HIGH | Old active access key (>90 days) | `AKIAEXAMPLESVC00006` | Create a new key, deploy it, then deactivate and delete the old one. Prefer roles/short-lived credentials over keys. |
| HIGH | User without MFA | `erin.exited` | Enroll the user in MFA (authenticator app or security key) and enforce it in policy. |
| HIGH | User without MFA | `gwen.growth` | Enroll the user in MFA (authenticator app or security key) and enforce it in policy. |
| HIGH | Wildcard policy (service:* on *) | `LegacyWildcardS3` | Scope actions to the few actually used and resources to the specific ARNs needed; test with access-advisor data. |
| MEDIUM | Policy attached directly to a user | `erin.exited` | Move the policy to a group/role matching the job function and remove the direct attachment. |
| MEDIUM | Policy attached directly to a user | `gwen.growth` | Move the policy to a group/role matching the job function and remove the direct attachment. |
| MEDIUM | Policy attached directly to a user | `ivy.intern` | Move the policy to a group/role matching the job function and remove the direct attachment. |
| MEDIUM | Public resource | `public-website-assets` | Block public access, scope the policy to named principals, and review what was exposed and for how long. |
| MEDIUM | Unused active access key (>90 days) | `dan.dormant` | Deactivate, watch for breakage, then delete. |
| MEDIUM | Unused active access key (>90 days) | `erin.exited` | Deactivate, watch for breakage, then delete. |

## Detail

### [CRITICAL] Admin user without MFA — `ava.admin`
- Evidence: `{"department": "Engineering", "username": "ava.admin"}`
- Why it matters: Full admin power protected by a password alone; one phished credential means full account takeover.
- Remediation: Require MFA immediately; enforce with a policy that denies actions until MFA is present. Prefer short-lived role access.

### [CRITICAL] Privilege-escalation path (IAM/STS actions) — `ivy.intern`
- Evidence: `{"actions": "iam:PassRole,iam:AttachUserPolicy,sts:AssumeRole", "department": "Engineering", "policy_name": "IamPassRoleBroad", "username": "ivy.intern"}`
- Why it matters: iam:PassRole / AttachUserPolicy / sts:AssumeRole can be chained by a non-admin into full admin.
- Remediation: Remove or tightly scope these actions (specific role ARNs, conditions, permission boundaries); alert on their use.

### [CRITICAL] Public resource — `customer-exports`
- Evidence: `{"contains_sensitive_data": 1, "name": "customer-exports", "owner_department": "Data", "type": "s3_bucket"}`
- Why it matters: Anyone on the internet can reach it; if it holds sensitive data this is a breach waiting to be found by scanners.
- Remediation: Block public access, scope the policy to named principals, and review what was exposed and for how long.

### [HIGH] Dormant account (>90 days) — `dan.dormant`
- Evidence: `{"department": "Sales", "last_login_days_ago": 214, "username": "dan.dormant"}`
- Why it matters: Forgotten accounts keep working credentials nobody monitors.
- Remediation: Confirm with the owner/manager, then disable login and keys; delete if the person has left or the need is gone.

### [HIGH] Dormant account (>90 days) — `erin.exited`
- Evidence: `{"department": "Operations", "last_login_days_ago": 167, "username": "erin.exited"}`
- Why it matters: Forgotten accounts keep working credentials nobody monitors.
- Remediation: Confirm with the owner/manager, then disable login and keys; delete if the person has left or the need is gone.

### [HIGH] Old active access key (>90 days) — `AKIAEXAMPLEAVA00001`
- Evidence: `{"age_days": 412, "key_id": "AKIAEXAMPLEAVA00001", "last_used_days_ago": 2, "username": "ava.admin"}`
- Why it matters: Long-lived keys leak into repos, laptops, and logs, and stay valid until someone rotates them.
- Remediation: Create a new key, deploy it, then deactivate and delete the old one. Prefer roles/short-lived credentials over keys.

### [HIGH] Old active access key (>90 days) — `AKIAEXAMPLEDAN00004`
- Evidence: `{"age_days": 540, "key_id": "AKIAEXAMPLEDAN00004", "last_used_days_ago": 214, "username": "dan.dormant"}`
- Why it matters: Long-lived keys leak into repos, laptops, and logs, and stay valid until someone rotates them.
- Remediation: Create a new key, deploy it, then deactivate and delete the old one. Prefer roles/short-lived credentials over keys.

### [HIGH] Old active access key (>90 days) — `AKIAEXAMPLEERIN0005`
- Evidence: `{"age_days": 389, "key_id": "AKIAEXAMPLEERIN0005", "last_used_days_ago": 167, "username": "erin.exited"}`
- Why it matters: Long-lived keys leak into repos, laptops, and logs, and stay valid until someone rotates them.
- Remediation: Create a new key, deploy it, then deactivate and delete the old one. Prefer roles/short-lived credentials over keys.

### [HIGH] Old active access key (>90 days) — `AKIAEXAMPLESVC00006`
- Evidence: `{"age_days": 720, "key_id": "AKIAEXAMPLESVC00006", "last_used_days_ago": 1, "username": "svc.backup"}`
- Why it matters: Long-lived keys leak into repos, laptops, and logs, and stay valid until someone rotates them.
- Remediation: Create a new key, deploy it, then deactivate and delete the old one. Prefer roles/short-lived credentials over keys.

### [HIGH] User without MFA — `erin.exited`
- Evidence: `{"department": "Operations", "last_login_days_ago": 167, "username": "erin.exited"}`
- Why it matters: Password-only access is the easiest account-takeover path.
- Remediation: Enroll the user in MFA (authenticator app or security key) and enforce it in policy.

### [HIGH] User without MFA — `gwen.growth`
- Evidence: `{"department": "Marketing", "last_login_days_ago": 12, "username": "gwen.growth"}`
- Why it matters: Password-only access is the easiest account-takeover path.
- Remediation: Enroll the user in MFA (authenticator app or security key) and enforce it in policy.

### [HIGH] Wildcard policy (service:* on *) — `LegacyWildcardS3`
- Evidence: `{"actions": "s3:*", "name": "LegacyWildcardS3", "resources": "*"}`
- Why it matters: Grants every current and future action in a service on every resource — the opposite of least privilege.
- Remediation: Scope actions to the few actually used and resources to the specific ARNs needed; test with access-advisor data.

### [MEDIUM] Policy attached directly to a user — `erin.exited`
- Evidence: `{"department": "Operations", "policy_name": "DeveloperAccess", "username": "erin.exited"}`
- Why it matters: Direct attachments drift and survive role changes; they are hard to see in access reviews.
- Remediation: Move the policy to a group/role matching the job function and remove the direct attachment.

### [MEDIUM] Policy attached directly to a user — `gwen.growth`
- Evidence: `{"department": "Marketing", "policy_name": "LegacyWildcardS3", "username": "gwen.growth"}`
- Why it matters: Direct attachments drift and survive role changes; they are hard to see in access reviews.
- Remediation: Move the policy to a group/role matching the job function and remove the direct attachment.

### [MEDIUM] Policy attached directly to a user — `ivy.intern`
- Evidence: `{"department": "Engineering", "policy_name": "IamPassRoleBroad", "username": "ivy.intern"}`
- Why it matters: Direct attachments drift and survive role changes; they are hard to see in access reviews.
- Remediation: Move the policy to a group/role matching the job function and remove the direct attachment.

### [MEDIUM] Public resource — `public-website-assets`
- Evidence: `{"contains_sensitive_data": 0, "name": "public-website-assets", "owner_department": "Marketing", "type": "s3_bucket"}`
- Why it matters: Anyone on the internet can reach it; if it holds sensitive data this is a breach waiting to be found by scanners.
- Remediation: Block public access, scope the policy to named principals, and review what was exposed and for how long.

### [MEDIUM] Unused active access key (>90 days) — `dan.dormant`
- Evidence: `{"most_stale_days": 214, "stale_keys": 1, "username": "dan.dormant"}`
- Why it matters: A key nobody uses is pure attack surface with no benefit.
- Remediation: Deactivate, watch for breakage, then delete.

### [MEDIUM] Unused active access key (>90 days) — `erin.exited`
- Evidence: `{"most_stale_days": 167, "stale_keys": 1, "username": "erin.exited"}`
- Why it matters: A key nobody uses is pure attack surface with no benefit.
- Remediation: Deactivate, watch for breakage, then delete.

_Simulated dataset for education. Concepts transfer to AWS IAM credential reports / Access Analyzer and GCP IAM policy reviews._
