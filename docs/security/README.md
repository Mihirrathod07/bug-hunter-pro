# Security Documentation (`docs/security`)

## 1. PURPOSE
This folder contains the security and privacy specifications for AutoVAPT Professional: scope enforcement, safe execution control plane, data handling, redaction, retention, and threat modeling of the platform itself.

## 2. WHAT GOES HERE
- `README.md` — this index.
- `scope-enforcement.md` — v3 central policy decision service, deny-wins rules, conditional scope, DNS/redirect revalidation, asset candidates, decision logs, and policy-change handling.
- `data-handling.md` — secrets, credentials/auth profiles, evidence redaction, privacy scan before export, retention, backup/restore, secure deletion, and secret-free logging.

The 12 mandatory security rules live in `docs/SECURITY_MODEL.md`; the worked request-validation pipeline lives in `docs/SCOPE_VALIDATION.md`; safe execution budgets live in `docs/SAFE_EXECUTION_BUDGETS.md`.

## 3. CONCEPT/LOGIC
- **Input:** Program policies, authorization proofs, scope rules, test identities, evidence artifacts, and job configurations.
- **Process:** Evaluate every outbound action through the backend control plane; redact and minimize stored data; hash/encrypt evidence; audit all sensitive actions; fail closed on ambiguity.
- **Output:** Provable allow/deny decisions, redacted evidence, tamper-evident audit events, and safe exports.
- **Validations / security rules:** Default deny; exclusion precedence; no secrets in source control, logs, fixtures, screenshots, or reports; no arbitrary shell input; no auto-submission.

## 4. HOW IT CONNECTS
`docs/SECURITY_MODEL.md`, `docs/SCOPE_VALIDATION.md`, `docs/SAFE_EXECUTION_BUDGETS.md`, `docs/AUTHENTICATION_PROFILES.md`, `backend/app/policies/*`, `backend/app/evidence/*`, `backend/app/audit/*`, `vault/`.

## 5. EXAMPLE FLOW
A scan request arrives → `target_resolver` normalizes DNS → `scope_validator` + `exclusion_checker` apply deny-wins rules against the current policy snapshot → `authorization` and `rate_limits` approve → decision logged with policy snapshot ID → evidence from the job is redacted and hashed before storage → export runs a privacy scan before producing a draft report.
