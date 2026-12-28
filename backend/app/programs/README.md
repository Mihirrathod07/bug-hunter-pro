# Programs Module

## 1. Purpose
The `backend/app/programs` module models bug-bounty/VAPT programs inside a workspace. A program captures the engagement context: platform/source, policy text, in-scope/out-of-scope definitions, rules of engagement, and metadata that downstream scope enforcement relies on.

Programs are the source-of-truth for "what is allowed" at the engagement level. Incorrect program parsing can cause out-of-scope testing, so this module treats scope/policy data as safety-critical.

## 2. What Goes Here
- `README.md` — This documentation.
- `models.py` — Program-domain model helpers/enums (program type, platform, status). Canonical ORM table may live in `app/models/program.py`.
- `policy_parser.py` — Parses and normalizes program policy/rules text into structured fields (allowed actions, prohibited actions, disclosure/reporting requirements, rate guidance).
- `scope_parser.py` — Parses scope definitions (domains, wildcards, CIDRs, URLs, app IDs) into normalized scope objects used by `app/policies/scope_validator.py`.
- `service.py` — Business logic for creating/updating programs, invoking parsers, versioning scope/policy snapshots, and emitting audit events.

## 3. CONCEPT/LOGIC

### `scope_parser.py`
- **Input:** Raw scope entries (strings like `*.example.com`, `https://app.example.com/api`, `10.0.0.0/24`), scope type (in/out).
- **Process:** Normalize (trim, lowercase where appropriate, punycode/IDN handling), classify entry kind (domain/wildcard/url/cidr/ip), canonicalize, and produce structured scope records.
- **Output:** Normalized scope set: `{type, kind, value, normalized, notes}`.
- **Validations / security rules:** Reject ambiguous or malformed entries; explicitly mark wildcard semantics; preserve exclusion entries for precedence checks; never silently widen scope (e.g., do not convert a host to a parent domain).

### `policy_parser.py`
- **Input:** Policy/rules text or structured import payload.
- **Process:** Extract constraints (no DoS, no social engineering, rate limits, auth requirements, allowed hours, disclosure instructions) into machine-readable flags/fields.
- **Output:** Normalized policy object stored with the program.
- **Validations / security rules:** When parsing is uncertain, mark fields as `unknown/requires_manual_review` rather than permissive defaults; keep original raw policy for auditability.

### `service.py`
- **Input:** Program create/update DTOs, actor/workspace context.
- **Process:** Validate workspace permission, parse scope/policy, persist program + scope snapshot, link to workspace, emit audit event.
- **Output:** Program record/DTO.
- **Validations / security rules:** Workspace-scoped access only; require at least one explicit in-scope entry before a program can be marked "active" for scanning; changes to scope/policy must be versioned/audited because they affect safety decisions.

### `models.py`
- **Input:** Program attributes.
- **Process:** Define enums and small helpers (status transitions, platform identifiers).
- **Output:** Consistent program metadata model.
- **Validations / security rules:** Status transitions must prevent activating programs lacking scope/authorization metadata.

## 4. How It Connects
- **`app/models/program.py`:** Canonical ORM storage.
- **`app/projects/`:** Projects belong to a program; project scan configuration inherits program scope/policy constraints.
- **`app/policies/scope_validator.py` & `exclusion_checker.py`:** Consume normalized scope produced here to allow/deny targets.
- **`app/workspaces/permissions.py`:** Gates program CRUD.
- **`app/audit/events.py`:** Emits `program.created/updated/scope_changed` events; scope changes are security-relevant.
- **`app/api/v1/` program routes:** External interface to this service.

## 5. Example Flow
1. User creates a program with raw scope lines and policy text.
2. `service.create_program()` checks workspace permissions.
3. `scope_parser.py` normalizes each scope entry into structured records; invalid entries return validation errors.
4. `policy_parser.py` extracts constraints and flags ambiguous rules for review.
5. `service` persists the program and scope snapshot (via repository/model layer) and emits a `program.created` audit event.
6. When a scan is requested later, `app/policies/scope_validator.py` reads the normalized scope snapshot to decide if the target is in-scope.
