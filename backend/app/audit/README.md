# Audit Module

## 1. Purpose
The `backend/app/audit` module provides tamper-aware operational audit logging for BugHunter Pro. It records who did what, to which resource, when, and with what outcome. Auditability is essential for authorized VAPT work: it proves scope adherence, supports incident response, and traces sensitive actions.

Every mutating action in the system should emit an audit event (auth changes, policy decisions, scan starts, evidence access, finding edits, exports).

## 2. What Goes Here
- `README.md` — This documentation.
- `events.py` — Audit event definitions and emission helpers (event types, payload builders, canonical schema for actions/outcomes).
- `logger.py` — Persistence/transport of audit events (DB write, structured log sink, optional append-only/forwarding hooks).

## 3. CONCEPT/LOGIC

### `events.py`
- **Input:** Actor (user/system/job), action name, target resource (type/id), workspace/project context, outcome, metadata.
- **Process:** Build a canonical audit event envelope; normalize action names (e.g., `auth.login.success`, `policy.scope.denied`, `finding.status.changed`); scrub sensitive fields from metadata.
- **Output:** Structured audit event object.
- **Validations / security rules:** Required fields: timestamp, actor, action, workspace/tenant context when applicable, outcome; never include secrets (passwords, tokens, raw Authorization headers, MFA codes); include correlation/request/job IDs for traceability.

### `logger.py`
- **Input:** Audit event object.
- **Process:** Persist event to audit store (DB table) and/or emit structured application log; ensure write happens reliably for mutating flows.
- **Output:** Persisted event reference.
- **Validations / security rules:** Append-only behavior (no in-place mutation of audit records); tolerate non-sensitive metadata only; protect against log injection by structured logging; failures to audit critical actions should fail closed or raise alerts per policy.

## 4. How It Connects
- **`app/auth/`, `app/users/`, `app/workspaces/`:** Emit identity and permission-related events.
- **`app/policies/`:** Emits scope/authorization/rate-limit allow/deny decisions (security-critical).
- **`app/projects/`, `app/jobs/`, `app/scanners/`, `app/integrations/`:** Emit scan start/stop, job transitions, import/export actions.
- **`app/findings/`, `app/evidence/`, `app/reporting/`:** Emit create/update/validate/export/download events.
- **`app/api/v1/` middleware/dependencies:** Can supply request IDs, actor IP, and user-agent context.
- **`app/models/`:** Audit events may be stored in a dedicated audit table/model (when added).

## 5. Example Flow
1. A user starts a scan from a project.
2. `projects/service.py` validates permissions and policy checks.
3. Before/after enqueueing, it calls `events.py` to build `job.enqueued` with actor, project, target count, and policy decision refs.
4. `logger.py` persists the event as an append-only audit record with request/job correlation IDs.
5. If a policy denial occurs (out-of-scope target), `policy.scope.denied` is emitted with sanitized target metadata.
6. Audit records are later queryable for compliance reporting and incident review.
