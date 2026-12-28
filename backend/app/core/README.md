# Core Infrastructure (`backend/app/core`)

## 1. PURPOSE
`backend/app/core` contains cross-cutting infrastructure used by every layer of the BugHunter Pro backend. It provides database session management, authentication primitives, RBAC permission checks, typed exceptions, structured logging, and HTTP middleware.

This folder is security-critical: it defines how identity is established (JWT), how access is authorized (RBAC), how requests are traced/logged, and how errors are safely surfaced. Domain modules and routes must rely on these primitives instead of re-implementing their own.

## 2. WHAT GOES HERE
| Path | What it will contain |
|---|---|
| `security.py` | Authentication and cryptographic helpers. Will contain: password hashing/verification (e.g., bcrypt/argon2 via passlib), JWT access/refresh token creation and decoding, token payload schema (sub, workspace_id, roles, exp, jti), `get_current_user` FastAPI dependency, refresh-token rotation/revocation hooks, and utilities for signing/validating authorization-proof references where needed. No route handlers. |
| `database.py` | Database connectivity. Will contain: SQLAlchemy engine creation from `config.py` (`DATABASE_URL`), `SessionLocal`/sessionmaker, declarative `Base` (or Base import), `get_db` FastAPI dependency that yields/commits/rolls back sessions, and health-check helpers. Used by models, services, migrations context, and tests. |
| `permissions.py` | RBAC/authorization helpers. Will define role/permission enums or constants (e.g., `workspace:read`, `project:write`, `scan:run`, `settings:admin`), workspace membership resolution, and FastAPI dependencies/factories like `require_permission("scan:run")`. Enforces deny-by-default and resource-scoped checks (user must belong to the workspace/project). |
| `exceptions.py` | Typed application exceptions and FastAPI exception handlers. Will define errors such as `UnauthorizedError`, `ForbiddenError`, `NotFoundError`, `ConflictError`, `ValidationAppError`, `ScopeViolationError`, `RateLimitExceededError`, `AuthorizationProofRequiredError`. Handlers will map them to a consistent JSON error envelope (`{error: {code, message, details, request_id}}`) without leaking stack traces or secrets. |
| `logging.py` | Structured logging setup. Will configure stdlib logging/structlog, log levels from config, JSON/console formatters, redaction filters (tokens, passwords, secrets), and helpers to bind request context (request_id, user_id, workspace_id, job_id). |
| `middleware.py` | FastAPI/Starlette middleware. Will include: request ID injection, request/response timing logs, CORS configuration hook (or wiring support), security headers, and optional rate-limit/request-size guards. Ensures every request gets a traceable ID propagated to logs and error responses. |
| `README.md` | This file; describes core infrastructure responsibilities and contracts. |

## 3. CONCEPT/LOGIC
### `security.py`
- **Input**: raw password, JWT bearer token, token claims, settings (secret, algorithm, TTLs).
- **Process**: hash/verify passwords; encode JWTs with expiry and identity claims; decode/validate signature and expiry; load current user from DB/session.
- **Output**: password hash/boolean, signed tokens, authenticated user context.
- **Validations / security rules**: reject expired/invalid/malformed tokens; use constant-time password verification; never log secrets or raw tokens; short-lived access tokens + refresh rotation; lock/disable checks on user status.

### `database.py`
- **Input**: `DATABASE_URL` and SQLAlchemy model metadata.
- **Process**: create engine/session factory; provide per-request session dependency; commit on success, rollback on exception, always close.
- **Output**: DB session, engine, Base metadata.
- **Validations / security rules**: no raw SQL string interpolation; use parameterized ORM/SQL; sensible pool/timeouts; separate test DB config.

### `permissions.py`
- **Input**: current user, requested permission, target resource (workspace/project/id).
- **Process**: resolve membership/roles; evaluate permission matrix; raise forbidden when missing.
- **Output**: allow (pass-through) or `ForbiddenError`.
- **Validations / security rules**: deny by default; workspace isolation (no cross-workspace access by ID); admin-only actions explicitly gated; permission checks run before service mutation.

### `exceptions.py`
- **Input**: raised domain/core exceptions or unhandled errors.
- **Process**: map to HTTP status codes and stable error codes; attach request_id; log server-side details.
- **Output**: safe JSON error response.
- **Validations / security rules**: never expose stack traces/internal SQL; 401 for unauthenticated, 403 for unauthorized/scope violation, 429 for rate limit, 422 for validation.

### `logging.py`
- **Input**: log events, context fields, config.
- **Process**: format/emit structured logs; redact sensitive keys.
- **Output**: traceable log records.
- **Validations / security rules**: redact `Authorization`, passwords, tokens, secrets; include request_id/job_id for correlation.

### `middleware.py`
- **Input**: incoming HTTP request/response cycle.
- **Process**: assign/propagate `X-Request-ID`, time requests, log outcomes, apply security headers.
- **Output**: response with tracing headers; contextual logs.
- **Validations / security rules**: do not trust client-supplied request IDs without sanitization; enforce request size limits where configured; preserve CORS allowlist from config.

## 4. HOW IT CONNECTS
- **`app/main.py`** imports `logging.py`, `middleware.py`, `exceptions.py`, and `database.py` to wire the app.
- **`app/api/routes/*`** use `security.py` (`get_current_user`) and `permissions.py` (`require_permission`) as FastAPI dependencies.
- **`app/models/*` and domain services** import `database.py` Base/session patterns.
- **`app/policies/*` and `app/jobs/*`** raise/use `exceptions.py` types (e.g., `ScopeViolationError`, `RateLimitExceededError`) and `logging.py` context.
- **`app/audit/`** consumes request/user context produced by middleware/security.
- **`tests/`** override `get_db` and auth dependencies to use test fixtures.

## 5. EXAMPLE FLOW
1. A request arrives at the FastAPI app; `middleware.py` assigns a `request_id` and starts a timer.
2. The route dependency calls `security.py.get_current_user`, which decodes the JWT and loads the user via a `database.py` session.
3. `permissions.py.require_permission("scan:run")` checks workspace membership and role; it raises `ForbiddenError` if missing.
4. The route/service runs; on a scope breach it raises `ScopeViolationError` from `exceptions.py`.
5. The exception handler returns a safe JSON error with `request_id`, while `logging.py` records the full structured server-side context (redacted) for audit/debugging.
