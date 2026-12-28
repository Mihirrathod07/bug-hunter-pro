# Bug Bounty Program Intelligence & Policy Registry (v3 §17)

## 1. Purpose

The **Programs** area is separate from generic client projects. Each HackerOne/Bugcrowd/Intigriti/private program has its own rules, exclusions, eligible vulnerability classes, rate limits, account rules, safe-harbor language, and disclosure instructions. Treating policies as immutable, versioned snapshots makes every scope and reportability decision reproducible.

## 2. Data Stored per Program

- Official policy URL, organization, program type (`public`, `private`, `invite-only`, `internal`).
- Policy text/snapshot, capture timestamp, content hash, source confidence.
- In-scope assets and explicit exclusions (normalized into `scope_targets` / `excluded_targets`).
- Eligible and prohibited vulnerability classes and prohibited actions.
- Rate limits, concurrency, testing windows, maintenance windows.
- Allowed account types and account-creation rules.
- Safe-harbor language as displayed by the program.
- Duplicate, severity, and disclosure rules; report instructions.
- Program status, policy review history, and immutable snapshot diffs.
- Attachments (scope documents, rules of engagement) stored securely in `storage/` with hash.

Implementation: `backend/app/programs/{models,policy_parser,scope_parser,service}.py`, `backend/app/models/program.py`, `database/DATABASE_DESIGN.md` (`programs`, `program_policy_versions`, `policy_snapshots`), `frontend/src/features/programs/*`.

## 3. Policy Import and Review Workflow

1. **Import:** paste policy text or import supported structured scope files (CSV/JSON) in `ProgramPolicy.tsx` / `ScopeOverview.tsx`.
2. **Extraction:** `programs/policy_parser.py` extracts candidate domains, URLs, IP ranges, exclusions, prohibited actions, rate limits, and report instructions; `scope_parser.py` normalizes patterns and checks wildcard boundaries.
3. **Side-by-side review:** display extracted rules next to source text; mark uncertain, conflicting, or ambiguous rules for human review. Never silently authorize a discovered asset.
4. **Explicit approval:** researcher reviews and explicitly activates rules; approval status, owner, and expiry are recorded.
5. **Immutable snapshots:** each approved policy version is append-only with capture timestamp and content hash; show diffs between snapshots (`policy_snapshot_diff`).
6. **Policy change handling:** after material scope/policy changes, `jobs/scheduler.py` pauses affected scheduled jobs and requires review before resuming; active jobs record the snapshot they started under, and `policies/*` re-checks against the current snapshot before each request.
7. **No platform bypass:** import/analysis never bypasses platform controls and never submits reports automatically.

## 4. Program-Specific Reportability Checks

For each finding, evaluate the selected approved policy snapshot for:
- Asset eligibility (inclusion/exclusion/conditional scope).
- Vulnerability-class eligibility and impact thresholds.
- Account requirements and preconditions.
- Duplicate guidance and known-issue status.
- Safe reproduction limits and evidence rules.

Display **guidance labels only**: `Likely eligible`, `Likely excluded`, or `Unclear`, with the reason and policy reference. Never guarantee acceptance or payment (`docs/RESULT_CLASSIFICATION.md`, `docs/decisions/ADR-003-reportability-guardrail.md`).

## 5. API and Data Contract (Planned v3 Endpoints)

See `docs/API_DOCUMENTATION.md` §5 for `POST /programs/{id}/policies/import`, `GET /programs/{id}/policies`, `GET /programs/{id}/policies/diff`, `POST /programs/{id}/policies/{version}/activate`, `POST /projects/{id}/reportability-check`, and `GET /projects/{id}/policy-decisions`.

## 6. Security Rules

Policy snapshots are immutable and workspace-scoped; extraction is advisory until approved; deny wins when snapshots conflict or are ambiguous; every approval/activation/change emits an `audit_logs` event with actor and policy hash; no raw secrets or third-party tokens are stored with policy text.
