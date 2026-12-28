# Frontend Tests

## PURPOSE
`tests/frontend/` holds cross-cutting frontend test suites verifying UI rendering, routing, state flows, form validation, API service contracts, and security-safe rendering in the React/TypeScript application. These complement any component-local tests by focusing on assembled user journeys.

## WHAT GOES HERE
- `README.md` — this document.
- Planned test files in later phases: `routes.test.tsx` (guarded routes/RBAC navigation), `auth-flow.test.tsx`, `scope-confirmation.test.tsx`, `api-client.test.ts` (JWT refresh/error handling), `websocket.test.ts` (progress stream reconnection), `a11y.test.tsx`, and fixture/mock helpers under `__mocks__/`.

## CONCEPT/LOGIC
- **Input**: mocked `/api/v1` responses from `frontend/src/services/api.ts`, fixture users/projects/findings/scope records, and simulated user events (clicks, form input, uploads).
- **Process**: render feature pages from `frontend/src/features/*` within providers from `frontend/src/app/providers.tsx`, stub network/WebSocket calls, simulate interactions, and assert on visible UI, dispatched requests, and error/empty/loading states.
- **Output**: test results/coverage in `artifacts/test-reports/`, failing fast on broken flows before backend integration.
- **Validations / security rules**: never embed real JWTs/credentials in fixtures; assert that dangerous content (payload strings, target URLs, finding evidence) is rendered as text, not raw HTML; verify RBAC hides/guards privileged actions and that scan buttons require explicit scope confirmation; mock data uses RFC 5737 / `example.com` addresses only.

## HOW IT CONNECTS
- Imports components/features from `frontend/src/app/*`, `components/*`, `features/*`, `services/*`, `context/*`, and `store/*`.
- Mirrors API contracts documented in `docs/API_DOCUMENTATION.md` and implemented by `backend/app/api/routes/*`.
- Complements end-to-end checks in `tests/integration/` and `tests/security/`.

## EXAMPLE FLOW
1. Test harness loads providers and mounts `Login.tsx` with a mocked auth service.
2. Simulated valid credentials trigger a mocked `/api/v1/auth/login` response; assertions verify token handling and redirect to `Dashboard.tsx`.
3. Test navigates to `XSSAnalysis.tsx`, mocks a job response, and confirms scope warning + job trigger behavior.
4. Test asserts a malicious payload string is escaped (no injected DOM nodes) and that an out-of-scope target cannot be submitted client-side without backend rejection handling.
5. Results are written to `artifacts/test-reports/` for CI.
