# ADR-002: Shared Foundation + Three Sequential Engine Phases

- **Status:** Accepted
- **Date:** 2026-12-22
- **Related:** `docs/THREE_PHASE_ROADMAP.md`, `docs/DEVELOPMENT_ROADMAP.md`, `STARTER_MANIFEST.json`

## Context
The product must ultimately cover Web, API, and Network assessment, and also serve as a bug bounty research workbench. Building three scanner projects in parallel would duplicate scope logic, findings, evidence, coverage, and reporting, and risk shipping scanning before safety controls exist.

## Decision
Build the **shared foundation once** (auth/RBAC, program/policy registry, central scope engine, asset/endpoint inventory, job orchestration, findings, evidence, coverage matrix, audit, reporting framework, shared UI shell) and then deliver engines sequentially:
1. **Phase 1 — Complete Web VAPT + Bug Bounty Research** (deepest: full vulnerability coverage catalogue, authenticated/multi-account testing, workbench, coverage matrix, reportability, Research Academy).
2. **Phase 2 — Complete API VAPT** (OpenAPI/Postman import, REST/GraphQL, BOLA/BFLA, token lifecycle, API coverage/reporting).
3. **Phase 3 — Complete Network VAPT** (explicit IP/CIDR authorization, safe Nmap adapter/XML import, TLS/service review, combined reports).

A phase is complete only when its results can be reviewed, verified, evidenced, triaged, tracked, retested, and reported. `STARTER_MANIFEST.json` keeps the detailed 12-phase checklist while `delivery_phases` tracks this three-phase sequencing.

## Consequences
- **Positive:** one reliable source of assessment data; safety controls proven before scanning; deeper Phase 1 Web/Bug Bounty quality.
- **Negative:** API and Network capabilities arrive later; roadmap communication must make sequencing explicit.

## Alternatives Considered
Parallel engine development (rejected: duplication and safety risk); separate databases per engine (rejected: breaks shared history and correlation).

## Verification
Foundation exit criterion: a researcher can create an authorized project, validate scope, store assets, run controlled jobs, and prove with tests that out-of-scope requests are blocked before active scanning is enabled. Each phase has explicit exit gates in `docs/THREE_PHASE_ROADMAP.md`.
