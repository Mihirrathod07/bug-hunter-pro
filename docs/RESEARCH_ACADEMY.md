# Research Academy & Isolated Lab Mode (v3 §27)

## 1. Purpose

The Research Academy (`frontend/src/features/learning-lab/*`) builds researcher skill in a **completely isolated Lab Mode** using deliberately vulnerable local labs, safe fixtures, and synthetic applications. **Lab permissions never transfer to public targets.**

## 2. Guided Learning Paths
- Web, API, authentication, authorization, and business-logic paths.
- Prerequisites, concepts, diagrams, exercises, hints, and detailed explanations.
- False-positive and evidence-quality exercises (distinguishing signal from noise).
- Report-writing practice using the same finding/report templates as real engagements.
- Personal methodology/notes library attached to the researcher account.
- Skill progress based on **demonstrated lab tasks and report quality**, not arbitrary point counts.

## 3. Lab Isolation Controls
- Lab targets are local-only synthetic services; `policies/*` explicitly labels lab scope and forbids exporting lab credentials or targets into engagement scopes.
- Lab data is separate from engagement data; no real customer data, secrets, or tokens.
- Lab jobs run with the same safe execution budgets, timeouts, cancellation, and audit controls (`docs/SAFE_EXECUTION_BUDGETS.md`).

## 4. AI Assistance Rules
AI assistance may explain captured evidence, suggest hypotheses, and draft report text, but must:
- Label uncertainty explicitly.
- Reference the underlying evidence for every claim.
- Require human confirmation before changing finding status, severity, or reportability.
- **Never** silently expand scope, never autonomously perform high-impact actions, and never auto-submit reports.
- Never claim guaranteed vulnerabilities, bounties, or \"target is secure\" conclusions.

## 5. Code and Data References
`frontend/src/features/learning-lab/{LearningDashboard,OWASPLearning,PracticeLabs,VulnerabilityGuides}.tsx`, `backend/app/policies/*` (lab scope boundary), `docs/WEB_VULNERABILITY_CATALOGUE.md`, `docs/RESULT_CLASSIFICATION.md`.
