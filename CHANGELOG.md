# Changelog

All notable user-visible changes to AutoVAPT Professional / BugHunter Pro are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow semantic versioning.

## [Unreleased] — Documentation Baseline v3.0

### Added
- Complete v2.0/v3.0 specification alignment across documentation and folder READMEs (109+ READMEs with Purpose, What Goes Here, Concept/Logic, How It Connects, Example Flow).
- Full database schema (`database/DATABASE_DESIGN.md`) covering 24 core tables plus v2/v3 extension entities (`clients`, `endpoints`, `tool_runs`, `test_cases`, `retests`, policy snapshots, auth profiles, workflow recordings, decision log, asset changes).
- Security model (12 mandatory rules), scope validation pipeline, safe execution budgets, control plane, and secret/evidence data-handling specifications.
- Program policy registry, result classification, reportability guardrail, coverage matrix, web vulnerability coverage catalogue (A–N), asset graph & explainable prioritization, authenticated multi-account research, Research Academy, and integration adapter contract.
- Three-phase sequential delivery roadmap (Foundation → Web VAPT + Bug Bounty → API VAPT → Network VAPT) alongside the 12-phase `STARTER_MANIFEST.json` checklist.
- Windows setup/run guides, API documentation, testing strategy, user guide, ADRs, workflows, `CONTRIBUTING.md`.

### Changed
- Reporting READMEs now mandate the full 15-field PDF set and report quality gate.
- `config/README.md` now documents explicit example keys for all four scanner config JSON files plus v3 safe-execution budget keys.

### Status
- Code modules remain scaffold placeholders (`TODO`); no scanner is enabled until Foundation/Phase 4 scope bypass tests pass.

## [0.1.0] — Scaffold Baseline

### Added
- Initial 108-folder / 407-file project scaffold with per-folder README.md files and placeholder code modules.
