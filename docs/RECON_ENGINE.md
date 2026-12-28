# Recon Engine

Architecture and components of the recon engine.

## Layers
- Adapters (`integrations/`) — external tool contracts
- Modules (`scanners/recon/`) — one per recon capability
- Services (`services/`) — orchestration + persistence
- Policies (`policies/`) — scope validation (exists)
- Jobs (`jobs/`) — scheduling + worker (exists)

## Flow
1. User selects modules + config for a project
2. Job created → snapshot scope frozen
3. Each module runs → adapter → normalized items
4. Items persisted → asset correlation → dedupe
5. Results surfaced via API + dashboard
