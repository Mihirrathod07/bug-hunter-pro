# Httpx Adapter

HTTP/HTTPS probing + tech detection.

## Status
Placeholder — implementation pending.

## Contract
- Inherits from `ToolAdapter` (see `integrations/base.py`)
- Scope validation happens BEFORE `run()` — caller's responsibility
- Use `subprocess` with arg lists (never `shell=True`)
- Handle timeouts, failures gracefully
- Record execution in `tool_execution` table
