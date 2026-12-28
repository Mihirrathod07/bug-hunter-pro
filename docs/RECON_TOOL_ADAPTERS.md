# Recon Tool Adapters

Contract for all external tool integrations.

## Base interface — `integrations/base.py`
- `ToolAdapter.is_available()` → bool
- `ToolAdapter.version()` → str
- `ToolAdapter.run(target, config, timeout_sec)` → ToolResult

## Requirements
- Never bypass scope validation (caller's job)
- Use `subprocess` with arg lists (no `shell=True`)
- Handle timeouts, failures gracefully
- Capture stdout + stderr
- Record execution metadata (tool_execution model)
- Support enable/disable per tool

## Adapters to implement
subfinder, amass, httpx, katana, gau, dnsx, crtsh, securitytrails
burp, nmap, nuclei, zap (already have folders — fill in)
