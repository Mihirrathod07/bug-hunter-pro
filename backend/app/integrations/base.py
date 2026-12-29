"""Base adapter interface for all external tool integrations.

Every tool adapter (subfinder, httpx, nuclei, ...) inherits from ToolAdapter.
Scope validation happens BEFORE run() is called - adapter never touches network.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolResult:
    """Normalized result returned by any adapter."""
    tool: str
    tool_version: str
    success: bool
    raw_output: str = ""
    stderr: str = ""
    items: list[dict] = field(default_factory=list)
    duration_ms: int = 0
    error: str | None = None


class ToolAdapter(ABC):
    """Contract every external tool adapter must implement."""

    name: str = "base"
    binary: str | None = None
    api_based: bool = False

    @abstractmethod
    def is_available(self) -> bool:
        """True if binary exists / API key configured."""

    @abstractmethod
    def version(self) -> str:
        """Return tool version string, or 'api' for API-based tools."""

    @abstractmethod
    def run(self, target: str, config: dict[str, Any], *,
            timeout_sec: int = 300) -> ToolResult:
        """Execute against a target. Scope validation MUST happen before this call."""

    def _check_binary(self) -> bool:
        import shutil
        return bool(self.binary and shutil.which(self.binary))


# ── Prefer RECON_TOOLS_DIR over venv PATH ──
# Force tools dir to be FIRST entry in PATH — venv activates and
# prepends .venv\Scripts which contains a Python `httpx` CLI conflicting
# with ProjectDiscovery httpx. Prepend tools dir AFTER venv activation.
import os as _os
_TOOLS_DIR = _os.environ.get("RECON_TOOLS_DIR", r"C:\tools\recon")
if _os.path.isdir(_TOOLS_DIR):
    _parts = [p for p in _os.environ.get("PATH", "").split(_os.pathsep) if p]
    # remove any existing occurrence (case-insensitive on Windows)
    _tools_lower = _TOOLS_DIR.lower()
    _parts = [p for p in _parts if p.lower() != _tools_lower]
    # prepend at the very front
    _os.environ["PATH"] = _os.pathsep.join([_TOOLS_DIR] + _parts)
