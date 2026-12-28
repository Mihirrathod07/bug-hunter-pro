"""SecurityTrails adapter — SecurityTrails API client."""
from typing import Any
from ..base import ToolAdapter, ToolResult


class SecurityTrailsAdapter(ToolAdapter):
    name = "securitytrails"
    binary = ""
    api_based = True

    def is_available(self) -> bool:
        # TODO: check binary / API key
        return False

    def version(self) -> str:
        return "api" if self.api_based else "unknown"

    def run(self, target: str, config: dict[str, Any], *,
            timeout_sec: int = 300) -> ToolResult:
        # TODO: implement subprocess/API call + parsing
        # IMPORTANT: caller must validate scope BEFORE calling this
        return ToolResult(
            tool=self.name,
            tool_version=self.version(),
            success=False,
            error="not implemented",
        )
