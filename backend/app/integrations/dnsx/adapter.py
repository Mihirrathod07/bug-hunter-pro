"""Dnsx adapter — DNS toolkit."""
from typing import Any
from ..base import ToolAdapter, ToolResult


class DnsxAdapter(ToolAdapter):
    name = "dnsx"
    binary = "dnsx"
    api_based = False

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
