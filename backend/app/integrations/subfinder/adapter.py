"""Subfinder adapter — passive subdomain enumeration.

Uses subfinder binary with JSON output (NDJSON).
Scope validation happens BEFORE run() — caller's responsibility.
"""
import json
import shutil
import subprocess
import time
from typing import Any

from ..base import ToolAdapter, ToolResult


class SubfinderAdapter(ToolAdapter):
    name = "subfinder"
    binary = "subfinder"
    api_based = False

    def is_available(self) -> bool:
        return self._check_binary()

    def version(self) -> str:
        if not self.is_available():
            return "not-installed"
        try:
            r = subprocess.run(
                [self.binary, "-version"],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=10, shell=False,
            )
            out = (r.stdout or r.stderr or "").strip()
            # first line usually has "subfinder version X.Y.Z"
            for line in out.splitlines():
                if "version" in line.lower():
                    return line.strip()
            return out.splitlines()[0] if out else "unknown"
        except Exception:
            return "unknown"

    def run(self, target: str, config: dict[str, Any], *,
            timeout_sec: int = 300) -> ToolResult:
        started = time.time()
        if not self.is_available():
            return ToolResult(
                tool=self.name, tool_version="not-installed",
                success=False, error="subfinder binary not found in PATH",
            )

        args = [self.binary, "-d", target, "-silent", "-json"]
        if config.get("providers"):
            args += ["-all"]  # use all passive sources
        if config.get("recursive"):
            args += ["-recursive"]

        try:
            proc = subprocess.run(
                args, capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=timeout_sec, shell=False,
            )
            duration_ms = int((time.time() - started) * 1000)
            items = self._parse_output(proc.stdout)
            return ToolResult(
                tool=self.name, tool_version=self.version(),
                success=proc.returncode == 0,
                raw_output=proc.stdout[:10000],
                stderr=proc.stderr[:5000],
                items=items,
                duration_ms=duration_ms,
                error=None if proc.returncode == 0 else f"exit code {proc.returncode}",
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool=self.name, tool_version=self.version(),
                success=False,
                duration_ms=int((time.time() - started) * 1000),
                error=f"timeout after {timeout_sec}s",
            )
        except FileNotFoundError:
            return ToolResult(
                tool=self.name, tool_version="not-installed",
                success=False, error="binary missing",
            )
        except Exception as e:
            return ToolResult(
                tool=self.name, tool_version=self.version(),
                success=False,
                duration_ms=int((time.time() - started) * 1000),
                error=f"{type(e).__name__}: {e}",
            )

    @staticmethod
    def _parse_output(stdout: str) -> list[dict]:
        """Parse subfinder NDJSON output → normalized items.

        subfinder -json emits one JSON object per line:
        {"host": "api.example.com", "input": "example.com", "source": "crtsh"}
        """
        items: list[dict] = []
        seen: set[str] = set()
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = obj.get("host") or obj.get("hostname")
            if not host or host in seen:
                continue
            seen.add(host)
            items.append({
                "hostname": host.lower().rstrip("."),
                "source": obj.get("source") or "subfinder",
                "input": obj.get("input", ""),
            })
        return items