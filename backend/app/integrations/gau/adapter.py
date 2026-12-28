"""gau adapter — historical URL discovery.

Uses gau binary to pull URLs from Wayback, CommonCrawl, AlienVault, etc.
JSON output preferred; falls back to plain-line output.
"""
import json
import subprocess
import time
from typing import Any
from ..base import ToolAdapter, ToolResult


class GauAdapter(ToolAdapter):
    name = "gau"
    binary = "gau"
    api_based = False

    def is_available(self) -> bool:
        return self._check_binary()

    def version(self) -> str:
        if not self.is_available():
            return "not-installed"
        try:
            r = subprocess.run(
                [self.binary, "--version"],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=10, shell=False,
            )
            out = (r.stdout or r.stderr or "").strip()
            return out.splitlines()[0] if out else "unknown"
        except Exception:
            return "unknown"

    def run(self, target: str, config: dict[str, Any], *,
            timeout_sec: int = 300) -> ToolResult:
        started = time.time()
        if not self.is_available():
            return ToolResult(
                tool=self.name, tool_version="not-installed",
                success=False, error="gau binary not found in PATH",
            )

        args = [self.binary, "--json", "--threads", str(config.get("threads", 2))]
        args += ["--timeout", str(config.get("provider_timeout", 10))]
        args += ["--retries", str(config.get("retries", 1))]
        if config.get("subs", True):
            args.append("--subs")
        if config.get("providers"):
            args += ["--providers", ",".join(config["providers"])]
        if config.get("blacklist"):
            args += ["--blacklist", config["blacklist"]]
        args.append(target)

        try:
            proc = subprocess.run(
                args, capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=timeout_sec, shell=False,
            )
            duration_ms = int((time.time() - started) * 1000)
            items = self._parse_output(proc.stdout)
            return ToolResult(
                tool=self.name, tool_version=self.version(),
                success=proc.returncode in (0, 1),  # 1 = no results
                raw_output=proc.stdout[:5000],
                stderr=proc.stderr[:5000],
                items=items,
                duration_ms=duration_ms,
                error=None if proc.returncode in (0, 1) else f"exit {proc.returncode}",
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
        items = []
        seen = set()
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            url = ""
            source = "gau"
            try:
                obj = json.loads(line)
                url = obj.get("url", "")
                source = obj.get("source", "gau")
            except json.JSONDecodeError:
                url = line
            if not url or url in seen:
                continue
            if not url.startswith(("http://", "https://")):
                continue
            seen.add(url)
            items.append({"url": url, "source": source, "method": "GET"})
        return items
