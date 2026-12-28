"""Amass adapter — passive + active DNS enumeration.

Uses amass binary with JSON output.
Scope validation happens BEFORE run() — caller's responsibility.
"""
import json
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from ..base import ToolAdapter, ToolResult


class AmassAdapter(ToolAdapter):
    name = "amass"
    binary = "amass"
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
            return out.splitlines()[0] if out else "unknown"
        except Exception:
            return "unknown"

    def run(self, target: str, config: dict[str, Any], *,
            timeout_sec: int = 600) -> ToolResult:
        """Run amass enum against a domain.

        config keys:
          passive       — bool (default True) — passive-only mode
          timeout_min   — int (default 10) — amass internal timeout
          sources       — list — specific sources (optional)
        """
        started = time.time()
        if not self.is_available():
            return ToolResult(
                tool=self.name, tool_version="not-installed",
                success=False, error="amass binary not found in PATH",
            )

        # amass writes results to -o file — use temp dir
        with TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "amass.json"
            args = [
                self.binary, "enum",
                "-d", target,
                "-json", str(out_file),
                "-timeout", str(config.get("timeout_min", 5)),
            ]
            if config.get("passive", True):
                args.append("-passive")
            if config.get("sources"):
                args += ["-active"]
                for s in config["sources"]:
                    args += ["-include", s]

            try:
                proc = subprocess.run(
                    args, capture_output=True, text=True, encoding='utf-8', errors='replace',
                    timeout=timeout_sec, shell=False,
                )
                duration_ms = int((time.time() - started) * 1000)
                items = self._parse_output(out_file)
                return ToolResult(
                    tool=self.name, tool_version=self.version(),
                    success=proc.returncode in (0, 1),  # amass returns 1 when no results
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
    def _parse_output(out_file: Path) -> list[dict]:
        """Parse amass JSON output → normalized items.

        amass writes one JSON object per asset:
        {"name":"api.example.com","domain":"example.com","addresses":[...],"sources":["crtsh"]}
        """
        items: list[dict] = []
        seen: set[str] = set()
        if not out_file.exists():
            return items

        try:
            with out_file.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    hostname = (obj.get("name") or "").strip().lower().rstrip(".")
                    if not hostname or hostname in seen:
                        continue
                    seen.add(hostname)
                    items.append({
                        "hostname": hostname,
                        "domain": obj.get("domain", ""),
                        "addresses": obj.get("addresses") or [],
                        "sources": obj.get("sources") or ["amass"],
                        "source": "amass",
                    })
        except Exception:
            pass
        return items