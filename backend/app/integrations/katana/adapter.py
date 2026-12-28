"""katana adapter — web crawler + URL extraction.

katana v1.9.0 uses -jsonl (not -json) for JSON Lines output.
Falls back to plain text parsing if JSON parse fails.
"""
import json
import os
import subprocess
import tempfile
import time
from typing import Any
from ..base import ToolAdapter, ToolResult


class KatanaAdapter(ToolAdapter):
    name = "katana"
    binary = "katana"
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
            for line in out.splitlines():
                if "version" in line.lower():
                    return line.strip()
            return out.splitlines()[0] if out else "unknown"
        except Exception:
            return "unknown"

    def run(self, target: str, config: dict[str, Any], *,
            timeout_sec: int = 300) -> ToolResult:
        """target: newline-separated URLs to crawl."""
        started = time.time()
        if not self.is_available():
            return ToolResult(
                tool=self.name, tool_version="not-installed",
                success=False, error="katana binary not found in PATH",
            )

        # write URLs to temp file
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                         encoding="utf-8") as f:
            f.write(target)
            urls_file = f.name

        # v1.9.0 uses -jsonl (not -json)
        args = [self.binary, "-list", urls_file, "-jsonl", "-silent"]
        args += ["-d", str(config.get("depth", 3))]
        if config.get("js_crawl", True):
            args.append("-jc")
        if config.get("headless", False):
            args.append("-hl")
        # -kf needs argument in v1.9.0 (known-files <string>)
        kf = config.get("known_files", False)
        if kf:
            # accept bool True (uses 'all') or string value
            kf_val = "all" if kf is True else str(kf)
            args += ["-kf", kf_val]
        if config.get("max_duration"):
            args += ["-timeout", str(config["max_duration"])]
        if config.get("rate_limit"):
            args += ["-rl", str(config["rate_limit"])]
        if config.get("concurrency"):
            args += ["-c", str(config["concurrency"])]
        header_name = (config.get("custom_header_name") or "").strip()
        header_value = (config.get("custom_header_value") or "").strip()
        if header_name and header_value:
            safe_name = "".join(ch for ch in header_name if ch.isalnum() or ch in "-_")[:64]
            safe_value = header_value.replace("\r", " ").replace("\n", " ")[:200]
            if safe_name:
                args += ["-H", f"{safe_name}: {safe_value}"]

        try:
            proc = subprocess.run(
                args, capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=timeout_sec, shell=False,
            )
            duration_ms = int((time.time() - started) * 1000)
            items = self._parse_output(proc.stdout)

            error = None
            if proc.returncode not in (0, 1):
                err = (proc.stderr or proc.stdout or "").strip()[:300]
                error = f"exit {proc.returncode}: {err}" if err else f"exit {proc.returncode}"

            return ToolResult(
                tool=self.name, tool_version=self.version(),
                success=proc.returncode in (0, 1),
                raw_output=proc.stdout[:5000],
                stderr=proc.stderr[:5000],
                items=items,
                duration_ms=duration_ms,
                error=error,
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
        finally:
            try:
                os.unlink(urls_file)
            except Exception:
                pass

    @staticmethod
    def _parse_output(stdout: str) -> list[dict]:
        """Parse katana -jsonl output. Falls back to plain text URL per line."""
        items = []
        seen = set()

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue

            url = ""
            method = "GET"
            status_code = None

            # try JSON first (jsonl line)
            try:
                obj = json.loads(line)
                url = obj.get("url") or obj.get("endpoint") or obj.get("request", {}).get("endpoint") or ""
                method = obj.get("method") or obj.get("request", {}).get("method") or "GET"
                resp = obj.get("response", {})
                status_code = obj.get("status_code") or (resp.get("status_code") if isinstance(resp, dict) else None)
            except json.JSONDecodeError:
                # plain text line — URL only
                if line.startswith(("http://", "https://")):
                    url = line

            if not url or url in seen:
                continue
            if not url.startswith(("http://", "https://")):
                continue
            seen.add(url)
            items.append({
                "url": url,
                "method": method,
                "source": "katana",
                "status_code": status_code,
            })

        return items
