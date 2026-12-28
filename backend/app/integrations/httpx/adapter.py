"""httpx adapter — HTTP/HTTPS probing + tech detection.

Uses httpx binary with -json output (NDJSON).
Scope validation happens BEFORE run() — caller's responsibility.
"""
import json
import subprocess
import time
from typing import Any

from ..base import ToolAdapter, ToolResult


class HttpxAdapter(ToolAdapter):
    name = "httpx"
    binary = "httpx"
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
        """Run httpx against a single URL or newline-separated list.

        target: one URL OR newline-separated URLs
        config keys:
          status_codes      — bool (default True)
          title             — bool (default True)
          tech_detect       — bool (default True)
          follow_redirects  — bool (default True)
          max_redirects     — int (default 5)
          tls_grab          — bool (default False)
          timeout_sec       — int (default 10, per-request)
          rate_limit        — int (default 50, requests per second)
          threads           — int (default 50)
        """
        started = time.time()
        if not self.is_available():
            return ToolResult(
                tool=self.name, tool_version="not-installed",
                success=False, error="httpx binary not found in PATH",
            )

        args = [self.binary, "-json", "-silent"]
        if config.get("status_codes", True):
            args.append("-status-code")
        if config.get("title", True):
            args.append("-title")
        if config.get("tech_detect", True):
            args.append("-tech-detect")
        if config.get("follow_redirects", True):
            args.append("-follow-redirects")
        if config.get("max_redirects"):
            args += ["-max-redirects", str(config["max_redirects"])]
        if config.get("tls_grab", False):
            args.append("-tls-grab")
        if config.get("threads"):
            args += ["-threads", str(config["threads"])]
        if config.get("rate_limit"):
            args += ["-rate-limit", str(config["rate_limit"])]
        if config.get("timeout_sec"):
            args += ["-timeout", str(config["timeout_sec"])]
        # Optional custom header (e.g. X-BugBounty: <username> for VDP programs)
        header_name = (config.get("custom_header_name") or "").strip()
        header_value = (config.get("custom_header_value") or "").strip()
        if header_name and header_value:
            safe_name = "".join(ch for ch in header_name if ch.isalnum() or ch in "-_")[:64]
            safe_value = header_value.replace("\r", " ").replace("\n", " ")[:200]
            if safe_name:
                args += ["-H", f"{safe_name}: {safe_value}"]

        # httpx reads URLs from stdin when no -l flag
        try:
            proc = subprocess.run(
                args, input=target, capture_output=True, text=True, encoding='utf-8', errors='replace',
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
        """Parse httpx -json NDJSON → normalized items.

        Each line example:
        {"timestamp":"...","url":"https://example.com","status_code":200,
         "title":"Example Domain","tech":["nginx","Cloudflare"],
         "tls":{"subject_cn":"example.com","issuer_dn":"..."},
         "header":{"server":"nginx"}, "content_length":1256,
         "host":"example.com","port":"443","scheme":"https"}
        """
        items: list[dict] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            url = obj.get("url", "")
            if not url:
                continue

            # normalize headers: httpx emits list-of-{name,value} or dict
            headers = obj.get("header") or obj.get("headers") or {}
            if isinstance(headers, list):
                headers = {h.get("name", "").lower(): h.get("value", "")
                           for h in headers if isinstance(h, dict)}

            tls = obj.get("tls") or {}

            items.append({
                "url": url,
                "final_url": obj.get("final_url") or url,
                "host": (obj.get("host") or "").lower(),
                "scheme": obj.get("scheme", ""),
                "port": str(obj.get("port", "")),
                "status_code": obj.get("status_code"),
                "title": (obj.get("title") or "")[:500],
                "content_type": obj.get("content_type", ""),
                "content_length": obj.get("content_length"),
                "server": obj.get("webserver")
                          or (headers.get("server") if isinstance(headers, dict) else ""),
                "headers": headers if isinstance(headers, dict) else {},
                "tech": obj.get("tech") or [],
                "tls": {
                    "subject_cn": tls.get("subject_cn", ""),
                    "issuer_dn": tls.get("issuer_dn", ""),
                    "not_before": tls.get("not_before", ""),
                    "not_after": tls.get("not_after", ""),
                    "fingerprint_sha256": tls.get("fingerprint_sha256", ""),
                },
                "source": "httpx",
            })
        return items