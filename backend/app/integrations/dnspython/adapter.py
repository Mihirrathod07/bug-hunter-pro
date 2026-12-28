"""DNSPython adapter — v3: bypass Resolver, use dns.query directly.

Why v3:
  System DNS config on Windows can contain invalid hostnames
  (e.g. computer name with emoji — 'mr[heart]'). dnspython's
  Resolver class internally touches system config even with
  configure=False in some paths. Fix: build query with
  dns.message.make_query(), send with dns.query.udp() directly.
  Zero system config reads.

Default nameservers: 1.1.1.1, 8.8.8.8 (public DNS).
Explicit: config["resolvers"] = ["1.1.1.1", ...] to override.
"""
import ipaddress
import time
from typing import Any
from ..base import ToolAdapter, ToolResult


PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8"]


class DNSPythonAdapter(ToolAdapter):
    name = "dnspython"
    binary = None
    api_based = True

    DEFAULT_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]

    def is_available(self) -> bool:
        try:
            import dns.message
            import dns.query
            return True
        except ImportError:
            return False

    def version(self) -> str:
        try:
            import dns
            return f"dnspython {getattr(dns, '__version__', 'unknown')}"
        except ImportError:
            return "not-installed"

    def run(self, hostname: str, config: dict[str, Any], *,
            timeout_sec: int = 30) -> ToolResult:
        started = time.time()
        if not self.is_available():
            return ToolResult(
                tool=self.name, tool_version="not-installed",
                success=False,
                error="dnspython not installed. Run: pip install dnspython",
            )

        hostname = hostname.strip().lower().rstrip(".")
        record_types = config.get("record_types", self.DEFAULT_TYPES)
        explicit_resolvers = config.get("resolvers") or None
        per_query_timeout = config.get("query_timeout", 5)

        nameservers = self._pick_nameservers(explicit_resolvers)

        records: dict[str, list[str]] = {}
        errors: list[str] = []
        is_nxdomain = False

        for rtype in record_types:
            result = self._query_dns(hostname, rtype, nameservers, per_query_timeout)
            status = result["status"]
            answers = result["answers"]

            if status == "NXDOMAIN":
                is_nxdomain = True
                errors.append("NXDOMAIN")
                break
            elif status == "OK":
                if answers:
                    records[rtype] = answers
            elif status.startswith("TIMEOUT"):
                errors.append(f"{rtype}: timeout")
            elif status.startswith("RCODE_"):
                # non-NOERROR / non-NXDOMAIN rcodes — rare
                pass
            elif status.startswith("ALL_FAILED"):
                errors.append(f"{rtype}: {status}")
            else:
                errors.append(f"{rtype}: {status}")

        duration_ms = int((time.time() - started) * 1000)
        ips = records.get("A", []) + records.get("AAAA", [])
        resolved = bool(ips)

        item = {
            "hostname": hostname,
            "resolved": resolved,
            "ips": ips,
            "records": records,
            "is_nxdomain": is_nxdomain,
            "query_time_ms": duration_ms,
            "resolver": ",".join(nameservers),
            "source": self.name,
        }

        return ToolResult(
            tool=self.name,
            tool_version=self.version(),
            success=True,
            items=[item] if (resolved or records) else [],
            duration_ms=duration_ms,
            error="; ".join(errors) if errors and not records else None,
        )

    @staticmethod
    def _pick_nameservers(explicit):
        """Return validated IP-only nameservers. Public DNS by default."""
        if explicit:
            valid = DNSPythonAdapter._filter_ips(explicit)
            if valid:
                return valid
        return list(PUBLIC_RESOLVERS)

    @staticmethod
    def _filter_ips(nameservers):
        valid = []
        for ns in nameservers:
            ns = str(ns).strip()
            if not ns:
                continue
            try:
                ipaddress.ip_address(ns)
                valid.append(ns)
            except ValueError:
                pass
        return valid

    @staticmethod
    def _query_dns(hostname, rtype, nameservers, timeout):
        """Build query + send UDP directly. No Resolver, no system config."""
        import dns.message
        import dns.query
        import dns.rcode
        import dns.exception

        try:
            query = dns.message.make_query(hostname, rtype)
        except Exception as e:
            return {"status": f"QUERY_ERROR: {type(e).__name__}", "answers": []}

        last_error = None
        for ns in nameservers:
            try:
                try:
                    response = dns.query.udp(query, ns, timeout=timeout)
                except dns.message.Truncated:
                    response = dns.query.tcp(query, ns, timeout=timeout)

                rcode = response.rcode()
                if rcode == dns.rcode.NXDOMAIN:
                    return {"status": "NXDOMAIN", "answers": []}

                answers = []
                for rrset in response.answer:
                    for rdata in rrset:
                        answers.append(str(rdata))

                if rcode == dns.rcode.NOERROR:
                    return {"status": "OK", "answers": answers}
                return {"status": f"RCODE_{rcode}", "answers": answers}

            except dns.exception.Timeout:
                last_error = f"TIMEOUT:{ns}"
                continue
            except Exception as e:
                last_error = f"{ns}:{type(e).__name__}"
                continue

        return {"status": f"ALL_FAILED:{last_error}", "answers": []}
