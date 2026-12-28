import socket
import ssl
import ipaddress
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, Any, List

MAX_NETWORK_PORTS_PER_SCAN = 10


def _issue(title, category, severity, cvss, affected_url="", evidence="", impact="", remediation="", confidence="medium"):
    return {
        "title": title, "category": category, "severity": severity, "cvss": cvss,
        "affected_url": affected_url, "parameter": "", "payload": "", "evidence": evidence,
        "impact": impact, "remediation": remediation, "confidence": confidence
    }


def resolve_host(target: str):
    # accept URL or host
    host = target
    parsed = urlparse(target)
    if parsed.hostname:
        host = parsed.hostname
    port = parsed.port
    scheme = parsed.scheme
    return host, port, scheme


def scan_tcp_ports(pinned_ip: str, ports: List[int], timeout=0.6):
    open_ports = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            res = s.connect_ex((pinned_ip, p))
            if res == 0:
                open_ports.append({"port": p})
        except Exception:
            pass
        finally:
            try: s.close()
            except Exception: pass
    return open_ports


def check_tls(host: str, pinned_ip: str, port: int = 443) -> Dict[str, Any]:
    info = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((pinned_ip, port), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                info["tls_version"] = ssock.version()
                info["cipher"] = ssock.cipher()[0] if ssock.cipher() else ""
                # expiry
                not_after = cert.get("notAfter")
                if not_after:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    info["cert_not_after"] = expiry.isoformat() + "Z"
                    info["cert_days_left"] = (expiry - datetime.utcnow()).days
                info["subject"] = cert.get("subject")
                info["issuer"] = cert.get("issuer")
    except Exception as e:
        info["error"] = str(e)
    return info


def run_network_scan(target: str, ports: List[int], pinned_ip: str) -> Dict[str, Any]:
    host, _explicit_port, _scheme = resolve_host(target)
    issues: List[Dict[str, Any]] = []
    if not host:
        return {"issues": [_issue("Invalid target", "Validation", "info", 0.0, target, "No host parsed")], "open_ports": [], "summary": "Invalid target"}

    try:
        ip = ipaddress.IPv4Address(pinned_ip)
    except ipaddress.AddressValueError as exc:
        raise ValueError("Network scan requires a validated pinned IPv4 address") from exc
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        raise ValueError("Pinned network target is not an allowed unicast IPv4 address")
    if not ip.is_global and not ip.is_private:
        raise ValueError("Pinned network target is not an allowed unicast IPv4 address")
    if not isinstance(ports, list) or not ports or len(ports) > MAX_NETWORK_PORTS_PER_SCAN:
        raise ValueError(f"Network scans require 1 to {MAX_NETWORK_PORTS_PER_SCAN} explicit TCP ports")
    if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ports):
        raise ValueError("Network ports must be integers between 1 and 65535")
    if len(set(ports)) != len(ports):
        raise ValueError("Network port list must not contain duplicates")

    pinned_ip = str(ip)
    open_ports = scan_tcp_ports(pinned_ip, ports)
    open_port_nums = [p["port"] for p in open_ports]

    # basic risk heuristics
    risky = {21:"FTP",23:"Telnet",445:"SMB",3389:"RDP",6379:"Redis",2375:"Docker API",27017:"MongoDB",3306:"MySQL",5432:"PostgreSQL",9200:"Elasticsearch"}
    for p in open_ports:
        port = p["port"]
        if port in risky:
            sev = "high" if port in (23,2375,6379,27017) else "medium"
            cvss = 8.0 if sev=="high" else 5.6
            issues.append(_issue(
                title=f"Potentially exposed service: {risky[port]} (port {port})",
                category="Network Exposure", severity=sev, cvss=cvss,
                affected_url=f"{host}:{port}",
                evidence=f"TCP connection succeeded on selected port {port}.",
                impact="Exposed service may allow unauthorized access or attacks if misconfigured.",
                remediation="Restrict service exposure with firewall/VPN and harden authentication.",
                confidence="medium"
            ))

    if 80 in open_port_nums and 443 not in open_port_nums:
        issues.append(_issue("HTTP exposed without HTTPS (port 80 open, 443 not detected)", "Network Misconfiguration", "low", 3.7,
                             f"http://{host}", evidence=f"Open ports: {open_port_nums}",
                             impact="Traffic may be unencrypted.", remediation="Enable HTTPS and redirect HTTP to HTTPS.", confidence="medium"))

    # TLS certificate/protocol/cipher audit is performed by network_deep for all
    # selected TLS ports (see below), avoiding duplicate 443-only checks.
    tls_info = {}

    if not open_ports:
        issues.append(_issue("No selected ports detected as open", "Network Assessment", "info", 0.0, host,
                             evidence=f"Checked explicitly selected TCP ports: {ports}.",
                             impact="Only the selected ports were checked; this does not indicate that other ports are closed.",
                             remediation="Select additional in-scope ports if the authorization permits.", confidence="low"))

    deep_stats = {}
    if open_ports:
        from app.services.network_deep import analyze_open_ports
        deep = analyze_open_ports(host, pinned_ip, open_ports)
        issues.extend(deep["issues"])
        deep_stats = deep["network_deep_stats"]

    return {
        "host": host,
        "ip": pinned_ip,
        "ports_scanned": ports,
        "open_ports": open_ports,
        "tls": tls_info,
        "issues": issues,
        "network_deep_stats": deep_stats,
        "summary": f"Host {host} ({pinned_ip}) checked on {len(ports)} selected TCP port(s). Open: {len(open_ports)}. Issues: {len(issues)}."
    }
