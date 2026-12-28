"""Phase 3: Network & TLS deep assessment (safe, pinned, selected ports only).

Safety baseline:
- Connections go exclusively to the validated pinned IPv4 and explicitly selected ports.
- Passive service banners plus a single read-only HTTP HEAD probe on HTTP-like ports.
- No port sweeping, credential guessing, exploit payloads or state-changing protocol commands.
- Findings are heuristic candidates requiring manual validation.
"""
import re
import socket
import ssl
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

BANNER_LIMIT = 512
CONNECT_TIMEOUT = 1.2
TLS_PORTS = {443, 465, 636, 989, 990, 993, 995, 8443, 9443}
HTTP_PORTS = {80, 443, 3000, 8000, 8080, 8443, 8888, 9000, 9443}
TLS_LEGACY = [
    ("TLSv1.0", ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1),
]
WEAK_CIPHER = re.compile(r"(?i)(RC4|3DES|DES|NULL|EXPORT|MD5|anon|ADH|AECDH|IDEA|SEED)")
VERSION_SIGNATURES = [
    ("OpenSSH", re.compile(r"(?i)SSH-[\d.]+-(?:OpenSSH)_([\d.]+)")),
    ("nginx", re.compile(r"(?i)nginx/([\d.]+)")),
    ("Apache httpd", re.compile(r"(?i)Apache/([\d.]+)")),
    ("Microsoft IIS", re.compile(r"(?i)Microsoft-IIS/([\d.]+)")),
    ("Redis", re.compile(r"(?i)Redis server v=([\d.]+)")),
    ("PostgreSQL", re.compile(r"(?i)PostgreSQL\s+([\d.]+)")),
    ("MySQL/MariaDB", re.compile(r"(?i)(?:MySQL|MariaDB).*?([\d]+\.[\d]+\.[\d]+)")),
    ("Exim", re.compile(r"(?i)Exim ([\d.]+)")),
    ("Postfix", re.compile(r"(?i)Postfix")),
    ("vsftpd", re.compile(r"(?i)vsftpd ([\d.]+)")),
    ("Node.js", re.compile(r"(?i)Node\.js/([\d.]+)")),
]
CLEARTEXT_SERVICES = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP",
}
SENSITIVE_BANNER = re.compile(r"(?i)(password|passwd|token|secret|authorization|cookie)\s*[:=]\s*[^\s;,]+")
HTTP_HEADERS = re.compile(r"^([A-Za-z0-9-]+):\s*(.+)$", re.M)


def _redact(text: str, limit: int = 400) -> str:
    s = SENSITIVE_BANNER.sub(r"\1=[REDACTED]", text or "")
    return s[:limit].strip()


def _issue(title, category, severity, cvss, affected_url, evidence, impact, remediation, confidence="medium"):
    return {
        "title": title, "category": category, "severity": severity, "cvss": cvss,
        "affected_url": affected_url, "parameter": "", "payload": "",
        "evidence": evidence, "impact": impact, "remediation": remediation,
        "confidence": confidence,
    }


def _grab_banner(pinned_ip: str, port: int, host: str) -> Tuple[str, Dict[str, str], bool]:
    """Read a passive greeting, then optionally send one read-only HTTP HEAD request."""
    banner = ""
    headers: Dict[str, str] = {}
    is_http = False
    try:
        with socket.create_connection((pinned_ip, port), timeout=CONNECT_TIMEOUT) as sock:
            sock.settimeout(CONNECT_TIMEOUT)
            try:
                chunk = sock.recv(BANNER_LIMIT)
                banner = chunk.decode("latin-1", errors="replace")
            except (socket.timeout, OSError):
                pass
            if banner.lstrip().lower().startswith("http/"):
                is_http = True
            elif port in HTTP_PORTS or not banner:
                req = (
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\n"
                    "User-Agent: BugHunterPro/0.1 (authorized testing)\r\nConnection: close\r\n\r\n"
                )
                try:
                    sock.sendall(req.encode("ascii"))
                    data = sock.recv(BANNER_LIMIT * 2)
                    text = data.decode("latin-1", errors="replace")
                    if text.lstrip().lower().startswith("http/"):
                        is_http = True
                        banner = text
                except (socket.timeout, OSError):
                    pass
    except Exception:
        return "", {}, False
    for line in banner.splitlines()[1:]:
        m = HTTP_HEADERS.match(line.strip())
        if m:
            headers[m.group(1).lower()] = m.group(2).strip()
    return _redact(banner), headers, is_http


def _tls_context(verify: bool, maximum: Optional[ssl.TLSVersion] = None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = verify
    ctx.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
    if verify:
        try:
            ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
        except Exception:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    else:
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except Exception:
            pass
    if maximum is not None:
        ctx.maximum_version = maximum
    return ctx


def _cert_rsa_bits(der: bytes) -> Optional[int]:
    """Read RSA modulus bit length from DER SubjectPublicKeyInfo without external deps."""
    oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
    idx = der.find(oid)
    if idx < 0:
        return None
    tail = der[idx + len(oid):]
    # Locate BIT STRING (0x03) wrapping the RSAPublicKey SEQUENCE (0x30)
    bit = tail.find(b"\x03")
    if bit < 0 or bit + 4 > len(tail):
        return None
    try:
        length = tail[bit + 1]
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(tail[bit + 2:bit + 2 + n], "big")
            start = bit + 2 + n
        else:
            start = bit + 2
        body = tail[start:start + length]
        if not body or body[0] != 0x00:
            return None
        inner = body[1:]
        if not inner or inner[0] != 0x30:
            return None
        pos = 2 if inner[1] < 0x80 else 2 + (inner[1] & 0x7F)
        if pos >= len(inner) or inner[pos] != 0x02:
            return None
        mlen = inner[pos + 1]
        mod = inner[pos + 2:pos + 2 + mlen]
        mod = mod.lstrip(b"\x00")
        return len(mod) * 8
    except Exception:
        return None


def _audit_tls(host: str, pinned_ip: str, port: int) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    info: Dict[str, Any] = {}
    issues: List[Dict[str, Any]] = []
    target = f"https://{host}:{port}" if port != 443 else f"https://{host}"
    try:
        ctx = _tls_context(verify=True)
        with socket.create_connection((pinned_ip, port), timeout=CONNECT_TIMEOUT) as sock:
            sock.settimeout(CONNECT_TIMEOUT)
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                info["tls_version"] = ssock.version()
                cipher = ssock.cipher()
                info["cipher"] = cipher[0] if cipher else ""
                cert = ssock.getpeercert()
                der = ssock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as e:
        info["error"] = str(e)[:200]
        issues.append(_issue(
            "TLS certificate validation failed (untrusted or hostname mismatch)",
            "TLS/SSL", "high", 7.4, target,
            evidence=_redact(str(e)),
            impact="Clients cannot establish a trusted encrypted channel; MITM risk.",
            remediation="Install a valid certificate from a trusted CA matching the hostname.",
            confidence="high",
        ))
        return info, issues
    except Exception as e:
        info["error"] = str(e)[:200]
        return info, issues

    if isinstance(cert, dict):
        not_after = cert.get("notAfter")
        if not_after:
            try:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                info["cert_not_after"] = expiry.isoformat() + "Z"
                days = (expiry - datetime.utcnow()).days
                info["cert_days_left"] = days
                if days < 0:
                    issues.append(_issue("TLS certificate expired", "TLS/SSL", "high", 7.4, target,
                                         evidence=f"Certificate expired: {not_after}",
                                         impact="Clients reject the expired certificate.",
                                         remediation="Renew the certificate.", confidence="high"))
                elif days < 15:
                    issues.append(_issue("TLS certificate expiring soon", "TLS/SSL", "low", 3.1, target,
                                         evidence=f"Certificate expires: {not_after} ({days} day(s) left)",
                                         impact="Service may become untrusted imminently.",
                                         remediation="Renew the certificate before expiry.", confidence="high"))
            except Exception:
                pass
    if isinstance(der, bytes):
        bits = _cert_rsa_bits(der)
        if bits and bits < 2048:
            info["rsa_key_bits"] = bits
            issues.append(_issue("Weak TLS RSA certificate key", "TLS/SSL", "medium", 5.9, target,
                                 evidence=f"RSA modulus size: {bits} bits",
                                 impact="Short RSA keys are susceptible to factoring attacks.",
                                 remediation="Use at least a 2048-bit RSA key (or ECDSA P-256+).",
                                 confidence="high"))
    if WEAK_CIPHER.search(info.get("cipher") or ""):
        issues.append(_issue("Weak TLS cipher negotiated", "TLS/SSL", "medium", 5.9, target,
                             evidence=f"Cipher: {info['cipher']}",
                             impact="Legacy ciphers can weaken confidentiality or be downgraded.",
                             remediation="Disable RC4/3DES/DES/NULL/EXPORT/MD5 ciphers; prefer AEAD suites.",
                             confidence="high"))
    if info.get("tls_version") in ("TLSv1", "TLSv1.1"):
        issues.append(_issue(f"Outdated TLS version negotiated: {info['tls_version']}", "TLS/SSL", "medium", 5.9, target,
                             evidence=f"Negotiated {info['tls_version']} with {info.get('cipher')}",
                             impact="Legacy TLS versions have known weaknesses.",
                             remediation="Disable TLS 1.0/1.1 and require TLS 1.2+.", confidence="high"))
    # Legacy protocol support detection (read-only handshakes on the selected port only)
    legacy = []
    for label, min_v, max_v in TLS_LEGACY:
        try:
            lctx = _tls_context(verify=False)
            lctx.minimum_version = min_v
            lctx.maximum_version = max_v
            with socket.create_connection((pinned_ip, port), timeout=CONNECT_TIMEOUT) as sock:
                sock.settimeout(CONNECT_TIMEOUT)
                with lctx.wrap_socket(sock, server_hostname=host) as ssock:
                    if ssock.version() in ("TLSv1", "TLSv1.1"):
                        legacy.append({"version": label, "cipher": ssock.cipher()[0] if ssock.cipher() else ""})
        except Exception:
            pass
    if legacy:
        info["legacy_versions"] = legacy
        issues.append(_issue("Server accepts deprecated TLS protocol version(s)", "TLS/SSL", "medium", 5.9, target,
                             evidence=f"Supported legacy versions: {', '.join(x['version'] for x in legacy)}",
                             impact="Legacy TLS protocols are vulnerable to downgrade and cipher attacks.",
                             remediation="Disable TLS 1.0 and TLS 1.1 on the server.", confidence="high"))
    return info, issues


def analyze_open_ports(host: str, pinned_ip: str, open_ports: List[Dict[str, Any]]) -> Dict[str, Any]:
    issues: List[Dict[str, Any]] = []
    stats = {"phase": "Network deep", "probes": 0, "banners": {}, "tls_checks": 0, "headers_checked": 0}
    headers_reported = False

    for entry in open_ports:
        port = int(entry["port"])
        addr = f"{host}:{port}"
        banner, headers, is_http = _grab_banner(pinned_ip, port, host)
        stats["probes"] += 1
        if banner:
            stats["banners"][str(port)] = banner[:180]
        first_line = banner.splitlines()[0] if banner else ""

        # Service version disclosure from passive banner
        for name, pattern in VERSION_SIGNATURES:
            m = pattern.search(banner)
            if m:
                version = m.group(1) if m.groups() else ""
                issues.append(_issue(
                    f"Service banner discloses {name}{' ' + version if version else ''} (port {port})",
                    "Network Information Disclosure", "low", 3.1, addr,
                    evidence=f"Passive banner: {_redact(first_line, 180)}",
                    impact="Version banners help attackers select known exploits for the deployed build.",
                    remediation="Suppress version banners or hide services behind a hardened reverse proxy.",
                    confidence="high",
                ))
                break

        if port in CLEARTEXT_SERVICES and (banner or port in (21, 23)):
            issues.append(_issue(
                f"Cleartext protocol exposed: {CLEARTEXT_SERVICES[port]} (port {port})",
                "Network Exposure", "high" if port == 23 else "medium", 7.5 if port == 23 else 5.9, addr,
                evidence=f"Passive banner: {_redact(first_line, 180) or '(banner hidden)'}",
                impact="Credentials and data transmitted in cleartext can be intercepted on the network.",
                remediation="Disable plaintext services or require encrypted alternatives (SFTP/SSH/IMAPS/SMTPS).",
                confidence="medium",
            ))

        if is_http and not headers_reported:
            headers_reported = True
            stats["headers_checked"] += 1
            if headers.get("server") or headers.get("x-powered-by"):
                issues.append(_issue(
                    "HTTP response discloses server/framework headers",
                    "Network Information Disclosure", "low", 3.1, addr,
                    evidence=f"Server: {_redact(headers.get('server', ''), 100)}; X-Powered-By: {_redact(headers.get('x-powered-by', ''), 100)}",
                    impact="Technology stack disclosure assists targeted exploitation.",
                    remediation="Remove or genericize Server and X-Powered-By headers at the edge.",
                    confidence="high",
                ))
            if not headers.get("strict-transport-security") and port in (443, 8443, 9443):
                issues.append(_issue(
                    "HTTPS service missing Strict-Transport-Security",
                    "Network Misconfiguration", "low", 3.7, f"https://{host}:{port}" if port != 443 else f"https://{host}",
                    evidence="HEAD response did not include Strict-Transport-Security.",
                    impact="Clients may be downgraded to plaintext HTTP on subsequent visits.",
                    remediation="Send Strict-Transport-Security with an appropriate max-age.",
                    confidence="medium",
                ))

        # TLS audit on designated TLS ports, TLS records, or silent services awaiting ClientHello
        if port in TLS_PORTS or banner.startswith("\x16") or not banner:
            stats["tls_checks"] += 1
            tls_info, tls_issues = _audit_tls(host, pinned_ip, port)
            stats.setdefault("tls", {})[str(port)] = tls_info
            issues.extend(tls_issues)

    return {"issues": issues, "network_deep_stats": stats}
