"""Low-impact defensive checks for websites the operator is authorized to scan.

Only public DNS destinations are accepted. Redirects are followed manually and
revalidated to reduce SSRF risk. No exploit payloads or intrusive tests are sent.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from typing import Any

TIMEOUT = 8
MAX_REDIRECTS = 5
USER_AGENT = "WebShield/0.1 (defensive security checker)"

SECURITY_HEADERS = {
    "strict-transport-security": ("high", "Enable HSTS on HTTPS to prevent downgrade attacks."),
    "content-security-policy": ("medium", "Add a Content-Security-Policy suited to your application."),
    "x-content-type-options": ("low", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("low", "Set a restrictive Referrer-Policy."),
    "permissions-policy": ("low", "Define a Permissions-Policy for browser features."),
}


class ScanError(ValueError):
    """Raised when a target is invalid or cannot be safely scanned."""


def _validate_host(host: str) -> list[str]:
    if not host or host.lower() == "localhost" or host.endswith(".localhost"):
        raise ScanError("Localhost targets are not allowed.")
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScanError(f"DNS lookup failed: {exc}") from exc
    addresses = sorted({item[4][0] for item in infos})
    if not addresses:
        raise ScanError("The host did not resolve to an IP address.")
    for raw in addresses:
        ip = ipaddress.ip_address(raw.split("%", 1)[0])
        if not ip.is_global:
            raise ScanError("Only publicly routable hosts are allowed.")
    return addresses


def _normalise_url(raw: str) -> str:
    raw = raw.strip()
    if len(raw) > 2048:
        raise ScanError("URL is too long.")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https"):
        raise ScanError("Only HTTP and HTTPS URLs are supported.")
    if parsed.username or parsed.password:
        raise ScanError("URLs containing credentials are not allowed.")
    if not parsed.hostname:
        raise ScanError("Enter a valid website hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScanError("Invalid port in URL.") from exc
    if port not in (None, 80, 443):
        raise ScanError("Only standard HTTP/HTTPS ports (80 and 443) are allowed.")
    host = parsed.hostname.encode("idna").decode("ascii")
    _validate_host(host)
    path = parsed.path or "/"
    return urllib.parse.urlunsplit((parsed.scheme, host, path, parsed.query, ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _request(url: str) -> tuple[str, int, Any, bytes]:
    opener = urllib.request.build_opener(_NoRedirect)
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urllib.parse.urlsplit(current)
        _validate_host(parsed.hostname or "")
        req = urllib.request.Request(
            current,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Range": "bytes=0-4095"},
            method="GET",
        )
        try:
            response = opener.open(req, timeout=TIMEOUT)
        except urllib.error.HTTPError as exc:
            response = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ScanError(f"HTTP request failed: {exc}") from exc
        status = response.getcode()
        headers = response.headers
        body = response.read(4096)
        if status in (301, 302, 303, 307, 308):
            location = headers.get("Location")
            response.close()
            if not location:
                return current, status, headers, body
            current = _normalise_url(urllib.parse.urljoin(current, location))
            continue
        response.close()
        return current, status, headers, body
    raise ScanError("Too many redirects.")


def _tls_check(host: str) -> dict[str, Any]:
    context = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=host) as sock:
            cert = sock.getpeercert()
            expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expires - datetime.now(timezone.utc)).days
            return {
                "valid": True,
                "expires_at": expires.isoformat(),
                "days_remaining": days,
                "protocol": sock.version(),
                "cipher": sock.cipher()[0] if sock.cipher() else None,
            }


def scan_website(raw_url: str) -> dict[str, Any]:
    url = _normalise_url(raw_url)
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    addresses = _validate_host(host)
    final_url, status, headers, body = _request(url)

    findings: list[dict[str, str]] = []

    def add(check: str, severity: str, detail: str, fix: str) -> None:
        findings.append({"check": check, "severity": severity, "detail": detail, "recommendation": fix})

    lower_headers = {k.lower(): v for k, v in headers.items()}
    for name, (severity, fix) in SECURITY_HEADERS.items():
        if name not in lower_headers:
            add(name, severity, f"Missing response header: {name}", fix)

    csp = lower_headers.get("content-security-policy", "")
    if "frame-ancestors" not in csp.lower() and "x-frame-options" not in lower_headers:
        add("frame-protection", "medium", "No CSP frame-ancestors directive or X-Frame-Options header.", "Use CSP frame-ancestors or X-Frame-Options to reduce clickjacking risk.")

    cookies = headers.get_all("Set-Cookie", []) or []
    cookie_issues = []
    for value in cookies:
        cookie = SimpleCookie()
        try:
            cookie.load(value)
        except Exception:
            continue
        for morsel in cookie.values():
            if parsed.scheme == "https" and not morsel["secure"]:
                cookie_issues.append(f"{morsel.key}: missing Secure")
            if not morsel["httponly"]:
                cookie_issues.append(f"{morsel.key}: missing HttpOnly")
            if not morsel["samesite"]:
                cookie_issues.append(f"{morsel.key}: missing SameSite")
    if cookie_issues:
        add("cookie-flags", "medium", "; ".join(cookie_issues), "Set Secure, HttpOnly, and an appropriate SameSite value on session cookies.")

    tls: dict[str, Any] | None = None
    if parsed.scheme == "https":
        try:
            tls = _tls_check(host)
            if tls["days_remaining"] < 0:
                add("tls-expiry", "critical", "The TLS certificate appears to be expired.", "Renew the certificate and verify automatic renewal.")
            elif tls["days_remaining"] < 21:
                add("tls-expiry", "high", f"TLS certificate expires in {tls['days_remaining']} days.", "Renew the certificate before it expires.")
        except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
            add("tls", "high", f"TLS validation failed: {exc}", "Check the certificate chain, hostname, and TLS configuration.")
    else:
        add("https", "high", "The submitted URL uses HTTP rather than HTTPS.", "Enable HTTPS and redirect HTTP requests to HTTPS.")

    if "server" in lower_headers:
        add("server-banner", "info", f"Server header disclosed: {lower_headers['server'][:160]}", "Consider minimizing unnecessary server-version disclosure.")

    severity_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    score = sum(severity_rank.get(item["severity"], 0) for item in findings)
    if any(item["severity"] == "critical" for item in findings):
        risk = "Critical"
    elif any(item["severity"] == "high" for item in findings):
        risk = "High"
    elif any(item["severity"] == "medium" for item in findings):
        risk = "Moderate"
    elif findings:
        risk = "Low"
    else:
        risk = "Good"

    return {
        "scanner": "WebShield",
        "version": "0.1.0",
        "target": url,
        "final_url": final_url,
        "http_status": status,
        "dns_addresses": addresses,
        "https": parsed.scheme == "https",
        "tls": tls,
        "response_headers": {k: v[:300] for k, v in headers.items()},
        "findings": findings,
        "risk": risk,
        "finding_count": len(findings),
        "bytes_sampled": len(body),
        "disclaimer": "Automated baseline checks are not a guarantee of security. Only scan systems you own or are authorized to assess.",
    }
