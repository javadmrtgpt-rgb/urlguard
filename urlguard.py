#!/usr/bin/env python3
"""A conservative, non-invasive URL security posture checker."""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any

USER_AGENT = "URLGuard/1.0 (+non-invasive security posture check)"
MAX_REDIRECTS = 5
TIMEOUT = 8


@dataclass
class Finding:
    severity: str
    check: str
    message: str
    recommendation: str


@dataclass
class Report:
    input_url: str
    checked_origin: str
    resolved_addresses: list[str] = field(default_factory=list)
    final_url: str | None = None
    http_status: int | None = None
    findings: list[Finding] = field(default_factory=list)
    breach_check: dict[str, Any] = field(default_factory=dict)

    def add(self, severity: str, check: str, message: str, recommendation: str) -> None:
        self.findings.append(Finding(severity, check, message, recommendation))


class UnsafeTarget(ValueError):
    """The target is not a publicly routable HTTP(S) destination."""


def _parse_url(value: str) -> urllib.parse.SplitResult:
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("URL must begin with http:// or https://")
    if not parsed.hostname:
        raise ValueError("URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing usernames or passwords are not accepted")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL: {exc}") from exc
    return parsed


def _origin_url(parsed: urllib.parse.SplitResult) -> str:
    """Probe the origin root only; do not transmit supplied paths or query values."""
    host = parsed.hostname or ""
    try:
        ip = ipaddress.ip_address(host)
        host = f"[{host}]" if ip.version == 6 else host
    except ValueError:
        pass
    port = parsed.port
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    authority = host if port is None or port == default_port else f"{host}:{port}"
    return urllib.parse.urlunsplit((parsed.scheme.lower(), authority, "/", "", ""))


def _resolve_public(host: str, port: int) -> list[str]:
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        try:
            addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
        except socket.gaierror as exc:
            raise OSError(f"DNS lookup failed for {host}: {exc}") from exc
    if not addresses:
        raise OSError(f"No IP addresses were returned for {host}")
    non_public = [address for address in addresses if not ipaddress.ip_address(address).is_global]
    if non_public:
        raise UnsafeTarget(f"Refusing non-public address(es) for {host}: {', '.join(non_public)}")
    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port=port, timeout=timeout)
        self.pinned_ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self.pinned_ip = ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


def _request_head(url: str, addresses: list[str]) -> tuple[int, list[tuple[str, str]], str | None, str | None, dict[str, Any] | None]:
    parsed = _parse_url(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    ip = addresses[0]
    tls_info = None
    if parsed.scheme.lower() == "https":
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
            host, ip, port, TIMEOUT, ssl.create_default_context()
        )
    else:
        conn = _PinnedHTTPConnection(host, ip, port, TIMEOUT)

    try:
        conn.request("HEAD", "/", headers={"User-Agent": USER_AGENT, "Connection": "close"})
        response = conn.getresponse()
        headers = response.getheaders()
        location = response.getheader("Location")
        status = response.status
        if isinstance(conn, _PinnedHTTPSConnection) and conn.sock is not None:
            cert = conn.sock.getpeercert()
            tls_info = {
                "version": conn.sock.version(),
                "not_after": cert.get("notAfter"),
                "subject": cert.get("subject", ()),
            }
        response.close()
        return status, headers, location, None, tls_info
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return 0, [], None, f"{type(exc).__name__}: {exc}", tls_info
    finally:
        conn.close()


def _check_headers(report: Report, headers: list[tuple[str, str]], is_https: bool) -> None:
    values: dict[str, list[str]] = {}
    for name, value in headers:
        values.setdefault(name.lower(), []).append(value.strip())

    if is_https:
        hsts = ",".join(values.get("strict-transport-security", []))
        match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if not match or int(match.group(1)) == 0:
            report.add("medium", "hsts", "Strict-Transport-Security is missing or disabled.",
                       "Enable HSTS with an appropriate max-age after confirming all subdomains support HTTPS.")
        elif int(match.group(1)) < 15552000:
            report.add("low", "hsts", "HSTS is enabled with a short max-age (under 180 days).",
                       "Consider increasing max-age after validating HTTPS coverage.")
    else:
        report.add("high", "https", "The origin is being served over plain HTTP.",
                   "Serve the site over HTTPS and redirect HTTP requests to HTTPS.")

    csp = ",".join(values.get("content-security-policy", []))
    if not csp:
        report.add("medium", "content-security-policy", "Content-Security-Policy is not set.",
                   "Define a restrictive CSP suited to the site; test it in report-only mode first.")
    if "x-content-type-options" not in values or not any(v.lower() == "nosniff" for v in values["x-content-type-options"]):
        report.add("low", "content-type-options", "X-Content-Type-Options: nosniff is missing.",
                   "Set X-Content-Type-Options: nosniff.")
    if "referrer-policy" not in values:
        report.add("low", "referrer-policy", "Referrer-Policy is not set.",
                   "Set a privacy-conscious policy such as strict-origin-when-cross-origin.")
    if "permissions-policy" not in values:
        report.add("low", "permissions-policy", "Permissions-Policy is not set.",
                   "Explicitly disable browser features the site does not need.")
    if "x-frame-options" not in values and "frame-ancestors" not in csp.lower():
        report.add("low", "clickjacking", "No framing restriction was detected.",
                   "Set CSP frame-ancestors and/or X-Frame-Options if the site should not be embedded.")

    for header in ("server", "x-powered-by"):
        for value in values.get(header, []):
            if value:
                report.add("info", "banner-disclosure", f"The {header} response header discloses: {value[:120]}.",
                           "Consider suppressing detailed product and version banners.")

    for cookie in values.get("set-cookie", []):
        first = cookie.split(";", 1)[0].strip()
        cookie_name = first.split("=", 1)[0][:80] or "unnamed cookie"
        lower = cookie.lower()
        if is_https and "secure" not in [part.strip().split("=", 1)[0] for part in lower.split(";")[1:]]:
            report.add("medium", "cookie-secure", f"Cookie {cookie_name!r} lacks the Secure attribute.",
                       "Set Secure on cookies that should only be sent over HTTPS.")
        if "httponly" not in [part.strip().split("=", 1)[0] for part in lower.split(";")[1:]]:
            report.add("low", "cookie-httponly", f"Cookie {cookie_name!r} lacks the HttpOnly attribute.",
                       "Set HttpOnly on cookies that do not need to be read by JavaScript.")
        if "samesite" not in lower:
            report.add("low", "cookie-samesite", f"Cookie {cookie_name!r} does not declare SameSite.",
                       "Set an appropriate SameSite policy (often Lax) and use CSRF protections where needed.")


def _check_tls(report: Report, host: str, tls_info: dict[str, Any] | None) -> None:
    if not tls_info:
        return
    version = tls_info.get("version") or "unknown"
    if version in {"TLSv1", "TLSv1.1", "TLSv1.0"}:
        report.add("high", "tls-version", f"The server negotiated obsolete {version}.",
                   "Disable TLS versions older than TLS 1.2; prefer TLS 1.3 where available.")
    expiry = tls_info.get("not_after")
    if expiry:
        try:
            expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry), dt.timezone.utc)
            days = (expires - dt.datetime.now(dt.timezone.utc)).days
            if days < 0:
                report.add("high", "tls-expiry", f"The TLS certificate for {host} expired {-days} day(s) ago.",
                           "Renew and deploy a valid certificate immediately.")
            elif days <= 30:
                report.add("medium", "tls-expiry", f"The TLS certificate for {host} expires in {days} day(s).",
                           "Renew the certificate before it expires.")
        except (ValueError, OverflowError):
            report.add("info", "tls-expiry", "Could not interpret the TLS certificate expiry date.",
                       "Check the certificate with your certificate-management tooling.")
    report.add("info", "tls", f"TLS connection succeeded using {version}.", "No action required if this matches your TLS policy.")


def _check_hibp(domain: str, report: Report) -> None:
    api_key = os.environ.get("HIBP_API_KEY")
    if not api_key:
        report.breach_check = {
            "status": "skipped",
            "reason": "Set HIBP_API_KEY to query Have I Been Pwned for a domain you have verified there.",
        }
        return
    request = urllib.request.Request(
        f"https://haveibeenpwned.com/api/v3/domain/{urllib.parse.quote(domain, safe='')}",
        headers={"hibp-api-key": api_key, "user-agent": USER_AGENT, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            data = json.loads(response.read(2_000_000))
        if not isinstance(data, dict):
            raise ValueError("Unexpected response format")
        breaches = sorted({str(breach) for emails in data.values() if isinstance(emails, list) for breach in emails})
        report.breach_check = {"status": "completed", "breach_count": len(breaches), "breaches": breaches}
        if breaches:
            report.add("medium", "known-breaches",
                       f"Have I Been Pwned reports domain addresses in {len(breaches)} breach(es): {', '.join(breaches[:20])}.",
                       "Review the breach records, force password resets where warranted, and ensure affected credentials are not reused.")
        else:
            report.add("info", "known-breaches", "No domain breaches were returned by Have I Been Pwned.",
                       "This is not proof that accounts or systems have never been compromised.")
    except urllib.error.HTTPError as exc:
        reason = "The HIBP request was rejected; confirm the API key and that the domain is verified in HIBP."
        if exc.code == 429:
            reason = "Have I Been Pwned rate-limited the request; try again later."
        report.breach_check = {"status": "unavailable", "http_status": exc.code, "reason": reason}
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        report.breach_check = {"status": "unavailable", "reason": f"HIBP lookup failed: {exc}"}


def check_url(value: str, check_breaches: bool = True) -> Report:
    parsed = _parse_url(value)
    start_url = _origin_url(parsed)
    start = urllib.parse.urlsplit(start_url)
    report = Report(input_url=value, checked_origin=f"{start.scheme}://{start.netloc}/")

    try:
        start_addresses = _resolve_public(start.hostname or "", start.port or (443 if start.scheme == "https" else 80))
    except (OSError, UnsafeTarget) as exc:
        report.add("high", "target-safety", str(exc), "Only test public hosts that you own or are authorized to assess.")
        report.breach_check = {"status": "not-run"}
        return report
    report.resolved_addresses = start_addresses

    current = start_url
    final_headers: list[tuple[str, str]] = []
    final_https = start.scheme == "https"
    for redirect_count in range(MAX_REDIRECTS + 1):
        parsed_current = _parse_url(current)
        port = parsed_current.port or (443 if parsed_current.scheme == "https" else 80)
        try:
            addresses = _resolve_public(parsed_current.hostname or "", port)
        except (OSError, UnsafeTarget) as exc:
            report.add("high", "redirect-target", str(exc), "Review the redirect chain and avoid redirects to private or non-public networks.")
            break
        report.http_status = None
        final_headers = []
        status, headers, location, error, tls_info = _request_head(current, addresses)
        if parsed_current.scheme == "https":
            _check_tls(report, parsed_current.hostname or "", tls_info)
        if error:
            if error.startswith("SSLError:") or error.startswith("SSLCertVerificationError:"):
                report.add("high", "tls-validation", f"TLS validation failed for {current}: {error}",
                           "Install a valid certificate whose name matches the host and whose chain is trusted.")
            else:
                report.add("high" if redirect_count == 0 else "medium", "connection", f"Could not inspect {current}: {error}",
                           "Check that the host is reachable and that the service accepts HTTPS/HTTP HEAD requests.")
            break
        report.http_status = status
        final_headers = headers
        final_https = parsed_current.scheme == "https"
        if status in {301, 302, 303, 307, 308} and location:
            if redirect_count >= MAX_REDIRECTS:
                report.add("medium", "redirect-limit", f"Redirect limit ({MAX_REDIRECTS}) reached.",
                           "Review the redirect chain for loops or excessive hops.")
                break
            try:
                next_parsed = _parse_url(urllib.parse.urljoin(current, location))
            except ValueError as exc:
                report.add("medium", "redirect-invalid", f"Refusing an invalid redirect destination: {exc}",
                           "Review the site's redirect configuration.")
                break
            next_url = _origin_url(next_parsed)
            if parsed_current.scheme == "http" and next_parsed.scheme == "https":
                report.add("info", "https-redirect", "The HTTP origin redirects to HTTPS.", "No action required.")
            current = next_url
            continue
        break

    report.final_url = current
    if report.http_status is not None:
        _check_headers(report, final_headers, final_https)
    if check_breaches:
        _check_hibp(start.hostname or "", report)
    else:
        report.breach_check = {"status": "skipped", "reason": "Disabled by command-line option."}
    return report


def _render_text(report: Report) -> str:
    lines = [f"URLGuard report for {report.checked_origin}"]
    if report.resolved_addresses:
        lines.append(f"DNS: {', '.join(report.resolved_addresses)}")
    if report.final_url:
        lines.append(f"Final URL: {report.final_url} (HTTP {report.http_status or 'unavailable'})")
    lines.append("")
    if not report.findings:
        lines.append("No findings from the checks that completed.")
    else:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for finding in sorted(report.findings, key=lambda item: order.get(item.severity, 5)):
            lines.append(f"[{finding.severity.upper()}] {finding.check}: {finding.message}")
            lines.append(f"  Recommendation: {finding.recommendation}")
    lines.append("")
    status = report.breach_check.get("status", "not-run")
    lines.append(f"Breach lookup: {status}")
    if report.breach_check.get("reason"):
        lines.append(f"  {report.breach_check['reason']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run bounded, non-invasive security checks against a public URL origin.")
    parser.add_argument("url", help="URL to check (only its origin is probed; path and query are not sent)")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON")
    parser.add_argument("--no-breach-check", action="store_true", help="Do not query HIBP even if HIBP_API_KEY is set")
    args = parser.parse_args(argv)
    try:
        report = check_url(args.url, check_breaches=not args.no_breach_check)
    except ValueError as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        print(_render_text(report))
    return 1 if any(f.severity in {"critical", "high"} for f in report.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
