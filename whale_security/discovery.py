"""Public-surface discovery; discovered routes are never requested."""

import hashlib
import re
import socket
import ssl
import time
from html.parser import HTMLParser
from urllib.parse import urljoin

from .client import SafeHTTPClient
from .scope import ALLOWED_HOST, is_in_scope_url, validate_target

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)

PUBLIC_PATHS = ("robots.txt", "sitemap.xml", ".well-known/security.txt")
MAX_REQUESTS = 12
ROUTE_PATTERN = re.compile(
    r'''(?<![A-Za-z0-9])["'\x60]((?:/api/|/auth/|/chat/|/movie/|/profile/|/home/|/catalog/|/v[0-9]+/)[A-Za-z0-9_./\x24{}?=&-]{0,140})["'\x60]'''
)


class ScriptParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.sources = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "script":
            return
        values = dict(attrs)
        src = values.get("src")
        if src:
            self.sources.append(src)


def resolve_dns(host: str) -> dict:
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addresses = sorted({item[4][0] for item in records})
        return {"host": host, "addresses": addresses, "error": None}
    except OSError as exc:
        return {"host": host, "addresses": [], "error": str(exc)}


def inspect_tls(host: str) -> dict:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=6) as raw:
            with context.wrap_socket(raw, server_hostname=host) as conn:
                cert = conn.getpeercert()
                cipher = conn.cipher()
                return {
                    "verified": True,
                    "protocol": conn.version(),
                    "cipher": cipher[0] if cipher else None,
                    "not_after": cert.get("notAfter"),
                    "error": None,
                }
    except (OSError, ssl.SSLError) as exc:
        return {
            "verified": False,
            "protocol": None,
            "cipher": None,
            "not_after": None,
            "error": str(exc),
        }


def extract_route_candidates(text: str) -> list[str]:
    return sorted(set(match.group(1) for match in ROUTE_PATTERN.finditer(text)))


def _content_type(result) -> str | None:
    return result.headers.get("content-type")


def run_recon(target: str, max_assets: int = 8, delay: float = 1.2) -> dict:
    origin = validate_target(target)
    if not 0 <= max_assets <= 8:
        raise ValueError("max_assets must be between 0 and 8")
    if delay < 1.0:
        raise ValueError("delay must be at least one second")

    client = SafeHTTPClient()
    request_count = 0

    def request(url: str):
        nonlocal request_count
        if request_count >= MAX_REQUESTS:
            return None
        if request_count:
            time.sleep(delay)
        request_count += 1
        return client.get(url)

    dns = resolve_dns(ALLOWED_HOST)
    tls = inspect_tls(ALLOWED_HOST)

    homepage = request(origin)
    page_text = homepage.body.decode("utf-8", errors="replace") if homepage else ""
    root_headers = homepage.headers if homepage else {}

    path_results = []
    for path in PUBLIC_PATHS:
        result = request(urljoin(origin, path))
        path_results.append({
            "path": "/" + path,
            "status": result.status if result else None,
            "content_type": _content_type(result) if result else None,
            "bytes": len(result.body) if result else 0,
            "truncated": result.truncated if result else False,
            "error": result.error if result else "request cap reached",
        })

    parser = ScriptParser()
    parser.feed(page_text)

    script_urls = []
    for src in parser.sources:
        absolute = urljoin(origin, src)
        if is_in_scope_url(absolute) and absolute not in script_urls:
            script_urls.append(absolute)

    script_results = []
    route_candidates = set()
    for asset_url in script_urls[:max_assets]:
        result = request(asset_url)
        if result is None:
            break
        body_text = result.body.decode("utf-8", errors="replace")
        route_candidates.update(extract_route_candidates(body_text))
        script_results.append({
            "url": asset_url,
            "status": result.status,
            "content_type": _content_type(result),
            "bytes": len(result.body),
            "sha256": hashlib.sha256(result.body).hexdigest(),
            "truncated": result.truncated,
            "error": result.error,
        })

    missing_headers = [header for header in SECURITY_HEADERS if not root_headers.get(header)]
    observations = []
    if missing_headers:
        observations.append({
            "type": "http-header-hardening",
            "severity": "informational",
            "title": "Some common security response headers are absent",
            "details": missing_headers,
            "note": "Hardening observation only; not proof of an exploitable vulnerability.",
        })

    if route_candidates:
        observations.append({
            "type": "frontend-route-inventory",
            "severity": "informational",
            "title": "Route-like strings found in public JavaScript",
            "details": sorted(route_candidates),
            "note": "These are unverified strings. WHALE Security did not send requests to them.",
        })

    return {
        "tool": "WHALE Security",
        "version": "0.1.0",
        "target": origin,
        "mode": "bounded-public-surface-recon",
        "request_policy": {
            "method": "GET only",
            "max_requests": MAX_REQUESTS,
            "actual_requests": request_count,
            "minimum_delay_seconds": delay,
            "response_limit_bytes": 512 * 1024,
            "cross_host_redirects": "blocked",
            "authentication": "not used",
        },
        "dns": dns,
        "tls": tls,
        "homepage": {
            "status": homepage.status if homepage else None,
            "final_url": homepage.url if homepage else None,
            "content_type": _content_type(homepage) if homepage else None,
            "bytes": len(homepage.body) if homepage else 0,
            "headers": root_headers,
            "error": homepage.error if homepage else "request failed",
        },
        "public_paths": path_results,
        "javascript_assets": script_results,
        "route_candidates": sorted(route_candidates),
        "observations": observations,
    }
