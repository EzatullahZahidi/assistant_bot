"""Small HTTP client with strict scope, GET-only behavior, and response caps."""

from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .scope import is_in_scope_url

MAX_RESPONSE_BYTES = 512 * 1024
USER_AGENT = "WHALE-Security-Recon/0.1 (+authorized-low-impact-checks)"


@dataclass
class FetchResult:
    status: int | None
    url: str
    headers: dict[str, str]
    body: bytes
    truncated: bool = False
    error: str | None = None


class SameScopeRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urljoin(req.full_url, newurl)
        if not is_in_scope_url(resolved):
            raise HTTPError(
                resolved,
                code,
                "Redirect outside the configured host scope was blocked",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


class SafeHTTPClient:
    def __init__(self, timeout: float = 8.0):
        self.timeout = timeout
        self.opener = build_opener(SameScopeRedirectHandler)

    def get(self, url: str) -> FetchResult:
        if not is_in_scope_url(url):
            return FetchResult(None, url, {}, b"", error="URL outside configured scope")

        request = Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/javascript,text/plain,application/xml;q=0.9,*/*;q=0.1",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
            method="GET",
        )

        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
                truncated = len(body) > MAX_RESPONSE_BYTES
                return FetchResult(
                    status=response.status,
                    url=response.geturl(),
                    headers={k.lower(): v for k, v in response.headers.items()},
                    body=body[:MAX_RESPONSE_BYTES],
                    truncated=truncated,
                )
        except HTTPError as exc:
            body = exc.read(MAX_RESPONSE_BYTES + 1)
            return FetchResult(
                status=exc.code,
                url=exc.geturl(),
                headers={k.lower(): v for k, v in exc.headers.items()} if exc.headers else {},
                body=body[:MAX_RESPONSE_BYTES],
                truncated=len(body) > MAX_RESPONSE_BYTES,
                error=str(exc.reason),
            )
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            return FetchResult(None, url, {}, b"", error=str(exc))
