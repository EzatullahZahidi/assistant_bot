"""Strict target and URL scope checks."""

from urllib.parse import urlsplit, urlunsplit

ALLOWED_HOST = "nextm.me"


class ScopeError(ValueError):
    """Raised when a target is outside the configured authorization scope."""


def is_in_scope_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme.lower() == "https"
            and (parsed.hostname or "").lower() == ALLOWED_HOST
            and parsed.port in (None, 443)
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        return False


def validate_target(target: str) -> str:
    parsed = urlsplit(target.strip())

    if not is_in_scope_url(target.strip()):
        raise ScopeError(
            f"Target must use HTTPS on the exact authorized host {ALLOWED_HOST}."
        )

    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ScopeError("Provide only the site origin, without a path, query, or fragment.")

    return urlunsplit(("https", ALLOWED_HOST, "/", "", ""))
