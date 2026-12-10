"""Input and CLI option validators across all PathPlunderer modes."""

from __future__ import annotations

import ipaddress
import re
from typing import Optional
from urllib.parse import urlparse

from ..constants import ALL_METHODS
from ..exceptions import ConfigError


def validate_positive_int(name: str, value: int, minimum: int = 1) -> int:
    """Ensure integer option meets minimum bound."""
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum} (got {value})")
    return value


def validate_non_negative_int(name: str, value: int) -> int:
    """Ensure integer option is >= 0."""
    if value < 0:
        raise ConfigError(f"{name} must be >= 0 (got {value})")
    return value


def validate_non_negative_float(name: str, value: float) -> float:
    """Ensure float option is >= 0."""
    if value < 0:
        raise ConfigError(f"{name} must be >= 0 (got {value})")
    return value


def validate_http_method(method: str) -> str:
    """Validate and normalize HTTP method string."""
    m = (method or "").strip().upper()
    if not m or not re.match(r"^[A-Z]+$", m):
        raise ConfigError(f"Invalid HTTP method: {method!r}")
    return m


def validate_domain(domain: str) -> str:
    """Validate target domain name for subdomain / vhost modes."""
    d = (domain or "").strip().rstrip(".")
    if not d or "://" in d or "/" in d or any(ch.isspace() for ch in d):
        raise ConfigError(f"Invalid domain name: {domain!r}")
    return d


def validate_resolver(resolver: Optional[str]) -> Optional[str]:
    """Validate optional DNS resolver HOST[:PORT] specification."""
    if not resolver:
        return None
    raw = resolver.strip()
    # Handle bracketed IPv6 [::1]:53
    if raw.startswith("["):
        if "]" not in raw:
            raise ConfigError(f"Invalid resolver address: {resolver!r}")
        host, _, rest = raw[1:].partition("]")
        port_str = rest.lstrip(":") if rest.startswith(":") else ""
    elif raw.count(":") == 1:
        host, _, port_str = raw.partition(":")
    else:
        host, port_str = raw, ""

    if not host:
        raise ConfigError(f"Invalid resolver address: {resolver!r}")
    if port_str:
        if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
            raise ConfigError(f"Invalid resolver port in {resolver!r}")
    return raw


def is_ip_address(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def validate_url_or_host(url: str) -> str:
    """Validate basic non-empty URL or host input."""
    cleaned = (url or "").strip()
    if not cleaned or cleaned in ("http://", "https://", "http:/", "https:/"):
        raise ConfigError(f"Invalid or empty URL: {url!r}")
    if cleaned.startswith(("http://", "https://")):
        parsed = urlparse(cleaned)
        if not parsed.hostname:
            raise ConfigError(f"Invalid URL (missing hostname): {url!r}")
    return cleaned


def validate_fuzz_target(url: str, body: Optional[str], headers: str, cookies: str) -> None:
    """Ensure the FUZZ keyword appears in at least one fuzzable target field."""
    kw = "FUZZ"
    if kw in (url or "") or (body is not None and kw in body) or kw in (headers or "") or kw in (cookies or ""):
        return
    raise ConfigError(
        "FUZZ must appear in URL, --body, --data-json, --data-urlencoded, -H/--headers, or -c/--cookies. "
        "e.g. -u https://site.com/FUZZ or -H 'X-Api-Version: FUZZ'"
    )


def validate_tls_cert_pair(client_cert: Optional[str], client_key: Optional[str]) -> None:
    """Ensure --client-key is not supplied without --client-cert."""
    if client_key and not client_cert:
        raise ConfigError("--client-key requires --client-cert")


def validate_regex(pattern: Optional[str]) -> Optional[re.Pattern[str]]:
    """Compile filter regex cleanly, raising ConfigError on invalid regex."""
    if not pattern:
        return None
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ConfigError(f"Invalid --filter-regex pattern {pattern!r}: {exc}") from exc
