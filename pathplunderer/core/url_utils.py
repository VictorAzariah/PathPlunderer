"""URL normalization, resolution, origin scoping, and multi-path context helpers."""

from __future__ import annotations

import posixpath
import re
from typing import List, Optional, Sequence, Tuple
from urllib.parse import ParseResult, quote, unquote, urljoin, urlparse, urlunparse

# RFC 3986 unreserved characters safe to decode during canonicalization
_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")
_INVALID_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "void:", "about:", "sms:")


def normalize_port(scheme: str, port: Optional[int]) -> Optional[int]:
    """Return None when port is the standard default for scheme, else port."""
    s = (scheme or "").lower()
    if port is None:
        return None
    if (s == "http" and port == 80) or (s == "https" and port == 443):
        return None
    return port


def build_netloc(parsed: ParseResult) -> str:
    """Build normalized netloc with lowercase hostname and stripped default ports."""
    host = (parsed.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    port = normalize_port(parsed.scheme, port)
    if port is not None:
        return f"{host}:{port}"
    return host


def get_origin(url: str) -> Tuple[str, str, Optional[int]]:
    """Return normalized (scheme, hostname, non_default_port) tuple for origin checks."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    try:
        port = normalize_port(scheme, parsed.port)
    except ValueError:
        port = None
    return (scheme, host, port)


def origin_url(url: str) -> str:
    """Return canonical origin string like 'https://example.com' or 'http://127.0.0.1:8080'."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "http").lower()
    netloc = build_netloc(parsed)
    return f"{scheme}://{netloc}"


def same_origin(url_a: str, url_b: str) -> bool:
    """Return True if two URLs share the exact normalized (scheme, host, port)."""
    orig_a = get_origin(url_a)
    orig_b = get_origin(url_b)
    return bool(orig_a[0] and orig_a[1]) and orig_a == orig_b


def normalize_percent_encoding(value: str) -> str:
    """Decode percent-encoded unreserved characters and uppercase remaining hex escapes."""
    def _repl(match: re.Match[str]) -> str:
        hex_code = match.group(1).upper()
        ch = chr(int(hex_code, 16))
        if ch in _UNRESERVED:
            return ch
        return f"%{hex_code}"

    return _HEX_RE.sub(_repl, value)


def normalize_path(
    path: str,
    *,
    case_sensitive: bool = True,
    trailing_slash: str = "preserve",
) -> str:
    """Normalize URL path: collapse //, resolve . and .., normalize escapes and trailing slash.

    trailing_slash:
      - 'preserve': keep trailing '/' if present on the resolved path (root is always '/')
      - 'ensure':   always end with '/'
      - 'strip':    remove trailing '/' except for root '/'
    """
    raw = path or "/"
    if not raw.startswith("/"):
        raw = "/" + raw

    had_trailing = raw.endswith("/") or raw.endswith("/.") or raw.endswith("/..") or raw in ("/", ".", "..")
    collapsed = re.sub(r"/{2,}", "/", raw)
    collapsed = normalize_percent_encoding(collapsed)

    normed = posixpath.normpath(collapsed)
    # posixpath.normpath turns '//foo' into '//foo' on POSIX edge cases; strip extras
    while normed.startswith("//"):
        normed = "/" + normed.lstrip("/")
    if not normed.startswith("/"):
        normed = "/" + normed

    if had_trailing and normed != "/" and not normed.endswith("/"):
        normed += "/"

    if not case_sensitive:
        normed = normed.lower()

    if trailing_slash == "ensure":
        if not normed.endswith("/"):
            normed += "/"
    elif trailing_slash == "strip":
        if normed != "/" and normed.endswith("/"):
            normed = normed.rstrip("/")
    elif trailing_slash != "preserve":
        raise ValueError(f"Unsupported trailing_slash mode: {trailing_slash!r}")

    return normed


def canonicalize_url(
    url: str,
    *,
    case_sensitive: bool = False,
    trailing_slash: str = "preserve",
    keep_query: bool = True,
) -> str:
    """Produce canonical URL string for deduplication and comparison."""
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "http").lower()
    netloc = build_netloc(parsed)
    path = normalize_path(
        parsed.path or "/",
        case_sensitive=case_sensitive,
        trailing_slash=trailing_slash,
    )
    query = parsed.query if keep_query else ""
    return urlunparse((scheme, netloc, path, "", query, ""))


def canonical_dir_url(url: str, *, case_sensitive: bool = False) -> str:
    """Return canonical directory URL (always ending with '/', no query/fragment)."""
    return canonicalize_url(
        url,
        case_sensitive=case_sensitive,
        trailing_slash="ensure",
        keep_query=False,
    )


def target_base_dir_url(url: str, *, case_sensitive: bool = False) -> str:
    """Return base-directory URL for a target URL, stripping a trailing filename when present."""
    parsed = urlparse((url or "").strip())
    scheme = (parsed.scheme or "http").lower()
    netloc = build_netloc(parsed)
    raw_path = parsed.path or "/"
    if not raw_path.endswith("/"):
        last_seg = raw_path.rsplit("/", 1)[-1]
        if "." in last_seg and not last_seg.startswith("."):
            raw_path = raw_path.rsplit("/", 1)[0] + "/"
    path = normalize_path(raw_path, case_sensitive=case_sensitive, trailing_slash="ensure")
    return urlunparse((scheme, netloc, path, "", "", ""))


def are_equivalent_urls(
    url_a: str,
    url_b: str,
    *,
    case_sensitive: bool = False,
    ignore_trailing_slash: bool = False,
) -> bool:
    """Compare two URLs for equivalence under canonical normalization rules."""
    ts_mode = "strip" if ignore_trailing_slash else "preserve"
    return canonicalize_url(
        url_a, case_sensitive=case_sensitive, trailing_slash=ts_mode
    ) == canonicalize_url(
        url_b, case_sensitive=case_sensitive, trailing_slash=ts_mode
    )


def is_valid_http_url(url: str) -> bool:
    """Check whether string is a valid HTTP/HTTPS URL with a non-empty hostname."""
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)


def resolve_url(base_url: str, raw_ref: str) -> Optional[str]:
    """Safely resolve a discovered reference relative to base_url, preserving query strings.

    Handles absolute URLs, protocol-relative //, root-relative /, relative paths,
    ./ and ../ segments, and query strings while stripping fragments.
    """
    if not raw_ref:
        return None
    ref = raw_ref.strip()
    if not ref:
        return None

    ref_lower = ref.lower()
    if ref_lower.startswith(_INVALID_SCHEMES) or ref.startswith("#"):
        return None
    if any(ch in ref for ch in ("\r", "\n", "\t", "<", ">", "{", "}")):
        return None

    # Strip fragment early so urljoin doesn't reattach it
    if "#" in ref:
        ref = ref.split("#", 1)[0].strip()
        if not ref:
            return None

    try:
        joined = urljoin(base_url, ref)
        parsed = urlparse(joined)
    except Exception:
        return None

    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return None

    # Preserve original path casing and trailing slash while normalizing dot segments & netloc
    return canonicalize_url(
        joined,
        case_sensitive=True,
        trailing_slash="preserve",
        keep_query=True,
    )


def normalize_context_path(ctx_path: str) -> str:
    """Normalize a user-supplied --crawl-path or --probe-path into '/path/' form."""
    cleaned = (ctx_path or "").strip()
    if not cleaned or cleaned == "/":
        return "/"
    return normalize_path(cleaned, case_sensitive=True, trailing_slash="ensure")


def is_within_subpath(
    candidate_url: str,
    base_url: str,
    *,
    case_sensitive: bool = False,
) -> bool:
    """Return True if candidate_url shares origin with base_url and resides under its path."""
    if not same_origin(candidate_url, base_url):
        return False
    cand_path = normalize_path(
        urlparse(candidate_url).path or "/",
        case_sensitive=case_sensitive,
        trailing_slash="ensure",
    )
    base_path = normalize_path(
        urlparse(base_url).path or "/",
        case_sensitive=case_sensitive,
        trailing_slash="ensure",
    )
    if base_path == "/":
        return True
    return cand_path == base_path or cand_path.startswith(base_path)


def extract_parent_dirs(
    url: str,
    base_url: str,
    *,
    case_sensitive: bool = False,
) -> List[str]:
    """Return intermediate directory URLs between base_url and url (preserving casing)."""
    if not is_within_subpath(url, base_url, case_sensitive=case_sensitive):
        return []

    parsed_u = urlparse(url)
    raw_path = normalize_path(parsed_u.path or "/", case_sensitive=True, trailing_slash="preserve")
    base_norm = normalize_path(urlparse(base_url).path or "/", case_sensitive=True, trailing_slash="ensure")

    # Determine directory portion of raw_path
    if raw_path.endswith("/"):
        dir_path = raw_path
    else:
        dir_path = raw_path.rsplit("/", 1)[0] + "/"

    base_cmp = base_norm if case_sensitive else base_norm.lower()
    dir_cmp = dir_path if case_sensitive else dir_path.lower()

    if len(dir_cmp) <= len(base_cmp):
        return []

    rel = dir_path[len(base_norm):].strip("/") if dir_cmp.startswith(base_cmp) else ""
    if not rel:
        return []

    orig = origin_url(base_url)
    parents: List[str] = []
    acc = base_norm.rstrip("/")
    for seg in rel.split("/"):
        if not seg:
            continue
        acc = f"{acc}/{seg}"
        parents.append(f"{orig}{acc}/")
    return parents


def expand_url_with_context_paths(
    resolved_url: str,
    base_url: str,
    context_paths: Sequence[str],
    *,
    raw_ref: Optional[str] = None,
    case_sensitive: bool = False,
    same_origin_only: bool = True,
) -> List[Tuple[str, str]]:
    """Combine a resolved endpoint with configured alternative path contexts.

    Always preserves ``(resolved_url, "source")`` first. Then generates valid
    origin-scoped URLs under each configured ``context_paths`` entry without
    overwriting the original URL, flattening nested paths, or double-prefixing
    existing context prefixes.
    """
    if same_origin_only and not same_origin(resolved_url, base_url):
        return []

    results: List[Tuple[str, str]] = [(resolved_url, "source")]
    seen_keys = {
        canonicalize_url(resolved_url, case_sensitive=case_sensitive, trailing_slash="preserve")
    }

    if not context_paths:
        return results

    res_parsed = urlparse(resolved_url)
    base_parsed = urlparse(base_url)
    orig = origin_url(base_url)
    res_path = normalize_path(res_parsed.path or "/", case_sensitive=True, trailing_slash="preserve")
    base_dir_path = normalize_path(base_parsed.path or "/", case_sensitive=True, trailing_slash="ensure")

    res_path_cmp = res_path if case_sensitive else res_path.lower()
    base_dir_cmp = base_dir_path if case_sensitive else base_dir_path.lower()

    # Preserve subpath relative to target base_url when nested inside it,
    # otherwise relative to domain root.
    if base_dir_path != "/" and res_path_cmp.startswith(base_dir_cmp):
        sub_path = res_path[len(base_dir_path):].lstrip("/")
    else:
        sub_path = res_path.lstrip("/")

    for raw_ctx in context_paths:
        if not raw_ctx or not raw_ctx.strip():
            continue
        ctx_norm = normalize_context_path(raw_ctx)
        ctx_cmp = ctx_norm if case_sensitive else ctx_norm.lower()
        ctx_no_slash_cmp = ctx_cmp.rstrip("/") or "/"

        # Avoid duplicating /secure/secure/... if resolved_url is already in ctx_norm
        if ctx_norm != "/" and (
            res_path_cmp == ctx_no_slash_cmp or res_path_cmp.startswith(ctx_cmp)
        ):
            continue

        candidate_rel = sub_path
        if not candidate_rel and raw_ref and not raw_ref.startswith(("/", "http://", "https://", "//")):
            candidate_rel = raw_ref.split("#", 1)[0].split("?", 1)[0].lstrip("./")

        combined_path = (ctx_norm.rstrip("/") + "/" + candidate_rel.lstrip("/")) if candidate_rel else ctx_norm
        combined_path = normalize_path(combined_path, case_sensitive=True, trailing_slash="preserve")
        candidate_url = urlunparse((
            base_parsed.scheme.lower() or "http",
            build_netloc(base_parsed),
            combined_path,
            "",
            res_parsed.query,
            "",
        ))

        if same_origin_only and not same_origin(candidate_url, base_url):
            continue

        key = canonicalize_url(candidate_url, case_sensitive=case_sensitive, trailing_slash="preserve")
        if key not in seen_keys:
            seen_keys.add(key)
            results.append((candidate_url, ctx_norm.rstrip("/") or "/"))

    return results


def expand_discovery_url(
    raw_ref: str,
    source_url: str,
    *,
    target_url: str,
    given_url: Optional[str] = None,
    case_sensitive: bool = False,
    same_origin_only: bool = True,
) -> List[Tuple[str, str]]:
    """Resolve a path from robots.txt or a sitemap against origin, given URL, and base-directory URL.

    For absolute or protocol-relative URLs (``http://``, ``https://``, ``//``),
    returns only the resolved URL with label ``"source"``. For relative or
    root-relative paths (e.g. ``/page`` or ``page``), resolves them against
    the user-given URL, target base-directory URL (stripping trailing filename
    when applicable), and the origin root URL, deduplicating candidates and
    avoiding double-prefixing existing subpaths.
    """
    cleaned = (raw_ref or "").strip()
    if not cleaned:
        return []

    resolved = resolve_url(source_url, cleaned)
    if not resolved:
        return []
    if same_origin_only and not same_origin(resolved, target_url):
        return []

    if cleaned.lower().startswith(("http://", "https://", "//")):
        return [(resolved, "source")]

    roots: List[Tuple[str, str]] = []
    seen_roots: set[str] = set()
    candidates = [
        (target_base_dir_url(given_url, case_sensitive=True) if given_url else "", "target"),
        (target_base_dir_url(target_url, case_sensitive=True), "target"),
        (origin_url(target_url) + "/", "base"),
    ]
    for candidate_root, label in candidates:
        if not candidate_root:
            continue
        norm_root = canonical_dir_url(candidate_root, case_sensitive=True)
        root_key = canonical_dir_url(candidate_root, case_sensitive=case_sensitive)
        if root_key in seen_roots:
            continue
        seen_roots.add(root_key)
        roots.append((norm_root, label))

    ref_no_frag = cleaned.split("#", 1)[0]
    if "?" in ref_no_frag:
        ref_path, ref_query = ref_no_frag.split("?", 1)
    else:
        ref_path, ref_query = ref_no_frag, ""
    rel_path = normalize_path(ref_path or "/", case_sensitive=True, trailing_slash="preserve")
    rel_path_cmp = rel_path if case_sensitive else rel_path.lower()

    results: List[Tuple[str, str]] = []
    seen_keys: set[str] = set()
    for root_url, label in roots:
        parsed_root = urlparse(root_url)
        root_dir = normalize_path(parsed_root.path or "/", case_sensitive=True, trailing_slash="ensure")
        root_dir_cmp = root_dir if case_sensitive else root_dir.lower()
        root_no_slash_cmp = root_dir_cmp.rstrip("/") or "/"

        if root_dir == "/":
            combined_path = rel_path
        elif rel_path_cmp == root_no_slash_cmp or rel_path_cmp.startswith(root_dir_cmp):
            combined_path = rel_path
        else:
            combined_path = normalize_path(
                root_dir.rstrip("/") + "/" + rel_path.lstrip("/"),
                case_sensitive=True,
                trailing_slash="preserve",
            )

        candidate_url = urlunparse((
            parsed_root.scheme.lower() or "http",
            build_netloc(parsed_root),
            combined_path,
            "",
            ref_query,
            "",
        ))
        if same_origin_only and not same_origin(candidate_url, target_url):
            continue
        key = canonicalize_url(candidate_url, case_sensitive=case_sensitive, trailing_slash="preserve")
        if key not in seen_keys:
            seen_keys.add(key)
            results.append((candidate_url, label))

    return results


def expand_robots_url(
    raw_ref: str,
    robots_url: str,
    *,
    target_url: str,
    given_url: Optional[str] = None,
    case_sensitive: bool = False,
    same_origin_only: bool = True,
) -> List[Tuple[str, str]]:
    """Backwards-compatible wrapper around :func:`expand_discovery_url` for robots.txt paths."""
    return expand_discovery_url(
        raw_ref,
        robots_url,
        target_url=target_url,
        given_url=given_url,
        case_sensitive=case_sensitive,
        same_origin_only=same_origin_only,
    )


def url_extension(url: str) -> str:
    """Extract lowercase file extension (including dot) from URL path, or ''."""
    path = urlparse(url).path.lower()
    fname = path.rsplit("/", 1)[-1]
    if "." in fname and not fname.startswith("."):
        return "." + fname.rsplit(".", 1)[-1]
    if fname.startswith(".") and fname.count(".") > 1:
        return "." + fname.rsplit(".", 1)[-1]
    return ""


def encode_fuzz_value(word: str, in_query: bool = False) -> str:
    """Encode wordlist payload for FUZZ substitution while keeping path slashes intact in paths."""
    return quote(word, safe="" if in_query else "/")


def decode_for_display(url: str) -> str:
    """Safely unquote URL path for human-readable diagnostics without mutating structure."""
    try:
        return unquote(url)
    except Exception:
        return url
