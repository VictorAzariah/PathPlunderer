"""Endpoint extraction (HTML/JS/CSS/robots/sitemap), 403 bypasses, param mining, secrets, and Wayback."""

from __future__ import annotations

import gzip
import html
import io
import json
import random
import re
import sys
import threading
import zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

from ...constants import BACKUP_EXTS, BYPASS_HEADERS, PARAM_WORDLIST_BUILTIN
from ...core.response_analyzer import looks_sensitive
from ...core.secrets import deduplicate_secrets, extract_secrets, redact_secret, secret_dedup_key
from ...core.url_utils import canonicalize_url, resolve_url, same_origin, url_extension
from ...output import Fore, ScanResult, Style, tqdm
from .asset_discovery import is_sourcemap_url, parse_sourcemap_json
from .interrupt import drain_futures_interruptible

_HTML_ATTR_RE = re.compile(
    r'\b(?:href|src|action|data-url|data-href|data-src|data-action|data-link|'
    r'poster|ping|formaction)\s*=\s*(?:"([^"<>]{1,500})"|\'([^\'<>]{1,500})\')',
    re.IGNORECASE,
)
_SRCSET_RE = re.compile(r'\bsrcset\s*=\s*(?:"([^"<>]+)"|\'([^\'<>]+)\')', re.IGNORECASE)
_META_REFRESH_RE = re.compile(r'\burl\s*=\s*["\']?([^"\'<>\s;,]{2,400})', re.IGNORECASE)
_CSS_URL_RE = re.compile(r'url\(\s*["\']?([^"\'()\s]{2,400})["\']?\s*\)', re.IGNORECASE)
_JS_CALL_RE = re.compile(
    r'(?:fetch|axios\.(?:get|post|put|delete|patch|head)|'
    r'\$\.(?:get|post|ajax)|open)\s*\(\s*["\']([^"\'<>\s]{2,400})["\']'
)
_JS_KV_RE = re.compile(
    r'(?:url|path|endpoint|href|src|action|route)\s*[:=]\s*["\']([^"\'<>\s]{2,400})["\']'
)
_JS_IMPORT_RE = re.compile(
    r'(?:require\s*\(\s*|from\s+)["\']([^"\'<>\s]{2,400})["\']'
)
_ABS_PATH_LITERAL_RE = re.compile(r'["\'](/[a-zA-Z0-9_\-./?=&%]{2,250})["\']')
_ROBOTS_DIRECTIVE_RE = re.compile(
    r'^\s*(Allow|Disallow|Sitemap)\s*:\s*([^\s#]+)',
    re.IGNORECASE | re.MULTILINE,
)
_SITEMAP_BLOCK_RE = re.compile(
    r'<(?:[a-z0-9_.-]+:)?sitemap\b[^>]*>.*?<(?:[a-z0-9_.-]+:)?loc\b[^>]*>\s*(?:<!\[CDATA\[(.*?)\]\]>|([^<\s]+))\s*</(?:[a-z0-9_.-]+:)?loc>.*?</(?:[a-z0-9_.-]+:)?sitemap>',
    re.IGNORECASE | re.DOTALL,
)
_SITEMAP_LOC_RE = re.compile(
    r'<(?:[a-z0-9_.-]+:)?loc\b[^>]*>\s*(?:<!\[CDATA\[(.*?)\]\]>|([^<\s]+))\s*</(?:[a-z0-9_.-]+:)?loc>',
    re.IGNORECASE,
)
_SITEMAP_INDEX_RE = re.compile(r'<(?:[a-z0-9_.-]+:)?sitemapindex\b', re.IGNORECASE)
_SITEMAP_ROOT_RE = re.compile(r'<(?:[a-z0-9_.-]+:)?(?:urlset|sitemapindex)\b', re.IGNORECASE)
_RSS_LINK_RE = re.compile(
    r'<(?:[a-z0-9_.-]+:)?link\b[^>]*>\s*(?:<!\[CDATA\[(.*?)\]\]>|([^<\s]+))\s*</(?:[a-z0-9_.-]+:)?link>',
    re.IGNORECASE,
)
_HTML_LINK_TAG_RE = re.compile(r'<link\b[^>]*>', re.IGNORECASE)
_HTML_LINK_REL_RE = re.compile(r'\brel\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))', re.IGNORECASE)
_HTML_LINK_HREF_RE = re.compile(r'\bhref\s*=\s*(?:"([^"<>]+)"|\'([^\'<>]+)\'|([^\s>]+))', re.IGNORECASE)
_LINK_HEADER_SITEMAP_RE = re.compile(
    r'<([^>]+)>\s*;[^,]*\brel\s*=\s*"?[^">]*\bsitemap\b[^">]*"?',
    re.IGNORECASE,
)
_FULL_URL_RE = re.compile(r'https?://[^\s"\'<>\\]+', re.IGNORECASE)
_MAX_GZIP_SITEMAP_BYTES = 5 * 1024 * 1024


def is_sitemap_url(url: str) -> bool:
    """Return True if the URL path or query contains 'sitemap' (case-insensitive)."""
    parsed = urlparse(url or "")
    return "sitemap" in (parsed.path or "").lower() or "sitemap" in (parsed.query or "").lower()


def is_gzip_sitemap_url(url: str) -> bool:
    """Return True if URL looks like a gzip-compressed sitemap (e.g. sitemap.xml.gz)."""
    return is_sitemap_url(url) and (urlparse(url or "").path or "").lower().endswith(".gz")


def decompress_gzip_sitemap(data: bytes, max_bytes: int = _MAX_GZIP_SITEMAP_BYTES) -> str:
    """Safely decompress a gzipped sitemap payload with an output size cap."""
    if not data:
        return ""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            raw = gz.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]
        return raw.decode("utf-8", errors="replace")
    except (OSError, EOFError, ValueError, zlib.error):
        return ""


def is_robots_response(url: str, body: str, content_type: str = "") -> bool:
    """Return True if URL, Content-Type, or body indicates a robots.txt document."""
    if not body:
        return False
    ct_low = (content_type or "").lower()
    path_low = urlparse(url).path.lower()
    body_low = body.lower()
    return path_low.endswith("/robots.txt") or (
        "text/plain" in ct_low and ("user-agent:" in body_low or "disallow:" in body_low)
    )


def is_sitemap_response(url: str, body: str, content_type: str = "") -> bool:
    """Return True if URL, Content-Type, or body indicates any kind of sitemap."""
    if not body:
        return False
    ct_low = (content_type or "").lower()
    path_low = urlparse(url).path.lower()
    head = body[:2048]
    head_low = head.lower()
    return (
        is_sitemap_url(url)
        or path_low.endswith(".xml")
        or "xml" in ct_low
        or bool(_SITEMAP_ROOT_RE.search(head))
        or ("<sitemap" in head_low and "<loc" in head_low and "<html" not in head_low)
    )


def extract_link_header_sitemaps(
    base_url: str,
    link_header: str,
    same_origin_only: bool = True,
) -> List[Tuple[str, str]]:
    """Extract (resolved_url, raw_ref) sitemap links from an HTTP Link header."""
    if not link_header:
        return []
    seen: Set[str] = set()
    refs: List[Tuple[str, str]] = []
    for m in _LINK_HEADER_SITEMAP_RE.finditer(link_header):
        raw_val = html.unescape((m.group(1) or "").strip())
        if not raw_val:
            continue
        resolved = resolve_url(base_url, raw_val)
        if not resolved or (same_origin_only and not same_origin(resolved, base_url)):
            continue
        key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
        if key not in seen:
            seen.add(key)
            refs.append((resolved, raw_val))
    return refs


def extract_html_sitemap_links(
    base_url: str,
    body: str,
    same_origin_only: bool = True,
) -> List[Tuple[str, str]]:
    """Extract (resolved_url, raw_ref) from HTML <link rel='sitemap' href='...'> tags."""
    if not body or "<link" not in body.lower():
        return []
    seen: Set[str] = set()
    refs: List[Tuple[str, str]] = []
    for tag_m in _HTML_LINK_TAG_RE.finditer(body):
        tag = tag_m.group(0)
        rel_m = _HTML_LINK_REL_RE.search(tag)
        if not rel_m:
            continue
        rel_val = (rel_m.group(1) or rel_m.group(2) or rel_m.group(3) or "").lower()
        if "sitemap" not in rel_val.split():
            continue
        href_m = _HTML_LINK_HREF_RE.search(tag)
        if not href_m:
            continue
        raw_val = html.unescape((href_m.group(1) or href_m.group(2) or href_m.group(3) or "").strip())
        if not raw_val:
            continue
        resolved = resolve_url(base_url, raw_val)
        if not resolved or (same_origin_only and not same_origin(resolved, base_url)):
            continue
        key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
        if key not in seen:
            seen.add(key)
            refs.append((resolved, raw_val))
    return refs


def extract_robots_references(
    base_url: str,
    body: str,
    same_origin_only: bool = True,
) -> List[Tuple[str, str, str]]:
    """Extract (resolved_url, raw_ref, directive) tuples from a robots.txt body.

    ``directive`` is lowercased: ``"allow"``, ``"disallow"``, or ``"sitemap"``.
    Strips wildcard suffixes and trailing ``$`` anchors from Allow/Disallow rules.
    """
    if not body:
        return []

    seen: Dict[str, int] = {}
    refs: List[Tuple[str, str, str]] = []
    for m in _ROBOTS_DIRECTIVE_RE.finditer(body):
        directive = m.group(1).lower()
        val = m.group(2).strip()
        if directive in ("allow", "disallow"):
            if "*" in val:
                val = val.split("*", 1)[0]
            val = val.rstrip("$")
            if not val or val == "/":
                continue
        if not val:
            continue
        resolved = resolve_url(base_url, val)
        if not resolved:
            continue
        if same_origin_only and not same_origin(resolved, base_url):
            continue
        key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
        if key in seen:
            idx = seen[key]
            # Preserve sitemap classification if the same URL also appears in Sitemap:
            if directive == "sitemap" and refs[idx][2] != "sitemap":
                refs[idx] = (resolved, val, directive)
            continue
        seen[key] = len(refs)
        refs.append((resolved, val, directive))
    return refs


def extract_sitemap_references(
    base_url: str,
    body: str,
    same_origin_only: bool = True,
    content_type: str = "",
) -> List[Tuple[str, str, bool]]:
    """Extract (resolved_url, raw_ref, is_child_sitemap) tuples from XML, RSS/Atom, text, or JSON sitemaps."""
    if not body:
        return []

    head = body[:2048]
    head_low = head.lower()
    ct_low = (content_type or "").lower()
    path_low = urlparse(base_url).path.lower()
    is_sitemap_index = bool(_SITEMAP_INDEX_RE.search(head))
    seen: Dict[str, int] = {}
    refs: List[Tuple[str, str, bool]] = []

    def _add(raw_val: str, is_child: bool = False) -> None:
        cleaned = html.unescape((raw_val or "").strip())
        if not cleaned:
            return
        resolved = resolve_url(base_url, cleaned)
        if not resolved:
            return
        if same_origin_only and not same_origin(resolved, base_url):
            return
        eff_child = bool(is_child or is_sitemap_url(resolved))
        key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
        if key in seen:
            idx = seen[key]
            if eff_child and not refs[idx][2]:
                refs[idx] = (resolved, cleaned, True)
            return
        seen[key] = len(refs)
        refs.append((resolved, cleaned, eff_child))

    # 1. XML sitemap indexes (<sitemap><loc>...</loc></sitemap>) & generic <loc> (supports namespaces & CDATA)
    for m in _SITEMAP_BLOCK_RE.finditer(body):
        _add(m.group(1) or m.group(2) or "", True)
    for m in _SITEMAP_LOC_RE.finditer(body):
        _add(m.group(1) or m.group(2) or "", is_sitemap_index)

    # 2. RSS / Atom XML feeds used as sitemaps (<link>https://...</link>)
    if path_low.endswith(".xml") or "xml" in ct_low or "<rss" in head_low or "<feed" in head_low:
        for m in _RSS_LINK_RE.finditer(body):
            _add(m.group(1) or m.group(2) or "", False)

    # 3. JSON sitemaps (e.g. sitemap.json or application/json with 'sitemap' in URL)
    if is_sitemap_url(base_url) and ("json" in ct_low or path_low.endswith(".json") or head.lstrip().startswith(("{", "["))):
        for m in _FULL_URL_RE.finditer(body):
            _add(m.group(0), False)
        for m in _ABS_PATH_LITERAL_RE.finditer(body):
            _add(m.group(1), False)

    # 4. Plain-text sitemaps (one URL or /path per line)
    looks_html = "<html" in head_low or "<!doctype html" in head_low or "<a " in head_low
    looks_xml = "<urlset" in head_low or "<sitemapindex" in head_low or "<loc" in head_low
    if (
        is_sitemap_url(base_url)
        and not looks_html
        and not looks_xml
        and not is_robots_response(base_url, body, content_type=content_type)
        and (
            "text/plain" in ct_low
            or path_low.endswith(".txt")
            or "<" not in head
        )
    ):
        for line in body.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or any(ch.isspace() for ch in stripped):
                continue
            if stripped.startswith(("http://", "https://", "//", "/")):
                _add(stripped, False)

    return refs


def extract_link_references(
    base_url: str,
    body: str,
    same_origin_only: bool = True,
    content_type: str = "",
) -> List[Tuple[str, str]]:
    """Extract (resolved_url, raw_ref) pairs from HTML, JS, CSS, robots.txt, and sitemaps.

    Preserves query strings, strips fragments, resolves relative and ``../`` references
    against ``base_url``, and enforces origin equality when ``same_origin_only=True``.
    """
    if not body:
        return []

    seen: Set[str] = set()
    refs: List[Tuple[str, str]] = []

    def _add(raw_ref: str) -> None:
        if not raw_ref:
            return
        cleaned = raw_ref.strip()
        if not cleaned:
            return
        resolved = resolve_url(base_url, cleaned)
        if not resolved:
            return
        if same_origin_only and not same_origin(resolved, base_url):
            return
        key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
        if key not in seen:
            seen.add(key)
            refs.append((resolved, cleaned))

    # 1. robots.txt directives
    if is_robots_response(base_url, body, content_type=content_type):
        for resolved, raw_val, _directive in extract_robots_references(
            base_url,
            body,
            same_origin_only=same_origin_only,
        ):
            key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
            if key not in seen:
                seen.add(key)
                refs.append((resolved, raw_val))

    # 2. XML / text / JSON sitemap entries
    if is_sitemap_response(base_url, body, content_type=content_type):
        for resolved, raw_val, _is_child in extract_sitemap_references(
            base_url,
            body,
            same_origin_only=same_origin_only,
            content_type=content_type,
        ):
            key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
            if key not in seen:
                seen.add(key)
                refs.append((resolved, raw_val))

    # 3. HTML attributes (href, src, action, iframe src, script src, data-*, etc.)
    for m in _HTML_ATTR_RE.finditer(body):
        _add(m.group(1) or m.group(2) or "")

    # 4. srcset
    for m in _SRCSET_RE.finditer(body):
        raw_set = m.group(1) or m.group(2) or ""
        for entry in raw_set.split(","):
            part = entry.strip().split(" ", 1)[0]
            if part:
                _add(part)

    # 5. <meta http-equiv="refresh" content="0; url=...">
    for m in _META_REFRESH_RE.finditer(body):
        _add(m.group(1))

    # 6. Inline/linked CSS url(...)
    for m in _CSS_URL_RE.finditer(body):
        _add(m.group(1))

    # 7. JS API calls, route keys, imports, and path literals
    for m in _JS_CALL_RE.finditer(body):
        _add(m.group(1))
    for m in _JS_KV_RE.finditer(body):
        _add(m.group(1))
    for m in _JS_IMPORT_RE.finditer(body):
        _add(m.group(1))
    for m in _ABS_PATH_LITERAL_RE.finditer(body):
        val = m.group(1)
        # Skip protocol-relative strings captured starting with '//' unless valid host/origin
        _add(val)

    return refs


def extract_links(
    base_url: str,
    body: str,
    same_origin_only: bool = True,
    content_type: str = "",
) -> List[str]:
    """Extract resolved URLs from HTML/JS/CSS/robots/sitemap bodies."""
    return [u for u, _ in extract_link_references(base_url, body, same_origin_only=same_origin_only, content_type=content_type)]


def generate_bypass_paths(base_url: str, path: str) -> List[Dict[str, Any]]:
    """Generate 100+ path, encoding, method, and header variations for 403 bypass checks."""
    p = path.lstrip("/") if path else ""
    b = base_url.rstrip("/")
    variants: List[Dict[str, Any]] = []

    def add(url: str, headers: Optional[Dict[str, str]] = None, method: str = "GET") -> None:
        variants.append({"url": url, "headers": headers or {}, "method": method})

    if p:
        add(f"{b}/{p}/*")
        add(f"{b}/{p}/.")
        add(f"{b}/{p}/..")
        add(f"{b}/{p}/./")
        add(f"{b}/{p}//")
        add(f"{b}//{p}")
        add(f"{b}//{p}//")
        add(f"{b}/./{p}/./")

        for enc in [
            "%20", "%09", "%00", "%3F", "%23", "%2A", "%3B", "%3D",
            "%26", "%24", "%40", "%5E", "%7C", "%7E", "%2e", "%2e%2e",
            "%2f", "%252f", "%255c", "%5c",
        ]:
            add(f"{b}/{p}{enc}")

        add(f"{b}/%2e/{p}")
        add(f"{b}/%2f/{p}")
        add(f"{b}/%2e%2e/{p}")
        add(f"{b}/{p}?")
        add(f"{b}/{p}#")
        add(f"{b}/{p}/?anything")
        add(f"{b}/{p}#fragment")
        add(f"{b}/{p}&")
        add(f"{b}/{p};")
        add(f"{b}/{p}..;/")
        add(f"{b}/{p}/..;/")
        add(f"{b}/{p}/;/")
        add(f"{b}/{p};/")

        add(f"{b}///{p}")
        add(f"{b}/{p}///")

        add(f"{b}/{p}\u200b")
        add(f"{b}/{p}\u00ad")

        add(f"{b}/{p}%00.html")
        add(f"{b}/{p}%00.php")

        add(f"{b}/{p}%09")
        add(f"{b}/{p}%0a")
        add(f"{b}/{p}%0d")

        add(f"{b}/{p.upper()}")
        add(f"{b}/{p.lower()}")
        mixed = "".join(ch.upper() if i % 2 == 0 else ch.lower() for i, ch in enumerate(p))
        add(f"{b}/{mixed}")

        for ext in [".html", ".php", ".json", ".xml", ".txt", ".asp", ".aspx", ".jsp", ".do", ".action", ".py", ".rb", ".cfm"]:
            add(f"{b}/{p}{ext}")
        for ext in BACKUP_EXTS:
            add(f"{b}/{p}{ext}")

        if not p.endswith("/"):
            add(f"{b}/{p}/")
            add(f"{b}/{p}./")

        for sp in ["/actuator", "/actuator/health", "/actuator/info", "/actuator/env"]:
            add(f"{b}/{p}{sp}")

        for sub in ["/index", "/login", "/admin", "/dashboard", "/debug", "/config", "/setup", "/api"]:
            add(f"{b}/{p}{sub}")

        for m in ["POST", "TRACE", "DEBUG", "OPTIONS", "HEAD", "PUT", "PATCH", "CONNECT"]:
            add(f"{b}/{p}", method=m)
        add(f"{b}/{p}", headers={"Content-Length": "0"}, method="POST")
        add(f"{b}/{p}", headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")

        segment_payloads = ["..;", ".;", ";", "..%3B", ".%3B", "%3B"]
        if "/" in p:
            parts = p.split("/")
            for payload in segment_payloads:
                for i in range(len(parts)):
                    new_parts = parts[:]
                    new_parts[i] = new_parts[i] + payload
                    add(f"{b}/" + "/".join(new_parts))
                for i in range(len(parts)):
                    new_parts = parts[:]
                    new_parts[i] = payload + new_parts[i]
                    add(f"{b}/" + "/".join(new_parts))
                add(f"{b}/{p}{payload}")
                add(f"{b}/{p}{payload}/")
        else:
            for payload in segment_payloads:
                add(f"{b}/{p}{payload}")
                add(f"{b}/{p}{payload}/")
                add(f"{b}/{payload}{p}")
                add(f"{b}/{payload}/{p}")

        # Header combos and additional path tricks for non-empty path
        add(f"{b}/{p}", headers={"X-Forwarded-For": "127.0.0.1, 127.0.0.2, 127.0.0.3"})
        add(f"{b}/{p}", headers={"X-Forwarded-For": "127.0.0.1:443"})
        add(f"{b}/{p}", headers={"X-Forwarded-For": "127.0.0.1\t127.0.0.2"})
        add(f"{b}/{p}", headers={"X-Forwarded-Host": f"{urlparse(b).netloc}"})
        add(f"{b}/{p}", headers={"X-Host": f"{urlparse(b).netloc}"})
        add(f"{b}/{p}", headers={"X-Original-URL": f"/{p}"})
        add(f"{b}/{p}", headers={"X-Rewrite-URL": f"/{p}"})
        if "/" in p:
            segs = p.split("/")
            add(f"{b}/{segs[0]};x=y/{'/'.join(segs[1:])}")
        add(f"{b}/{p.replace('/', '%c0%af')}")
        add(f"{b}/{p.replace('/', '%c1%9c')}")
        add(f"{b}/{p}.json")
        add(f"{b}/{p}.css")
        add(f"{b}/{p}.ico")
        add(f"{b}/{p}", headers={":path": f"/{p}/../{p}"})
        add(f"{b}/{p}../")
        add(f"{b}/{p}/%2e%2e/")
        add(f"{b}/{p}%3f")
        add(f"{b}/{p}%23")
        add(f"{b}/~1/{p}")
        add(f"{b}/{p}~1")
        add(f"{b}/{p}", headers={"Connection": "close"})
        add(f"{b}/{p}", headers={"X-HTTP-Version": "HTTP/1.0"})

        for h in BYPASS_HEADERS:
            add(f"{b}/{p}", headers=h)

        for k in ["X-Original-URL", "X-Rewrite-URL", "X-Override-URL", "X-Forwarded-Path"]:
            add(f"{b}/", headers={k: f"/{p}"})
            add(f"{b}/", headers={k: f"/{p}/"})

        for ip_header in ["X-Forwarded-For", "X-Real-IP", "True-Client-IP"]:
            for ip in ["127.0.0.1", "::1", "localhost", "0.0.0.0"]:
                add(f"{b}/{p}", headers={ip_header: ip})

        if "/" in p:
            parts = p.split("/")
            add(f"{b}/{';'.join(parts)}")
            add(f"{b}/{parts[0]};.js/{'/'.join(parts[1:])}")

        add(f"{b}/{p};jsessionid=abc123")
        add(f"{b}/{p};x=y")
        add(f"{b}/{p}/index.php/")
        add(f"{b}/{p}.php/")

        double = p.replace("/", "%252f").replace(".", "%252e")
        add(f"{b}/{double}")
        add(f"{b}/{p.replace('a', '\u0430').replace('e', '\u0435')}")

        add(f"{b}/{p}", headers={"Referer": f"{b}/{p}"})
        add(f"{b}/{p}", headers={"Origin": b})
        add(f"{b}/{p}", headers={"Referer": b + "/"})
    else:
        for suffix in ["/*", "/%2e/", "/.", "//", "///"]:
            add(f"{b}{suffix}")
        for enc in ["%20", "%09", "%3F", "%23", "%2e", "%2f"]:
            add(f"{b}/{enc}")
        add(f"{b}?")
        add(f"{b}#")
        add(f"{b}/~")
        for m in ["POST", "TRACE", "DEBUG", "OPTIONS", "HEAD"]:
            add(f"{b}/", method=m)
        for h in BYPASS_HEADERS:
            add(f"{b}/", headers=h)

    return variants


def run_bypass_for_target(
    *,
    base: str,
    path: str,
    request_fn: Callable[..., Any],
    should_filter_fn: Callable[[Any, str], bool],
    threads: int,
    verbose: int,
    no_color: bool,
    stop_event: threading.Event,
    on_result: Callable[[ScanResult, str], None],
    cancel_event: Optional[threading.Event] = None,
    pause_event: Optional[threading.Event] = None,
    interrupt_poll: Optional[Callable[[], Any]] = None,
) -> int:
    """Execute 403 bypass variations against a forbidden target URL."""
    yel = "" if no_color else Fore.YELLOW
    grn = "" if no_color else Fore.GREEN
    cyn = "" if no_color else Fore.CYAN
    red = "" if no_color else Fore.RED
    rst = "" if no_color else Fore.RESET

    tqdm.write(f"{yel}\n  [403 BYPASS] Targeting: {base}{path}{rst}")
    variations = generate_bypass_paths(base.rstrip("/"), path)
    bypass_found = 0
    lock = threading.Lock()

    def _aborted() -> bool:
        return stop_event.is_set() or (cancel_event is not None and cancel_event.is_set())

    def _wait_resumed() -> bool:
        while not _aborted():
            if pause_event is not None and not pause_event.is_set():
                pause_event.wait(0.05)
                continue
            return True
        return False

    def _try_var(var: Dict[str, Any]) -> Optional[Tuple[Dict[str, Any], Any]]:
        if not _wait_resumed():
            return None
        resp = request_fn(var["method"], var["url"], headers=var["headers"])
        if resp is None or _aborted() or should_filter_fn(resp, var["url"]):
            return None
        return var, resp

    def _on_bypass_item(item: Optional[Tuple[Dict[str, Any], Any]]) -> None:
        nonlocal bypass_found
        if item is None:
            return
        var, resp = item
        sc = resp.status_code
        size = len(getattr(resp, "content", b"") or b"")
        if sc < 400:
            with lock:
                bypass_found += 1
            hdrs = var["headers"]
            meth = var["method"]
            technique = ""
            if hdrs:
                k = list(hdrs.keys())[0]
                v = list(hdrs.values())[0]
                technique += f"  Header: {k}: {v}"
            if meth != "GET":
                technique += f"  Method: {meth}"
            if not technique:
                suffix = var["url"][len(base.rstrip("/")):]
                technique = f"  Path: {suffix}"
            msg = f"{grn}  [BYPASS ✓] [{sc}] [Size:{size}] {var['url']}{cyn}{technique}{rst}"
            tqdm.write(msg)
            res = ScanResult(
                url=var["url"],
                status=sc,
                size=size,
                method=meth,
                note=f"403BYPASS {technique.strip()}",
                discovery_source="bypass_403",
                tested=True,
            )
            on_result(res, f"[BYPASS OK] [{sc}] [Size:{size}] {var['url']} |{technique.strip()}")
        elif verbose >= 2:
            tqdm.write(f"{red}  [BYPASS] [{sc}] {var['url']}{rst}")

    ex = ThreadPoolExecutor(max_workers=max(1, min(threads, 40)))
    try:
        futures = [ex.submit(_try_var, v) for v in variations]
        drain_futures_interruptible(
            futures,
            stop_event=stop_event,
            cancel_event=cancel_event,
            interrupt_poll=interrupt_poll,
            on_result=_on_bypass_item,
        )
    finally:
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            ex.shutdown(wait=False)

    if bypass_found == 0 and verbose >= 1:
        tqdm.write(f"{red}  [403 BYPASS] No bypass found for {base}{path}{rst}")
    elif bypass_found:
        tqdm.write(f"{grn}  [403 BYPASS] {bypass_found} bypass(es) found for {base}{path}{rst}")
    return bypass_found


def mine_params(
    *,
    urls: List[str],
    results: List[ScanResult],
    discovered_words: Set[str],
    request_fn: Callable[..., Any],
    no_progress: bool,
    no_color: bool,
    stop_event: threading.Event,
    on_result: Callable[[ScanResult, str], None],
    target_url: str = "",
    page_bodies: Optional[List[Tuple[str, str]]] = None,
    secret_provenance: Optional[Dict[str, Dict[str, Any]]] = None,
    cancel_event: Optional[threading.Event] = None,
    pause_event: Optional[threading.Event] = None,
    interrupt_poll: Optional[Callable[[], Any]] = None,
    set_pbar: Optional[Callable[[Any], None]] = None,
) -> int:
    """Collect all params across all HTTP methods (with file & line, incl. browser Sources) + safe active probing."""
    from .param_audit import extract_all_parameters

    cyn = "" if no_color else Fore.CYAN
    grn = "" if no_color else Fore.GREEN
    yel = "" if no_color else Fore.YELLOW
    rst = "" if no_color else Fore.RESET
    b_grn = "" if no_color else (Fore.GREEN + Style.BRIGHT)
    s_rst = "" if no_color else Style.RESET_ALL

    # 1. Passively collect ALL parameters across ALL methods from URLs, HTML, JS/TS, OpenAPI, browser Sources & source maps
    eff_target = target_url or (urls[0] if urls else "")
    observed_params = extract_all_parameters(
        target_url=eff_target,
        results=results,
        page_bodies=page_bodies or (),
        secret_provenance=secret_provenance,
    )
    total_found = 0
    observed_loc: Dict[Tuple[str, str], Tuple[str, int, bool]] = {}
    if observed_params:
        tqdm.write(f"{b_grn}\n  [PARAM-MINE] Collected {len(observed_params)} parameter(s) across all methods & sources:{s_rst}")
        for op in observed_params:
            p_name = str(op["parameter"])
            p_method = str(op["method"])
            p_ep = str(op["endpoint"])
            p_file = str(op["source_file"])
            p_line = int(op["line"])
            p_from_sm = bool(op.get("from_source_map"))
            srcs_str = ", ".join(op["sources"])
            sm_tag = " [from source map]" if p_from_sm else ""
            observed_loc[(p_method, p_name.lower())] = (p_file, p_line, p_from_sm)
            observed_loc.setdefault(("ANY", p_name.lower()), (p_file, p_line, p_from_sm))
            line = f"  [PARAM-MINE]   {p_method:<7} {p_ep}  param={p_name}  ({p_file}:{p_line})  [{srcs_str}]{sm_tag}"
            tqdm.write(f"{grn}{line}{rst}")
            note_prefix = "PARAM" if p_method == "GET" else ("PARAM-HDR" if p_method == "HEADER" else f"PARAM-{p_method}")
            on_result(
                ScanResult(
                    url=p_ep,
                    status=200,
                    size=0,
                    method=p_method,
                    note=f"{note_prefix}:{p_name} ({p_file}:{p_line}){sm_tag}",
                    source_page=str(op["source_url"]),
                    discovery_source="param_mine_observed",
                ),
                line,
            )
            total_found += 1

    if not urls:
        tqdm.write(f"{cyn}\n  [PARAM-MINE] Done — {total_found} parameter(s) discovered.{rst}")
        return total_found

    tqdm.write(f"{cyn}\n  [PARAM-MINE] Active hidden-parameter probing across {len(urls)} URL(s) (safe GET/POST/JSON/HEADER)...{rst}")

    existing_params: List[str] = [str(op["parameter"]) for op in observed_params]
    for r in results:
        qs = urlparse(r.url).query
        if qs:
            existing_params.extend(k for k in parse_qs(qs).keys())

    candidates: List[str] = list(
        dict.fromkeys(existing_params + list(discovered_words) + PARAM_WORDLIST_BUILTIN)
    )
    header_candidates = [
        p
        for p in candidates
        if p.startswith("X-") or p in ("Authorization", "Cookie", "Origin", "Referer", "Accept", "Content-Type")
    ]
    param_candidates = [p for p in candidates if p not in header_candidates]
    tqdm.write(
        f"{cyn}  [PARAM-MINE] {len(param_candidates)} param candidates, "
        f"{len(header_candidates)} header candidates{rst}"
    )

    batch_size = 16

    import hashlib

    def _random_val() -> str:
        return "pp" + "".join(random.choices("abcdefghijklmnop0123456789", k=6))

    def _p_hash(text: str) -> str:
        return hashlib.md5(text.encode("utf-8", errors="replace")).hexdigest()

    def _diff_score(base_size: int, new_size: int) -> float:
        return abs(new_size - base_size) / max(base_size, 1)

    pbar = tqdm(total=len(urls), desc="  param-mine", unit="url", leave=False) if not no_progress else None
    if set_pbar and pbar:
        set_pbar(pbar)

    def _aborted() -> bool:
        if interrupt_poll:
            interrupt_poll()
        return stop_event.is_set() or (cancel_event is not None and cancel_event.is_set())

    try:
        for target_url in urls:
            if _aborted():
                break
            parsed = urlparse(target_url)
            if parsed.path.rsplit(".", 1)[-1].lower() in {
                "css", "js", "png", "jpg", "jpeg", "gif", "ico", "svg", "woff", "woff2", "ttf", "map", "eot",
            }:
                if pbar:
                    pbar.update(1)
                continue

            buster = _random_val()
            base_url_cb = target_url + ("&" if "?" in target_url else "?") + f"__cb={buster}"
            br = request_fn("GET", base_url_cb)
            if pbar:
                pbar.update(1)
            if br is None or br.status_code >= 500:
                continue

            base_size = len(getattr(br, "content", b"") or b"")
            base_text = br.text
            base_hash = _p_hash(base_text)
            base_status = br.status_code

            found_get: List[str] = []
            found_post: List[str] = []
            found_json: List[str] = []
            found_headers: List[str] = []

            for i in range(0, len(param_candidates), batch_size):
                if _aborted():
                    break
                batch = param_candidates[i : i + batch_size]
                param_vals = {p: _random_val() for p in batch}
                qs = "&".join(f"{p}={v}" for p, v in param_vals.items())
                test_url = target_url + ("&" if "?" in target_url else "?") + qs + f"&__cb={_random_val()}"
                resp = request_fn("GET", test_url)
                if resp is None:
                    continue
                if _diff_score(base_size, len(resp.content)) < 0.08 and _p_hash(resp.text) == base_hash:
                    continue
                for p, v in param_vals.items():
                    if _aborted():
                        break
                    confirm_url = target_url + ("&" if "?" in target_url else "?") + f"{p}={v}&__cb={_random_val()}"
                    cr = request_fn("GET", confirm_url)
                    if cr is None:
                        continue
                    reflected = v in cr.text
                    diff = _diff_score(base_size, len(cr.content))
                    if diff >= 0.08 or reflected:
                        found_get.append(f"{p}{' ⚑ reflected' if reflected else ''}")

            if _aborted():
                break
            post_base = request_fn(
                "POST",
                target_url,
                data="__cb=" + _random_val(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if post_base and post_base.status_code not in (404, 405, 501):
                pb_size = len(post_base.content)
                pb_hash = _p_hash(post_base.text)
                for i in range(0, len(param_candidates), batch_size):
                    if _aborted():
                        break
                    batch = param_candidates[i : i + batch_size]
                    param_vals = {p: _random_val() for p in batch}
                    body = "&".join(f"{p}={v}" for p, v in param_vals.items()) + "&__cb=" + _random_val()
                    resp = request_fn(
                        "POST",
                        target_url,
                        data=body,
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                    )
                    if resp is None:
                        continue
                    if _diff_score(pb_size, len(resp.content)) < 0.08 and _p_hash(resp.text) == pb_hash:
                        continue
                    for p, v in param_vals.items():
                        if _aborted():
                            break
                        cr = request_fn(
                            "POST",
                            target_url,
                            data=f"{p}={v}&__cb=" + _random_val(),
                            headers={"Content-Type": "application/x-www-form-urlencoded"},
                        )
                        if cr is None:
                            continue
                        reflected = v in cr.text
                        diff = _diff_score(pb_size, len(cr.content))
                        if diff >= 0.08 or reflected:
                            found_post.append(f"{p}{' ⚑ reflected' if reflected else ''}")

            if _aborted():
                break
            json_base = request_fn(
                "POST",
                target_url,
                data=json.dumps({"__cb": _random_val()}),
                headers={"Content-Type": "application/json"},
            )
            if json_base and json_base.status_code not in (404, 405, 415, 501):
                jb_size = len(json_base.content)
                jb_hash = _p_hash(json_base.text)
                for i in range(0, len(param_candidates), batch_size):
                    if _aborted():
                        break
                    batch = param_candidates[i : i + batch_size]
                    param_vals = {p: _random_val() for p in batch}
                    body = json.dumps(dict(param_vals, __cb=_random_val()))
                    resp = request_fn(
                        "POST",
                        target_url,
                        data=body,
                        headers={"Content-Type": "application/json"},
                    )
                    if resp is None:
                        continue
                    if _diff_score(jb_size, len(resp.content)) < 0.08 and _p_hash(resp.text) == jb_hash:
                        continue
                    for p, v in param_vals.items():
                        if _aborted():
                            break
                        cr = request_fn(
                            "POST",
                            target_url,
                            data=json.dumps({p: v, "__cb": _random_val()}),
                            headers={"Content-Type": "application/json"},
                        )
                        if cr is None:
                            continue
                        reflected = v in cr.text
                        diff = _diff_score(jb_size, len(cr.content))
                        if diff >= 0.08 or reflected:
                            found_json.append(f"{p}{' ⚑ reflected' if reflected else ''}")

            for hdr in header_candidates:
                if _aborted():
                    break
                v = _random_val()
                resp = request_fn("GET", target_url, headers={hdr: v})
                if resp is None:
                    continue
                diff = _diff_score(base_size, len(resp.content))
                reflected = v in resp.text
                if diff >= 0.08 or reflected:
                    found_headers.append(f"{hdr}{' ⚑ reflected' if reflected else ''}")

            if found_get or found_post or found_json or found_headers:
                tqdm.write(f"{b_grn}\n  [PARAM-MINE] ✓ {target_url}{s_rst}")
                src_fallback = urlparse(target_url).path.rsplit("/", 1)[-1] or target_url

                def _loc_str(m_lbl: str, p_tok: str) -> str:
                    hit = observed_loc.get((m_lbl, p_tok.lower())) or observed_loc.get(("ANY", p_tok.lower()))
                    if hit:
                        f_name, ln_no, from_sm = hit
                        return f"{f_name}:{ln_no}{' [from source map]' if from_sm else ''}"
                    return f"{src_fallback} (active-probe)"

                for p in sorted(set(found_get)):
                    p_tok = p.split()[0]
                    loc_s = _loc_str("GET", p_tok)
                    xss_note = "  ← value reflected — potential XSS/injection" if "⚑" in p else ""
                    line = f"  [PARAM-MINE]   GET    ?{p_tok}=<value>  ({loc_s}){xss_note}"
                    tqdm.write(f"{grn}{line}{rst}")
                    on_result(
                        ScanResult(
                            url=f"{target_url}?{p_tok}=VALUE",
                            status=base_status,
                            size=base_size,
                            method="GET",
                            note=f"PARAM:{p} ({loc_s})",
                            source_page=target_url,
                            discovery_source="param_mine",
                        ),
                        line,
                    )
                    total_found += 1
                for p in sorted(set(found_post)):
                    p_tok = p.split()[0]
                    loc_s = _loc_str("POST", p_tok)
                    xss_note = "  ← value reflected" if "⚑" in p else ""
                    line = f"  [PARAM-MINE]   POST   {p_tok}=<value>  ({loc_s}){xss_note}"
                    tqdm.write(f"{grn}{line}{rst}")
                    on_result(
                        ScanResult(
                            url=target_url,
                            status=base_status,
                            size=base_size,
                            method="POST",
                            note=f"PARAM-POST:{p} ({loc_s})",
                            source_page=target_url,
                            discovery_source="param_mine",
                        ),
                        line,
                    )
                    total_found += 1
                for p in sorted(set(found_json)):
                    p_tok = p.split()[0]
                    loc_s = _loc_str("POST", p_tok)
                    xss_note = "  ← value reflected" if "⚑" in p else ""
                    line = f"  [PARAM-MINE]   JSON   {p_tok}=<value>  ({loc_s}){xss_note}"
                    tqdm.write(f"{cyn}{line}{rst}")
                    on_result(
                        ScanResult(
                            url=target_url,
                            status=base_status,
                            size=base_size,
                            method="POST",
                            note=f"PARAM-JSON:{p} ({loc_s})",
                            source_page=target_url,
                            discovery_source="param_mine",
                        ),
                        line,
                    )
                    total_found += 1
                for h in sorted(set(found_headers)):
                    h_tok = h.split()[0]
                    loc_s = _loc_str("HEADER", h_tok)
                    xss_note = "  ← value reflected" if "⚑" in h else ""
                    line = f"  [PARAM-MINE]   HEADER {h_tok}: <value>  ({loc_s}){xss_note}"
                    tqdm.write(f"{cyn}{line}{rst}")
                    on_result(
                        ScanResult(
                            url=target_url,
                            status=base_status,
                            size=base_size,
                            method="GET",
                            note=f"PARAM-HDR:{h} ({loc_s})",
                            source_page=target_url,
                            discovery_source="param_mine",
                        ),
                        line,
                    )
                    total_found += 1
    finally:
        if set_pbar:
            set_pbar(None)
        if pbar:
            pbar.close()

    tqdm.write(f"{cyn}\n  [PARAM-MINE] Done — {total_found} parameter(s) discovered.{rst}")
    return total_found


def _format_secret_console(s: Dict[str, Any]) -> str:
    """Format a secret finding safely for console/log output without exposing raw credentials."""
    s_type = str(s.get("type") or "Secret")
    cls = str(s.get("classification") or "")
    conf = str(s.get("confidence") or "")
    method = str(s.get("detection_method") or "")
    preview = str(s.get("redacted_value") or redact_secret(str(s.get("value") or ""), cls))
    tags = [t for t in (conf, cls, method) if t]
    tag_str = f" ({', '.join(tags)})" if tags else ""
    return f"[{s_type}]{tag_str} {preview[:140]}"


def _format_secret_location(s: Dict[str, Any]) -> str:
    src_file = str(s.get("source_file") or "")
    line_no = s.get("line")
    url = str(s.get("url") or "")
    loc = f"{src_file}:{line_no}" if (src_file and line_no) else (src_file or url)
    if url and url != loc:
        return f"{loc}  ({url})"
    return loc


def run_secrets_pass(
    *,
    pending_secret_urls: List[Tuple[str, str]],
    all_secrets: List[Dict[str, Any]],
    no_color: bool,
    stop_event: threading.Event,
    on_log: Optional[Callable[[str], None]] = None,
    secret_provenance: Optional[Dict[str, Dict[str, Any]]] = None,
    on_analyzed: Optional[Callable[[str], None]] = None,
    target_url: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
    interrupt_poll: Optional[Callable[[], Any]] = None,
) -> int:
    """Scan buffered responses and browser/source-map content using location-aware deduplication."""
    if not pending_secret_urls:
        return 0
    cyn = "" if no_color else Fore.CYAN
    red = "" if no_color else Fore.RED
    yel = "" if no_color else Fore.YELLOW
    grn = "" if no_color else Fore.GREEN
    rst = "" if no_color else Fore.RESET

    tqdm.write(f"{cyn}\n  [SECRETS] Scanning {len(pending_secret_urls)} responses...{rst}")
    found_count = 0
    existing_dedup = deduplicate_secrets(all_secrets)
    all_secrets[:] = existing_dedup
    seen = {secret_dedup_key(s) for s in all_secrets}

    for url, body in pending_secret_urls:
        if interrupt_poll:
            interrupt_poll()
        if stop_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
            break
        prov = (secret_provenance or {}).get(url, {})
        src_file_hint = prov.get("original_source_path") or (
            url.split(" -> ", 1)[1].strip() if " -> " in url else None
        )
        extracted = extract_secrets(
            url,
            body,
            source_file=src_file_hint,
            target_url=prov.get("target_url") or target_url,
            resource_url=prov.get("resource_url"),
            original_source_path=prov.get("original_source_path"),
            from_source_map=prov.get("from_source_map"),
            source_map_url=prov.get("source_map_url"),
        )
        if on_analyzed is not None:
            on_analyzed(url)
        for s in extracted:
            key = secret_dedup_key(s)
            if key in seen:
                continue
            seen.add(key)
            all_secrets.append(s)
            header_line = _format_secret_console(s)
            loc_line = _format_secret_location(s)
            tqdm.write(f"{red}  [SECRET] {header_line}{rst}")
            tqdm.write(f"{yel}    Source: {loc_line}{rst}")
            if s.get("decoded_preview"):
                tqdm.write(f"{yel}    Decoded match: {s['decoded_preview'][:120]}{rst}")
            if on_log:
                on_log(f"[SECRET] {header_line} @ {loc_line}")
            found_count += 1

    if found_count == 0:
        tqdm.write(f"{grn}  [SECRETS] No new secrets found.{rst}")
    else:
        tqdm.write(f"{red}  [SECRETS] {found_count} new secret finding(s) reported!{rst}")
    return found_count


_SECRET_CRAWL_EXTS = frozenset({
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".map",
    ".json", ".jsonc", ".json5", ".css",
    ".env", ".config", ".yaml", ".yml", ".xml", ".toml",
    ".ini", ".cfg", ".conf", ".properties", ".html", ".htm", ".txt",
})


def run_secrets_crawl(
    *,
    results: List[ScanResult],
    all_secrets: List[Dict[str, Any]],
    request_fn: Callable[..., Any],
    threads: int,
    no_color: bool,
    stop_event: threading.Event,
    cached_bodies: Optional[Dict[str, str]] = None,
    registry: Any = None,
    same_origin_only: bool = True,
    cancel_event: Optional[threading.Event] = None,
    pause_event: Optional[threading.Event] = None,
    interrupt_poll: Optional[Callable[[], Any]] = None,
) -> int:
    """Deep-crawl discovered same-origin URLs and linked JS/TS/CSS/map/config files for secrets."""
    interesting = [
        r
        for r in results
        if 0 < r.status < 400
        and "BYPASS" not in r.note
        and "LIST-DIR" not in r.note
        and "DIR-LISTING" not in r.note
        and r.discovery_source not in ("dir_listing", "dir_listing_parse")
    ]
    if not interesting:
        return 0

    cyn = "" if no_color else Fore.CYAN
    red = "" if no_color else Fore.RED
    yel = "" if no_color else Fore.YELLOW
    grn = "" if no_color else Fore.GREEN
    rst = "" if no_color else Fore.RESET

    tqdm.write(f"{cyn}\n  [SECRETS-CRAWL] Deep-crawling {len(interesting)} found URLs...{rst}")
    found_count = 0
    all_secrets[:] = deduplicate_secrets(all_secrets)
    seen_keys = {secret_dedup_key(s) for s in all_secrets}
    lock = threading.Lock()
    visited_links: Set[str] = set()
    body_cache: Dict[str, str] = {}
    if cached_bodies:
        for u, body in cached_bodies.items():
            ck = registry.endpoint_key(u) if registry is not None else u
            if ck not in body_cache and body:
                body_cache[ck] = body

    def _aborted() -> bool:
        return stop_event.is_set() or (cancel_event is not None and cancel_event.is_set())

    def _wait_resumed() -> bool:
        while not _aborted():
            if pause_event is not None and not pause_event.is_set():
                pause_event.wait(0.05)
                continue
            return True
        return False

    def _cache_key(u: str) -> str:
        return registry.endpoint_key(u) if registry is not None else u

    def _record_secrets(source_url: str, body: str, label: str, source_file_hint: Optional[str] = None) -> None:
        nonlocal found_count
        if not body:
            return
        for s in extract_secrets(source_url, body, source_file=source_file_hint):
            key = secret_dedup_key(s)
            with lock:
                if key not in seen_keys:
                    seen_keys.add(key)
                    all_secrets.append(s)
                    found_count += 1
                    tqdm.write(f"{red}  [SECRET-CRAWL] {_format_secret_console(s)}{rst}")
                    tqdm.write(f"{yel}    {label}: {_format_secret_location(s)}{rst}")

    def _scan_body_and_maps(source_url: str, body: str, label: str) -> None:
        if is_sourcemap_url(source_url):
            sm = parse_sourcemap_json(source_url, body)
            if sm is not None:
                for orig_path, orig_content in sm.sources_content:
                    _record_secrets(f"{source_url} -> {orig_path}", orig_content, "SourceMap", source_file_hint=orig_path)
                return
        _record_secrets(source_url, body, label)

    def _crawl_and_scan(result: ScanResult) -> None:
        if not _wait_resumed():
            return
        ck = _cache_key(result.url)
        body = body_cache.get(ck)
        if body is None:
            if registry is not None and not registry.try_claim_request(result.url):
                return
            resp = request_fn("GET", result.url)
            if resp is None or resp.status_code >= 400 or _aborted():
                return
            body = getattr(resp, "text", "") or ""
            with lock:
                body_cache[ck] = body

        links = extract_links(result.url, body, same_origin_only=same_origin_only)
        _scan_body_and_maps(result.url, body, "URL")

        for link in links:
            if not _wait_resumed():
                break
            if same_origin_only and not same_origin(link, result.url):
                continue
            if url_extension(link) in _SECRET_CRAWL_EXTS:
                lk = _cache_key(link)
                with lock:
                    if lk in visited_links:
                        continue
                    visited_links.add(lk)
                lbody = body_cache.get(lk)
                if lbody is None:
                    if registry is not None and not registry.try_claim_request(link):
                        continue
                    r2 = request_fn("GET", link)
                    if r2 is None or r2.status_code >= 400:
                        continue
                    lbody = getattr(r2, "text", "") or ""
                    with lock:
                        body_cache[lk] = lbody
                _scan_body_and_maps(link, lbody, "Found at")

    ex = ThreadPoolExecutor(max_workers=max(1, min(threads, 20)))
    try:
        futs = [ex.submit(_crawl_and_scan, r) for r in interesting]
        drain_futures_interruptible(
            futs,
            stop_event=stop_event,
            cancel_event=cancel_event,
            interrupt_poll=interrupt_poll,
        )
    finally:
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            ex.shutdown(wait=False)

    if found_count:
        tqdm.write(f"{red}  [SECRETS-CRAWL] {found_count} additional secret finding(s)!{rst}")
    else:
        tqdm.write(f"{grn}  [SECRETS-CRAWL] No additional secrets found.{rst}")
    return found_count


def run_wayback(
    *,
    target_url: str,
    session: Any,
    results: List[ScanResult],
    all_secrets: List[Dict[str, Any]],
    request_fn: Callable[..., Any],
    should_filter_fn: Callable[[Any, str], bool],
    wayback_all: bool,
    wayback_output: Optional[str],
    wayback_filter_status: List[int],
    do_extract_secrets: bool,
    threads: int,
    no_progress: bool,
    no_color: bool,
    debug: bool,
    stop_event: threading.Event,
    on_result: Callable[[ScanResult], None],
    on_bypass_target: Callable[[str, str], None],
    cancel_event: Optional[threading.Event] = None,
    pause_event: Optional[threading.Event] = None,
    interrupt_poll: Optional[Callable[[], Any]] = None,
    set_pbar: Optional[Callable[[Any], None]] = None,
) -> None:
    """Query Wayback Machine CDX API for historical URLs."""
    mag = "" if no_color else Fore.MAGENTA
    yel = "" if no_color else Fore.YELLOW
    red = "" if no_color else Fore.RED
    grn = "" if no_color else Fore.GREEN
    cyn = "" if no_color else Fore.CYAN
    rst = "" if no_color else Fore.RESET

    tqdm.write(f"{mag}\n  [WAYBACK] Querying Wayback CDX API...{rst}")
    cdx_url = "https://web.archive.org/cdx/search/cdx"
    params = {
        "url": target_url.rstrip("/") + "/*",
        "collapse": "urlkey",
        "output": "json",
        "fl": "original,statuscode,timestamp,length",
    }

    try:
        import requests as _req
        r = None
        for wb_try in range(3):
            try:
                r = session.get(cdx_url, params=params, timeout=(15, 60))
                break
            except (_req.exceptions.Timeout, _req.exceptions.ReadTimeout, _req.exceptions.ConnectTimeout):
                if wb_try < 2:
                    tqdm.write(f"{yel}  [WAYBACK] Timeout — retrying ({wb_try+2}/3)...{rst}")
                else:
                    tqdm.write(f"{red}  [WAYBACK] web.archive.org timed out after 3 attempts.{rst}")
                    return
            except _req.exceptions.ConnectionError:
                tqdm.write(f"{red}  [WAYBACK] Cannot reach web.archive.org — check connectivity.{rst}")
                return

        if r is None or r.status_code != 200:
            tqdm.write(f"{red}  [WAYBACK] CDX API returned {r.status_code if r else 'no response'}{rst}")
            return
        rows = r.json()
        if len(rows) <= 1:
            tqdm.write(f"{yel}  [WAYBACK] No archived URLs found.{rst}")
            return

        unique_urls = sorted({row[0] for row in rows[1:]})
        already_found_paths = {urlparse(res.url).path for res in results}
        unique_urls = [u for u in unique_urls if urlparse(u).path not in already_found_paths]
        tqdm.write(f"{mag}  [WAYBACK] {len(unique_urls)} unique archived URLs{rst}")

        output_lines: List[str] = []
        wayback_404_hits: List[str] = []
        wayback_403_hits: List[str] = []
        lock = threading.Lock()

        if wayback_all:
            tqdm.write(f"{mag}  [WAYBACK] Dumping all {len(unique_urls)} archived URLs...{rst}")
            for wb_url in unique_urls:
                if interrupt_poll:
                    interrupt_poll()
                if stop_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
                    break
                sensitive, reason = looks_sensitive(wb_url)
                col = "" if no_color else (Fore.RED if sensitive else Fore.WHITE)
                tag = f" ⚑ {reason}" if sensitive else ""
                tqdm.write(f"{col}  {wb_url}{tag}{rst}")
                output_lines.append(wb_url + (f"  # {reason}" if sensitive else ""))
        else:
            sensitive_urls = [(u, reason) for u in unique_urls for ok, reason in [looks_sensitive(u)] if ok]
            tqdm.write(f"{mag}  [WAYBACK] {len(sensitive_urls)} sensitive-keyword matches — checking live...{rst}")
            if not sensitive_urls:
                tqdm.write(f"{yel}  [WAYBACK] No sensitive-keyword matches. Use --wayback-all for everything.{rst}")
                return

            pbar = tqdm(total=len(sensitive_urls), desc="  wayback", leave=False) if not no_progress else None
            if set_pbar and pbar:
                set_pbar(pbar)

            def _aborted() -> bool:
                return stop_event.is_set() or (cancel_event is not None and cancel_event.is_set())

            def _wait_resumed() -> bool:
                while not _aborted():
                    if pause_event is not None and not pause_event.is_set():
                        pause_event.wait(0.05)
                        continue
                    return True
                return False

            def _check_sensitive(wb_url: str, sens_reason: str) -> None:
                if not _wait_resumed():
                    return
                resp = request_fn("GET", wb_url)
                if resp is None or _aborted():
                    return
                sc = resp.status_code
                size = len(getattr(resp, "content", b"") or b"")
                if wayback_filter_status and sc not in wayback_filter_status:
                    return
                if sc < 300:
                    col = grn
                elif sc < 400:
                    col = "" if no_color else Fore.BLUE
                elif sc == 403:
                    col = yel
                    with lock:
                        wayback_403_hits.append(wb_url)
                elif sc == 404:
                    col = "" if no_color else Fore.WHITE
                    with lock:
                        wayback_404_hits.append(wb_url)
                elif sc >= 500:
                    col = mag
                else:
                    col = red
                reason_tag = f"{red} ⚑ {sens_reason}{rst}" if sens_reason else ""
                line = f"  [WAYBACK] [{sc}] [{size}B] {wb_url}"
                tqdm.write(f"{col}{line}{rst}{reason_tag}")
                with lock:
                    output_lines.append(line + (f"  # {sens_reason}" if sens_reason else ""))
                if sc not in (404, 400, 410) and not should_filter_fn(resp, wb_url):
                    r2 = ScanResult(
                        url=wb_url,
                        status=sc,
                        size=size,
                        note=f"WAYBACK {sens_reason}",
                        discovery_source="wayback",
                    )
                    if do_extract_secrets and sc < 400:
                        r2.secrets = extract_secrets(wb_url, resp.text)
                        if r2.secrets:
                            with lock:
                                all_secrets.extend(r2.secrets)
                    on_result(r2)

            ex2 = ThreadPoolExecutor(max_workers=max(1, min(threads, 50)))
            try:
                futs2 = [ex2.submit(_check_sensitive, u, reason) for u, reason in sensitive_urls]
                drain_futures_interruptible(
                    futs2,
                    stop_event=stop_event,
                    cancel_event=cancel_event,
                    interrupt_poll=interrupt_poll,
                    pbar=pbar,
                )
            finally:
                if set_pbar:
                    set_pbar(None)
                try:
                    ex2.shutdown(wait=False, cancel_futures=True)
                except TypeError:
                    ex2.shutdown(wait=False)
                if pbar:
                    pbar.close()

            if wayback_403_hits and not _aborted() and sys.stdin.isatty():
                tqdm.write(f"{yel}\n  [WAYBACK] {len(wayback_403_hits)} URL(s) returned 403 Forbidden.{rst}")
                tqdm.write(f"{cyn}\n  Run 403 bypass on {len(wayback_403_hits)} URL(s)? [y/N] → {rst}", end="")
                try:
                    ans = input().strip().lower()
                except (EOFError, KeyboardInterrupt):
                    ans = "n"
                if ans in ("y", "yes"):
                    for u403 in wayback_403_hits:
                        if interrupt_poll:
                            interrupt_poll()
                        if _aborted():
                            break
                        p403 = urlparse(u403)
                        on_bypass_target(f"{p403.scheme}://{p403.netloc}", p403.path)

        if not wayback_filter_status:
            total_gone = len(wayback_404_hits) + len(wayback_403_hits)
            if total_gone > 0:
                b_cyn = "" if no_color else (Fore.CYAN + Style.BRIGHT)
                s_rst = "" if no_color else Style.RESET_ALL
                tqdm.write(
                    f"{b_cyn}\n  ╔══ TIP ══╗  {total_gone} URL(s) returned 404/403 — they may be archived!\n"
                    f"  ║  Visit  ║  https://web.archive.org/web/*/YOURURL\n"
                    f"  ║  or use ║  https://timetravel.mementoweb.org  to retrieve old snapshots\n"
                    f"  ╚═════════╝{s_rst}"
                )

        if wayback_output and output_lines:
            try:
                with open(wayback_output, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(output_lines) + "\n")
                tqdm.write(f"{grn}  [WAYBACK] Saved → {wayback_output}{rst}")
            except Exception as exc:
                tqdm.write(f"{red}  [WAYBACK] Save failed: {exc}{rst}")
    except Exception as exc:
        tqdm.write(f"{red}  [WAYBACK] Unexpected error querying CDX API — skipping.{rst}")
        if debug:
            tqdm.write(f"{red}  [WAYBACK] Debug: {exc}{rst}")
