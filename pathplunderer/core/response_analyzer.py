"""Response analysis: wildcard/soft-404 calibration, secrets, WP detection, and status parser."""

from __future__ import annotations

import difflib
import hashlib
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from ..constants import SENSITIVE_KEYWORDS, SENSITIVE_PATH_COMPONENTS
from ..output import Fore, Style, tqdm
from .secrets import deduplicate_secrets, extract_secrets, redact_secret, secret_dedup_key
from .url_utils import canonicalize_url, resolve_url


def lister(exts: Any) -> List[Any]:
    """Parse comma-separated status codes (supporting ranges like 400-410) or file extensions."""
    if isinstance(exts, str):
        items: List[Any] = [i.strip() for i in exts.split(",")]
    elif exts is None:
        return [""]
    elif isinstance(exts, list):
        items = list(exts)
    else:
        raise ValueError(f"{exts} type {type(exts)} is not valid!")

    looks_like_codes = all(
        (isinstance(e, int) or (isinstance(e, str) and (e.isdigit() or "-" in e)))
        for e in items
        if e != ""
    )
    if looks_like_codes and items != [""]:
        expanded: List[int] = []
        for item in items:
            s = str(item).strip()
            if "-" in s and not s.startswith("-"):
                try:
                    start, end = map(int, s.split("-", 1))
                    if start > end:
                        start, end = end, start
                    expanded.extend(range(start, end + 1))
                except ValueError:
                    pass
            else:
                try:
                    expanded.append(int(s))
                except ValueError:
                    pass
        expanded.sort()
        return expanded

    if items != [""]:
        normed = ["." + str(i) if i and not str(i).startswith(".") else str(i) for i in items]
        if "" not in normed:
            normed.insert(0, "")
        try:
            normed.remove(".")
        except ValueError:
            pass
        return normed
    return items


def format_status_codes(codes: Sequence[int]) -> str:
    """Format HTTP status codes compactly using dash ranges (e.g. '200-399,401,403,500-599')."""
    unique_sorted = sorted({int(code) for code in codes})
    if not unique_sorted:
        return "(none)"
    parts: List[str] = []
    start = end = unique_sorted[0]
    for code in unique_sorted[1:]:
        if code == end + 1:
            end = code
        else:
            parts.append(f"{start}-{end}" if end > start else str(start))
            start = end = code
    parts.append(f"{start}-{end}" if end > start else str(start))
    return ",".join(parts)


def page_hash(content: bytes) -> str:
    """Compute MD5 digest of raw response bytes."""
    return hashlib.md5(content).hexdigest()


def similarity_ratio(a: bytes, b: bytes) -> float:
    """Compute similarity ratio over leading 4KB of two response payloads."""
    return difflib.SequenceMatcher(None, a[:4096], b[:4096]).ratio()


def looks_sensitive(url: str) -> Tuple[bool, str]:
    """Check if a URL path/query contains sensitive keywords (excluding domain name)."""
    try:
        parsed = urlparse(url if url.startswith("http") else ("http://" + url))
        path_and_query = (parsed.path + "?" + parsed.query if parsed.query else parsed.path).lower()
    except Exception:
        path_and_query = url.lower()
    for kw in SENSITIVE_KEYWORDS:
        if kw in path_and_query:
            return True, f"keyword:{kw}"
    for comp in [c for c in path_and_query.split("/") if c]:
        comp_clean = comp.split("?")[0]
        for sk in SENSITIVE_PATH_COMPONENTS:
            if sk in comp_clean:
                return True, f"path:{sk}"
    return False, ""


# extract_secrets, secret_dedup_key, deduplicate_secrets, and redact_secret live in .secrets


_WP_SEEN: Set[str] = set()
_WP_LOCK = threading.Lock()


def reset_wp_seen() -> None:
    """Clear global WordPress asset dedup state (useful across runs/tests)."""
    with _WP_LOCK:
        _WP_SEEN.clear()


def detect_wp_assets(url: str, body: str, no_color: bool = False) -> List[Tuple[str, str, str]]:
    """Extract WordPress theme/plugin names and ?ver= versions from HTML."""
    found: List[Tuple[str, str, str]] = []
    for m in re.finditer(r'/wp-content/themes/([^/"\'?#\s]+)', body):
        name = m.group(1)
        key = "theme:" + name
        with _WP_LOCK:
            if key in _WP_SEEN:
                continue
            _WP_SEEN.add(key)
        vm = re.search(
            r'/wp-content/themes/' + re.escape(name) + r'/[^"\']*\?ver=([0-9][^\s"\'&]+)',
            body,
        )
        found.append(("THEME", name, vm.group(1) if vm else "?"))
    for m in re.finditer(r'/wp-content/plugins/([^/"\'?#\s]+)', body):
        name = m.group(1)
        key = "plugin:" + name
        with _WP_LOCK:
            if key in _WP_SEEN:
                continue
            _WP_SEEN.add(key)
        vm = re.search(
            r'/wp-content/plugins/' + re.escape(name) + r'/[^"\']*\?ver=([0-9][^\s"\'&]+)',
            body,
        )
        found.append(("PLUGIN", name, vm.group(1) if vm else "?"))

    for kind, name, ver in found:
        if no_color:
            tqdm.write(f"  [WP-{kind}]  {name:<40} ver:{ver}  ({url})")
        else:
            col = Fore.MAGENTA if kind == "THEME" else Fore.CYAN
            tqdm.write(f"  {col}[WP-{kind}]{Style.RESET_ALL}  {name:<40} ver:{ver}  ({url})")
    return found


@dataclass
class WildcardProfile:
    """Captures calibrated soft-404, wildcard body, dynamic length, and catch-all redirect baselines."""

    is_wildcard: bool = False
    status_codes: Set[int] = field(default_factory=set)
    hashes: Set[str] = field(default_factory=set)
    sample_bodies: List[Tuple[str, bytes]] = field(default_factory=list)  # (probe_token, content)
    sizes: List[int] = field(default_factory=list)
    size_tolerance: int = 0
    redirect_targets: Set[str] = field(default_factory=set)

    def add_probe_response(self, probe_token: str, resp: Any, base_url: str) -> None:
        """Record a baseline probe response for a guaranteed non-existent random path."""
        sc = getattr(resp, "status_code", 404)
        if sc in (400, 404, 410):
            return
        self.is_wildcard = True
        self.status_codes.add(sc)
        content: bytes = getattr(resp, "content", b"") or b""
        self.hashes.add(page_hash(content))
        self.sample_bodies.append((probe_token, content))
        self.sizes.append(len(content))

        if sc in (301, 302, 303, 307, 308):
            loc = ""
            headers = getattr(resp, "headers", None)
            if headers:
                loc = headers.get("Location", "")
            if loc:
                resolved = resolve_url(base_url, loc) or loc
                norm_loc = canonicalize_url(resolved, case_sensitive=False, trailing_slash="strip")
                # Do not treat self-trailing-slash redirect for the random path itself as catch-all
                if probe_token.lower() not in norm_loc.lower():
                    self.redirect_targets.add(norm_loc)

        if len(self.sizes) >= 2:
            span = max(self.sizes) - min(self.sizes)
            if span <= 128:
                self.size_tolerance = max(self.size_tolerance, span + 16)

    def _normalized_body_for_compare(self, content: bytes, token: str) -> bytes:
        if not token:
            return content[:4096]
        token_b = token.encode("utf-8", errors="ignore")
        return content[:4096].replace(token_b, b"__PROBE_TOKEN__")

    def matches(self, resp: Any, request_url: str = "") -> bool:
        """Return True if ``resp`` matches the calibrated wildcard / soft-404 / catch-all pattern."""
        if not self.is_wildcard or resp is None:
            return False

        sc = getattr(resp, "status_code", 0)
        if sc not in self.status_codes:
            return False

        content: bytes = getattr(resp, "content", b"") or b""
        if page_hash(content) in self.hashes:
            return True

        # Check catch-all redirect target
        if sc in (301, 302, 303, 307, 308) and self.redirect_targets:
            headers = getattr(resp, "headers", None)
            loc = headers.get("Location", "") if headers else ""
            if loc:
                resolved = resolve_url(request_url or "http://localhost/", loc) or loc
                norm_loc = canonicalize_url(resolved, case_sensitive=False, trailing_slash="strip")
                if norm_loc in self.redirect_targets:
                    return True

        # Compare body similarity stripping any reflected path/token
        cand_norm = content[:4096]
        req_last = urlparse(request_url).path.strip("/").rsplit("/", 1)[-1] if request_url else ""
        if req_last:
            cand_norm = cand_norm.replace(req_last.encode("utf-8", errors="ignore"), b"__PROBE_TOKEN__")

        for token, sample in self.sample_bodies:
            sample_norm = self._normalized_body_for_compare(sample, token)
            if not sample_norm and not cand_norm:
                return True
            # Guard against tiny non-empty pages falsely matching everything
            if len(sample_norm) >= 20 and len(cand_norm) >= 20:
                if similarity_ratio(cand_norm, sample_norm) >= 0.92:
                    return True

        # Dynamic length tolerance check ONLY when multiple probes established identical status
        # AND lengths stayed tightly clustered AND content is non-trivial
        if len(self.sizes) >= 2 and self.size_tolerance > 0:
            avg_size = sum(self.sizes) / len(self.sizes)
            if avg_size > 100 and abs(len(content) - avg_size) <= self.size_tolerance:
                # Require moderate similarity too so legitimate pages of coincidentally similar length aren't dropped
                for token, sample in self.sample_bodies:
                    sample_norm = self._normalized_body_for_compare(sample, token)
                    if similarity_ratio(cand_norm, sample_norm) >= 0.75:
                        return True

        return False


def build_wildcard_profile(
    probes: Sequence[Tuple[str, Any]],
    base_url: str,
) -> WildcardProfile:
    """Construct a WildcardProfile from (token, response) baseline calibration probes."""
    profile = WildcardProfile()
    for token, resp in probes:
        if resp is not None:
            profile.add_probe_response(token, resp, base_url)
    return profile
