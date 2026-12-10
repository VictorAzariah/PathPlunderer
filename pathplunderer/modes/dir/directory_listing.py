"""Directory listing detection, HTML entry parsing, and optional --list-dir enumeration."""

from __future__ import annotations

import html
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional, Set
from urllib.parse import urlparse

from ...core.url_utils import canonicalize_url, resolve_url, same_origin
from ...output import Fore, ScanResult, tqdm
from .interrupt import drain_futures_interruptible

_DIR_LISTING_PHRASES = (
    "index of /",
    "<title>index of",
    "<h1>index of",
    "directory listing for",
    "<title>directory listing",
    "<h1>directory listing",
    "parent directory</a>",
    "[to parent directory]",
    "up to higher level directory",
)

_ANCHOR_RE = re.compile(
    r'<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))[^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)


@dataclass
class DirectoryListingEntry:
    """A single file or subdirectory entry parsed from a directory-index HTML page."""

    name: str
    url: str
    is_dir: bool
    raw_href: str


@dataclass
class DirectoryListing:
    """Structured representation of a detected open directory index page."""

    url: str
    entries: List[DirectoryListingEntry] = field(default_factory=list)

    @property
    def files(self) -> List[DirectoryListingEntry]:
        return [e for e in self.entries if not e.is_dir]

    @property
    def directories(self) -> List[DirectoryListingEntry]:
        return [e for e in self.entries if e.is_dir]


def is_directory_listing(body: str, status_code: int = 200, content_type: str = "") -> bool:
    """Detect whether an HTTP response is a server-generated directory index page."""
    if status_code != 200 or not body:
        return False

    ct = (content_type or "").lower()
    if ct and not any(tok in ct for tok in ("text/html", "application/xhtml", "text/plain")):
        return False

    head = body[:8192].lower()
    if any(phrase in head for phrase in _DIR_LISTING_PHRASES):
        return True

    # Apache/Lighttpd/Caddy autoindex table heuristic
    if "<table" in head and ("last modified" in head or "size</th>" in head) and "<a " in head:
        return True

    # Nginx minimal autoindex heuristic
    if "<pre>" in head and ('href="../"' in head or "href='../'" in head):
        return True

    return False


def parse_directory_listing(
    listing_url: str,
    body: str,
    *,
    case_sensitive_paths: bool = False,
) -> DirectoryListing:
    """Parse visible file and directory names from an HTML directory-index page.

    Never issues HTTP requests; works purely on the already-fetched HTML body.
    """
    base_dir = listing_url if listing_url.endswith("/") else listing_url + "/"
    base_path = urlparse(base_dir).path.rstrip("/")

    entries: List[DirectoryListingEntry] = []
    seen_keys: Set[str] = set()

    for match in _ANCHOR_RE.finditer(body):
        raw_href = (match.group(1) or match.group(2) or match.group(3) or "").strip()
        inner_html = match.group(4) or ""
        label = re.sub(r"<[^>]+>", "", html.unescape(inner_html)).strip()

        if not raw_href:
            continue
        raw_href = html.unescape(raw_href)

        # Skip sort links, fragments, parent-dir navigation, and non-HTTP schemes
        if raw_href.startswith(("?", "#")) or raw_href in ("/", "./", "../", "..", "."):
            continue
        if raw_href.lower().startswith(("mailto:", "tel:", "javascript:", "data:")):
            continue
        if label.lower() in ("parent directory", "parent directory/", "[to parent directory]", ".."):
            continue

        resolved = resolve_url(base_dir, raw_href)
        if not resolved or not same_origin(resolved, base_dir):
            continue

        resolved_path = urlparse(resolved).path
        # Only include children inside this listing directory (avoid ancestor/navigation links)
        if base_path:
            cmp_res = resolved_path if case_sensitive_paths else resolved_path.lower()
            cmp_base = base_path if case_sensitive_paths else base_path.lower()
            if not cmp_res.startswith(cmp_base + "/") or cmp_res.rstrip("/") == cmp_base:
                continue
        elif resolved_path == "/":
            continue

        # Ignore query-only sorting URLs pointing back at the listing root
        if resolved_path.rstrip("/") == base_path.rstrip("/") and urlparse(resolved).query:
            continue

        key = canonicalize_url(resolved, case_sensitive=case_sensitive_paths, trailing_slash="preserve")
        if key in seen_keys:
            continue
        seen_keys.add(key)

        is_dir = raw_href.endswith("/") or label.endswith("/") or resolved_path.endswith("/")
        name = label.rstrip("/") if label else resolved_path.rstrip("/").rsplit("/", 1)[-1]
        if not name:
            name = resolved_path.rstrip("/").rsplit("/", 1)[-1]

        entries.append(
            DirectoryListingEntry(
                name=name,
                url=resolved,
                is_dir=is_dir,
                raw_href=raw_href,
            )
        )

    return DirectoryListing(url=base_dir, entries=entries)


def enumerate_listing_entries(
    listing: DirectoryListing,
    request_fn: Callable[[str, str], Any],
    *,
    threads: int = 20,
    no_color: bool = False,
    stop_event: Optional[threading.Event] = None,
    cancel_event: Optional[threading.Event] = None,
    pause_event: Optional[threading.Event] = None,
    interrupt_poll: Optional[Callable[[], Any]] = None,
    on_result: Optional[Callable[[ScanResult, str], None]] = None,
) -> List[ScanResult]:
    """Explicitly HEAD-check visible entries of an open directory listing (--list-dir)."""
    if not listing.entries:
        return []

    yel = "" if no_color else Fore.YELLOW
    rst = "" if no_color else Fore.RESET
    tqdm.write(f"\n{yel}  [LIST-DIR] {len(listing.entries)} item(s) in {listing.url}{rst}")

    results: List[ScanResult] = []
    lock = threading.Lock()
    stop_ev = stop_event or threading.Event()

    def _aborted() -> bool:
        return stop_ev.is_set() or (cancel_event is not None and cancel_event.is_set())

    def _wait_resumed() -> bool:
        while not _aborted():
            if pause_event is not None and not pause_event.is_set():
                pause_event.wait(0.05)
                continue
            return True
        return False

    def _check_entry(entry: DirectoryListingEntry) -> None:
        if not _wait_resumed():
            return
        resp = request_fn("HEAD", entry.url)
        if _aborted():
            return
        if resp is None or getattr(resp, "status_code", 0) == 405:
            resp = request_fn("GET", entry.url)
        if resp is None or resp.status_code == 404 or _aborted():
            return

        size = int(resp.headers.get("Content-Length", len(getattr(resp, "content", b"") or b"")) or 0)
        sc = resp.status_code
        ct = resp.headers.get("Content-Type", "")
        if no_color:
            sc_str = str(sc)
        else:
            sc_col = Fore.GREEN if sc < 300 else Fore.BLUE if sc < 400 else Fore.YELLOW
            sc_str = f"{sc_col}{sc}{Fore.RESET}"
        kind = "DIR" if entry.is_dir else "FILE"
        line = f"  [LIST-DIR] {sc_str}  {size:>9}c  [{kind}]  {entry.url}"
        res = ScanResult(
            url=entry.url,
            status=sc,
            size=size,
            method="HEAD",
            note="LIST-DIR",
            content_type=ct,
            source_page=listing.url,
            discovery_source="dir_listing",
            tested=True,
        )
        with lock:
            results.append(res)
        if on_result:
            on_result(res, line)
        else:
            tqdm.write(line)

    ex = ThreadPoolExecutor(max_workers=max(1, min(threads, 20)))
    try:
        futs = [ex.submit(_check_entry, e) for e in listing.entries]
        drain_futures_interruptible(
            futs,
            stop_event=stop_ev,
            cancel_event=cancel_event,
            interrupt_poll=interrupt_poll,
        )
    finally:
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            ex.shutdown(wait=False)

    return results
