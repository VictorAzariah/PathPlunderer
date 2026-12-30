"""Unified directory candidate evaluation and canonical recursion queue."""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, List, Optional, Set
from urllib.parse import urlparse

from ...constants import KNOWN_FILE_EXTS
from ...core.url_utils import (
    canonical_dir_url,
    extract_parent_dirs,
    is_within_subpath,
    resolve_url,
    same_origin,
    url_extension,
)
from ...output import Fore, tqdm
from .smart_skip import should_smart_skip


@dataclass
class RecursionCandidate:
    """Queued directory entry awaiting brute-force/discovery scan."""

    url: str
    canonical_key: str
    depth: int
    source: str
    reason: str


class RecursionManager:
    """Manages canonical directory deduplication, smart-skip filtering, and unified queue."""

    def __init__(
        self,
        *,
        base_url: str,
        max_depth: int,
        no_recursion: bool = False,
        smart_recurse: bool = True,
        case_sensitive_paths: bool = False,
        dont_scan: Optional[List[str]] = None,
        debug_recursion: bool = False,
        no_color: bool = False,
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.max_depth = max_depth
        self.no_recursion = no_recursion
        self.smart_recurse = smart_recurse
        self.case_sensitive_paths = case_sensitive_paths
        self.dont_scan = dont_scan or []
        self.debug_recursion = debug_recursion
        self.no_color = no_color
        self.log_fn = log_fn

        self._lock = threading.Lock()
        self._queue: Deque[RecursionCandidate] = deque()
        self._scheduled_keys: Dict[str, str] = {}   # canonical_key -> display_url
        self._scanned_keys: Dict[str, str] = {}     # canonical_key -> display_url
        self._dir_listing_keys: Set[str] = set()
        self._dir_listing_urls: Set[str] = set()
        self.debug_events: List[str] = []

    def _emit_debug(self, message: str) -> None:
        self.debug_events.append(message)
        if not self.debug_recursion:
            return
        if self.log_fn:
            self.log_fn(message)
        elif self.no_color:
            tqdm.write(message)
        else:
            tqdm.write(Fore.MAGENTA + message + Fore.RESET)

    def canonical_key(self, dir_url: str) -> str:
        """Normalize a directory URL according to --case-sensitive-paths."""
        return canonical_dir_url(dir_url, case_sensitive=self.case_sensitive_paths)

    def mark_dir_listing(self, dir_url: str) -> str:
        """Record a directory as an open directory listing (preventing brute-force/auto-crawl)."""
        norm_url = dir_url if dir_url.endswith("/") else dir_url + "/"
        key = self.canonical_key(norm_url)
        with self._lock:
            self._dir_listing_keys.add(key)
            self._dir_listing_urls.add(norm_url)
        self._emit_debug(
            f"  [RECURSION] MARK-LISTING {norm_url} (key={key}) — parsed without brute-force or recursive crawl"
        )
        return key

    def is_dir_listing(self, dir_url: str) -> bool:
        """Return True if directory key corresponds to a confirmed open listing."""
        key = self.canonical_key(dir_url)
        with self._lock:
            return key in self._dir_listing_keys

    def list_dir_listing_urls(self) -> List[str]:
        """Return sorted list of unique open directory listing URLs."""
        with self._lock:
            return sorted(self._dir_listing_urls)

    def seed_root(self) -> None:
        """Add initial target base_url at depth 0."""
        key = self.canonical_key(self.base_url)
        with self._lock:
            if key not in self._scheduled_keys and key not in self._scanned_keys:
                self._scheduled_keys[key] = self.base_url
                self._queue.append(
                    RecursionCandidate(
                        url=self.base_url,
                        canonical_key=key,
                        depth=0,
                        source="root",
                        reason="target_base_url",
                    )
                )

    def relative_depth(self, dir_url: str) -> int:
        """Compute directory depth relative to base_url."""
        base_segs = [s for s in urlparse(self.base_url).path.strip("/").split("/") if s]
        dir_segs = [s for s in urlparse(dir_url).path.strip("/").split("/") if s]
        return max(0, len(dir_segs) - len(base_segs))

    def enqueue(
        self,
        dir_url: str,
        *,
        depth: Optional[int] = None,
        source: str = "wordlist",
        reason: str = "directory_candidate",
    ) -> bool:
        """Evaluate and enqueue a directory candidate if eligible. Returns True if queued."""
        if not dir_url:
            return False
        norm_url = dir_url if dir_url.endswith("/") else dir_url + "/"
        key = self.canonical_key(norm_url)
        eff_depth = self.relative_depth(norm_url) if depth is None else depth

        if self.no_recursion and eff_depth > 0:
            self._emit_debug(
                f"  [RECURSION] SKIP {norm_url} | source={source} | depth={eff_depth} | reason=no_recurse"
            )
            return False

        if self.max_depth > 0 and eff_depth > self.max_depth:
            self._emit_debug(
                f"  [RECURSION] SKIP {norm_url} | source={source} | depth={eff_depth}/{self.max_depth} | reason=depth_limit"
            )
            return False

        if any(pat in norm_url for pat in self.dont_scan):
            self._emit_debug(
                f"  [RECURSION] SKIP {norm_url} | source={source} | depth={eff_depth} | reason=dont_scan"
            )
            return False

        if not is_within_subpath(norm_url, self.base_url, case_sensitive=self.case_sensitive_paths):
            self._emit_debug(
                f"  [RECURSION] SKIP {norm_url} | source={source} | depth={eff_depth} | reason=out_of_scope"
            )
            return False

        skip_static, skip_seg = should_smart_skip(norm_url, self.smart_recurse)
        if skip_static and eff_depth > 0:
            self._emit_debug(
                f"  [RECURSION] SKIP {norm_url} | source={source} | depth={eff_depth} | reason=smart_skip:{skip_seg}"
            )
            return False

        with self._lock:
            if key in self._dir_listing_keys:
                self._emit_debug(
                    f"  [RECURSION] SKIP {norm_url} | source={source} | depth={eff_depth} | reason=dir_listing_no_autocrawl"
                )
                return False
            if key in self._scanned_keys:
                self._emit_debug(
                    f"  [RECURSION] SKIP {norm_url} | source={source} | depth={eff_depth} | reason=already_scanned ({self._scanned_keys[key]})"
                )
                return False
            if key in self._scheduled_keys:
                self._emit_debug(
                    f"  [RECURSION] SKIP {norm_url} | source={source} | depth={eff_depth} | reason=already_queued ({self._scheduled_keys[key]})"
                )
                return False

            self._scheduled_keys[key] = norm_url
            self._queue.append(
                RecursionCandidate(
                    url=norm_url,
                    canonical_key=key,
                    depth=eff_depth,
                    source=source,
                    reason=reason,
                )
            )

        self._emit_debug(
            f"  [RECURSION] QUEUE {norm_url} | source={source} | depth={eff_depth} | why={reason}"
        )
        return True

    def pop_next(self) -> Optional[RecursionCandidate]:
        """Pop next queued directory and mark it scanned."""
        with self._lock:
            while self._queue:
                cand = self._queue.popleft()
                if cand.canonical_key in self._scanned_keys:
                    continue
                if cand.canonical_key in self._dir_listing_keys and cand.depth > 0:
                    continue
                self._scanned_keys[cand.canonical_key] = cand.url
                return cand
        return None

    def scanned_urls(self) -> List[str]:
        """Return display URLs of all directories scanned so far."""
        with self._lock:
            return list(self._scanned_keys.values())

    def list_scheduled_urls(self) -> List[str]:
        """Return display URLs of all directories scheduled (scanned or queued)."""
        with self._lock:
            return list(self._scheduled_keys.values())

    def has_pending(self) -> bool:
        """Return True if any candidates remain in queue."""
        with self._lock:
            return bool(self._queue)

    def pending_count(self) -> int:
        """Return number of queued directories awaiting scan."""
        with self._lock:
            return len(self._queue)

    def evaluate_response_for_dirs(
        self,
        *,
        request_url: str,
        resp: Any,
        source: str,
        is_dir_listing_hit: bool = False,
        extracted_links: Optional[List[str]] = None,
    ) -> List[str]:
        """Extract directory recursion candidates from response signals and enqueue them."""
        if resp is None:
            return []
        sc = getattr(resp, "status_code", 404)
        if sc >= 404:
            return []

        final_url = getattr(resp, "url", request_url) or request_url
        added: List[str] = []

        if is_dir_listing_hit:
            listing_dir = final_url if final_url.endswith("/") else final_url + "/"
            self.mark_dir_listing(listing_dir)
            return added

        # Signal 1: URL ends with '/'
        if final_url.endswith("/"):
            if self.enqueue(final_url, source=source, reason="trailing_slash_response"):
                added.append(final_url)

        # Signal 2: Redirect Location header pointing to directory URL
        if sc in (301, 302, 303, 307, 308):
            headers = getattr(resp, "headers", None) or {}
            loc = headers.get("Location", "")
            if loc:
                resolved_loc = resolve_url(request_url, loc)
                if resolved_loc and same_origin(resolved_loc, self.base_url):
                    loc_path = urlparse(resolved_loc).path
                    if loc_path.endswith("/"):
                        if self.enqueue(resolved_loc, source=f"{source}_redirect", reason="redirect_location_trailing_slash"):
                            added.append(resolved_loc)

        # Signal 3: No-extension endpoint returning 200/401/403 where HTML references child paths under it
        if not final_url.endswith("/") and sc in (200, 401, 403) and not url_extension(final_url):
            candidate_dir = final_url + "/"
            if extracted_links:
                dir_prefix = urlparse(candidate_dir).path
                dir_cmp = dir_prefix if self.case_sensitive_paths else dir_prefix.lower()
                has_child = any(
                    (urlparse(lnk).path if self.case_sensitive_paths else urlparse(lnk).path.lower()).startswith(dir_cmp)
                    and len(urlparse(lnk).path) > len(dir_prefix)
                    for lnk in extracted_links
                )
                if has_child:
                    if self.enqueue(candidate_dir, source=source, reason="child_links_under_path"):
                        added.append(candidate_dir)

        # Signal 4: Parent directory relationships from extracted links
        if extracted_links:
            for lnk in extracted_links:
                for pdir in extract_parent_dirs(lnk, self.base_url, case_sensitive=self.case_sensitive_paths):
                    if self.enqueue(pdir, source=f"{source}_link", reason="parent_of_discovered_link"):
                        added.append(pdir)
                # Direct link ending in '/' without file extension
                lpath = urlparse(lnk).path
                if lpath.endswith("/") and url_extension(lnk) not in KNOWN_FILE_EXTS:
                    if self.enqueue(lnk, source=f"{source}_link", reason="html_directory_link"):
                        added.append(lnk)

        return added

    def export_state(self) -> Dict[str, Any]:
        """Serialize recursion manager state for checkpoints."""
        with self._lock:
            return {
                "scanned_keys": dict(self._scanned_keys),
                "scheduled_keys": dict(self._scheduled_keys),
                "dir_listing_keys": sorted(self._dir_listing_keys),
                "dir_listing_urls": sorted(self._dir_listing_urls),
                "queue": [
                    {
                        "url": c.url,
                        "canonical_key": c.canonical_key,
                        "depth": c.depth,
                        "source": c.source,
                        "reason": c.reason,
                    }
                    for c in self._queue
                ],
            }

    def restore_state(self, data: Dict[str, Any]) -> None:
        """Restore recursion manager state from a checkpoint."""
        with self._lock:
            self._scanned_keys.update(data.get("scanned_keys", {}))
            self._scheduled_keys.update(data.get("scheduled_keys", {}))
            self._dir_listing_keys.update(data.get("dir_listing_keys", []))
            self._dir_listing_urls.update(data.get("dir_listing_urls", []))
            self._queue.clear()
            for item in data.get("queue", []):
                self._queue.append(
                    RecursionCandidate(
                        url=str(item["url"]),
                        canonical_key=str(item["canonical_key"]),
                        depth=int(item["depth"]),
                        source=str(item.get("source", "resume")),
                        reason=str(item.get("reason", "restored")),
                    )
                )
