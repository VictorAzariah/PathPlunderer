"""Centralized thread-safe URL and endpoint deduplication registry."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .url_utils import canonical_dir_url, canonicalize_url


@dataclass
class EndpointRecord:
    """Tracks a canonical discovered endpoint and all pages that exposed it."""

    canonical_key: str
    display_url: str
    discovery_sources: Set[str] = field(default_factory=set)
    source_pages: Set[str] = field(default_factory=set)
    crawl_depth: int = 0
    requested: bool = False
    reported: bool = False
    parsed_for_links: bool = False
    redirect_target: str = ""


class DeduplicationRegistry:
    """Thread-safe registry separating endpoint discovery, HTTP requests, parsing, and recursion."""

    def __init__(self, *, case_sensitive_paths: bool = False) -> None:
        self.case_sensitive_paths = case_sensitive_paths
        self._lock = threading.Lock()
        self._endpoints: Dict[str, EndpointRecord] = {}
        self._requested_keys: Set[str] = set()
        self._parsed_keys: Set[str] = set()
        self._reported_keys: Set[str] = set()
        self._redirect_edges: Dict[str, str] = {}

    def endpoint_key(self, url: str, *, trailing_slash: str = "preserve") -> str:
        """Compute canonical endpoint key respecting case sensitivity setting."""
        return canonicalize_url(
            url,
            case_sensitive=self.case_sensitive_paths,
            trailing_slash=trailing_slash,
            keep_query=True,
        )

    def dir_key(self, url: str) -> str:
        """Compute canonical directory key (always trailing slash, no query)."""
        return canonical_dir_url(url, case_sensitive=self.case_sensitive_paths)

    def register_discovery(
        self,
        url: str,
        *,
        source_page: str = "",
        discovery_source: str = "",
        depth: int = 0,
    ) -> tuple[EndpointRecord, bool]:
        """Register an endpoint and record discovery source. Returns (record, is_new)."""
        key = self.endpoint_key(url)
        with self._lock:
            rec = self._endpoints.get(key)
            is_new = rec is None
            if rec is None:
                rec = EndpointRecord(
                    canonical_key=key,
                    display_url=url,
                    crawl_depth=depth,
                )
                self._endpoints[key] = rec
            if source_page:
                rec.source_pages.add(source_page)
            if discovery_source:
                rec.discovery_sources.add(discovery_source)
            if depth < rec.crawl_depth:
                rec.crawl_depth = depth
            return rec, is_new

    def try_claim_request(self, url: str) -> bool:
        """Atomically claim permission to request ``url``. Returns False if already requested."""
        key = self.endpoint_key(url)
        with self._lock:
            if key in self._requested_keys:
                return False
            self._requested_keys.add(key)
            rec = self._endpoints.get(key)
            if rec is None:
                rec = EndpointRecord(canonical_key=key, display_url=url, requested=True)
                self._endpoints[key] = rec
            else:
                rec.requested = True
            return True

    def is_requested(self, url: str) -> bool:
        """Check whether ``url`` has already been requested."""
        key = self.endpoint_key(url)
        with self._lock:
            return key in self._requested_keys

    def mark_requested(self, url: str) -> None:
        """Explicitly mark ``url`` as requested."""
        self.try_claim_request(url)

    def try_claim_parse(self, url: str) -> bool:
        """Atomically claim permission to parse ``url`` response body for links."""
        key = self.endpoint_key(url)
        with self._lock:
            if key in self._parsed_keys:
                return False
            self._parsed_keys.add(key)
            rec = self._endpoints.get(key)
            if rec is not None:
                rec.parsed_for_links = True
            return True

    def try_claim_report(self, url: str) -> bool:
        """Atomically claim permission to print/report ``url`` once."""
        key = self.endpoint_key(url)
        with self._lock:
            if key in self._reported_keys:
                return False
            self._reported_keys.add(key)
            rec = self._endpoints.get(key)
            if rec is not None:
                rec.reported = True
            return True

    def is_reported(self, url: str) -> bool:
        """Check whether ``url`` has already been reported."""
        key = self.endpoint_key(url)
        with self._lock:
            return key in self._reported_keys

    def record_redirect(self, src_url: str, dst_url: str) -> bool:
        """Record redirect src -> dst. Returns False if a redirect loop is detected."""
        src_key = self.endpoint_key(src_url)
        dst_key = self.endpoint_key(dst_url)
        with self._lock:
            if src_key == dst_key:
                return False
            # Walk existing redirect edges to detect cycles
            cur = dst_key
            hops = 0
            while hops < 20:
                if cur == src_key:
                    return False
                if cur not in self._redirect_edges:
                    break
                cur = self._redirect_edges[cur]
                hops += 1
            self._redirect_edges[src_key] = dst_key
            rec = self._endpoints.get(src_key)
            if rec is not None:
                rec.redirect_target = dst_url
            return True

    def get_sources(self, url: str) -> List[str]:
        """Return sorted list of recorded source pages for ``url``."""
        key = self.endpoint_key(url)
        with self._lock:
            rec = self._endpoints.get(key)
            return sorted(rec.source_pages) if rec else []

    def all_records(self) -> List[EndpointRecord]:
        """Return snapshot of all endpoint records."""
        with self._lock:
            return list(self._endpoints.values())

    def export_state(self) -> Dict[str, object]:
        """Serialize deduplication state for scan checkpointing."""
        with self._lock:
            return {
                "case_sensitive_paths": self.case_sensitive_paths,
                "requested_keys": sorted(self._requested_keys),
                "parsed_keys": sorted(self._parsed_keys),
                "reported_keys": sorted(self._reported_keys),
                "redirect_edges": dict(self._redirect_edges),
            }

    def restore_state(self, data: Dict[str, object]) -> None:
        """Restore deduplication state from a checkpoint dictionary."""
        with self._lock:
            self._requested_keys.update(str(k) for k in data.get("requested_keys", []))
            self._parsed_keys.update(str(k) for k in data.get("parsed_keys", []))
            self._reported_keys.update(str(k) for k in data.get("reported_keys", []))
            edges = data.get("redirect_edges", {})
            if isinstance(edges, dict):
                self._redirect_edges.update({str(k): str(v) for k, v in edges.items()})
