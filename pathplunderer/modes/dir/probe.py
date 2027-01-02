"""Sensitive-path probing with independent --probe-path context support."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ...constants import DEFAULT_MAX_PROBE_DIRS, KNOWN_PATHS, PROBE_EXTS
from ...core.deduplication import DeduplicationRegistry
from ...core.secrets import extract_secrets, redact_secret, secret_dedup_key
from ...core.url_utils import (
    canonicalize_url,
    expand_url_with_context_paths,
    normalize_context_path,
    origin_url,
    resolve_url,
    same_origin,
    url_extension,
)
from ...output import Fore, ScanResult, tqdm
from .endpoint_discovery import extract_link_references
from .filtering import ResponseFilter
from .interrupt import drain_futures_interruptible


class ProbeRunner:
    """Probes known sensitive paths and asset-derived endpoints across target & --probe-path contexts."""

    def __init__(
        self,
        *,
        base_url: str,
        registry: DeduplicationRegistry,
        response_filter: ResponseFilter,
        request_fn: Callable[..., Any],
        on_result: Callable[[ScanResult, str], None],
        probe_paths: Optional[List[str]] = None,
        allowed_codes: Optional[Set[int]] = None,
        max_probe_dirs: int = DEFAULT_MAX_PROBE_DIRS,
        threads: int = 50,
        dont_scan: Optional[List[str]] = None,
        do_extract_secrets: bool = False,
        all_secrets: Optional[List[Dict[str, Any]]] = None,
        on_body: Optional[Callable[[str, str], None]] = None,
        on_response: Optional[Callable[[str, Any, str], None]] = None,
        no_color: bool = False,
        stop_event: Optional[threading.Event] = None,
        cancel_event: Optional[threading.Event] = None,
        pause_event: Optional[threading.Event] = None,
        interrupt_poll: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.registry = registry
        self.response_filter = response_filter
        self.request_fn = request_fn
        self.on_result = on_result
        self.probe_paths = list(probe_paths or [])
        self.allowed_codes = set(allowed_codes) if allowed_codes is not None else None
        self.max_probe_dirs = max(1, int(max_probe_dirs))
        self.threads = max(1, int(threads))
        self.dont_scan = dont_scan or []
        self.do_extract_secrets = do_extract_secrets
        self.all_secrets = all_secrets if all_secrets is not None else []
        self.on_body = on_body
        self.on_response = on_response
        self.no_color = no_color
        self._stop = stop_event or threading.Event()
        self._cancel = cancel_event
        self._pause = pause_event
        self._interrupt_poll = interrupt_poll

    def _is_aborted(self) -> bool:
        return self._stop.is_set() or (self._cancel is not None and self._cancel.is_set())

    def _wait_until_resumed(self) -> bool:
        while not self._is_aborted():
            if self._pause is not None and not self._pause.is_set():
                self._pause.wait(0.05)
                continue
            return True
        return False

    def build_probe_targets(
        self,
        dirs: List[str],
        source_pages: Optional[List[Tuple[str, str]]] = None,
    ) -> List[Tuple[str, str, str]]:
        """Build deduplicated list of (probe_url, source_page, context_label) targets."""
        origin = origin_url(self.base_url)
        candidates: List[Tuple[str, str, str]] = []
        seen_keys: Set[str] = set()

        def _add(url: str, src_page: str, ctx_label: str) -> None:
            if not url or any(p in url for p in self.dont_scan):
                return
            if not same_origin(url, self.base_url):
                return
            key = canonicalize_url(
                url,
                case_sensitive=self.registry.case_sensitive_paths,
                trailing_slash="preserve",
            )
            if key in seen_keys:
                return
            if self.registry.is_requested(url):
                return
            seen_keys.add(key)
            candidates.append((url, src_page, ctx_label))

        # 1. Context directories: default scanned/discovered dirs (capped) + additional --probe-path roots
        capped_dirs = list(dirs)[: self.max_probe_dirs]
        dir_contexts: List[Tuple[str, str]] = [(d.rstrip("/"), "target") for d in capped_dirs]
        for pp in self.probe_paths:
            if not pp or not pp.strip():
                continue
            norm_pp = normalize_context_path(pp).rstrip("/")
            ctx_url = origin + norm_pp
            dir_contexts.append((ctx_url, norm_pp or "/"))

        for root, ctx_label in dir_contexts:
            for kp in KNOWN_PATHS:
                _add(root + kp, root + "/", ctx_label)

        # 2. Asset-derived probe endpoints from visited/discovered pages
        pages_to_inspect = list(source_pages or [])
        if not pages_to_inspect:
            base_resp = self.request_fn("GET", self.base_url, allow_redirects=False)
            if base_resp and getattr(base_resp, "status_code", 404) < 400:
                pages_to_inspect.append((self.base_url, getattr(base_resp, "text", "") or ""))

        for page_url, body in pages_to_inspect:
            if not body:
                continue
            for resolved_url, raw_ref in extract_link_references(page_url, body, same_origin_only=True):
                ext = url_extension(resolved_url)
                path_low = urlparse(resolved_url).path.lower()
                if ext not in PROBE_EXTS and not any(path_low.endswith(pe) for pe in PROBE_EXTS):
                    continue
                expanded = expand_url_with_context_paths(
                    resolved_url,
                    self.base_url,
                    self.probe_paths,
                    raw_ref=raw_ref,
                    case_sensitive=self.registry.case_sensitive_paths,
                    same_origin_only=True,
                )
                for cand_url, ctx_label in expanded:
                    _add(cand_url, page_url, ctx_label)

        return candidates

    def run(
        self,
        dirs: List[str],
        source_pages: Optional[List[Tuple[str, str]]] = None,
    ) -> int:
        """Probe all generated candidates concurrently and report findings."""
        targets = self.build_probe_targets(dirs, source_pages=source_pages)
        if not targets:
            return 0

        cyn = "" if self.no_color else Fore.CYAN
        red = "" if self.no_color else Fore.RED
        rst = "" if self.no_color else Fore.RESET

        dir_cnt = min(len(dirs), self.max_probe_dirs) + len(self.probe_paths)
        tqdm.write(
            f"{cyn}\n  [PROBE] Checking {len(targets)} paths across {dir_cnt} context"
            f"{'' if dir_cnt == 1 else 's'}...{rst}"
        )

        found = 0
        lock = threading.Lock()

        def _probe_one(url: str, src_page: str, ctx_label: str) -> None:
            nonlocal found
            if not self._wait_until_resumed():
                return
            if not self.registry.try_claim_request(url):
                return
            resp = self.request_fn("GET", url)
            if resp is None or self._is_aborted():
                return
            sc = resp.status_code
            if sc in (404, 400, 410):
                return
            if self.allowed_codes is not None and sc not in self.allowed_codes:
                return
            if self.response_filter.should_filter(resp, request_url=url):
                return
            if not self.registry.try_claim_report(url):
                return

            body = getattr(resp, "text", "") or ""
            content = getattr(resp, "content", b"") or b""
            size = len(content)
            lines = body.count("\n") + 1 if body.strip() else 0
            words = len(body.split()) if body.strip() else 0
            ct = (resp.headers.get("Content-Type", "") if hasattr(resp, "headers") else "").split(";", 1)[0].strip()
            parsed_url = urlparse(url)
            probe_dir = parsed_url.path.rsplit("/", 1)[0] + "/" if "/" in parsed_url.path else "/"
            probe_file = parsed_url.path.rsplit("/", 1)[-1] or "/"
            if ctx_label in ("source", "target"):
                note = f"PROBE | dir:{probe_dir} | file:{probe_file}"
            else:
                note = f"PROBE | {ctx_label} | dir:{probe_dir} | file:{probe_file}"

            result = ScanResult(
                url=url,
                status=sc,
                size=size,
                lines=lines,
                words=words,
                method="GET",
                note=note,
                content_type=ct,
                source_page=src_page,
                discovery_source="probe",
                tested=True,
            )
            with lock:
                found += 1
            self.on_result(result, "")

            if sc < 400 and body and self.on_response is not None:
                self.on_response(url, resp, src_page)

            if self.on_body is not None and sc < 400 and body:
                self.on_body(url, body)
            elif self.do_extract_secrets and sc < 400 and body:
                secrets = extract_secrets(url, body)
                if secrets:
                    added: List[Dict[str, Any]] = []
                    with lock:
                        existing_keys = {secret_dedup_key(ex) for ex in self.all_secrets}
                        for s in secrets:
                            sk = secret_dedup_key(s)
                            if sk not in existing_keys:
                                existing_keys.add(sk)
                                self.all_secrets.append(s)
                                added.append(s)
                    for s in added:
                        prev = s.get("redacted_value") or redact_secret(str(s.get("value", "")), str(s.get("classification", "")))
                        tqdm.write(f"{red}    [{s['type']}] {prev[:120]} ({s.get('source_file', '')}:{s.get('line', 1)}){rst}")

        ex = ThreadPoolExecutor(max_workers=self.threads)
        try:
            futs = [ex.submit(_probe_one, u, src, lbl) for u, src, lbl in targets]
            drain_futures_interruptible(
                futs,
                stop_event=self._stop,
                cancel_event=self._cancel,
                interrupt_poll=self._interrupt_poll,
            )
        finally:
            try:
                ex.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                ex.shutdown(wait=False)

        tqdm.write(
            f"{cyn}  [PROBE] Done — {found} finding(s) across {dir_cnt} context"
            f"{'' if dir_cnt == 1 else 's'}.{rst}"
        )
        return found
