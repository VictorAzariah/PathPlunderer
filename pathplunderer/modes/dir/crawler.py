"""Queue-based recursive live endpoint crawler with safety limits and context expansion."""

from __future__ import annotations

import queue
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ...constants import (
    CRAWL_JUNK_EXTS,
    CRAWL_SENSITIVE_EXTS,
    DEFAULT_MAX_CRAWL_PAGES,
    DEFAULT_MAX_CRAWL_REQUESTS,
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_SITEMAP_BYTES,
    DEFAULT_MAX_SITEMAP_DEPTH,
    DEFAULT_MAX_SOURCEMAP_BYTES,
)
from ...core.deduplication import DeduplicationRegistry
from ...core.response_analyzer import detect_wp_assets
from ...core.url_utils import (
    canonicalize_url,
    expand_discovery_url,
    expand_url_with_context_paths,
    resolve_url,
    same_origin,
    url_extension,
)
from ...output import Fore, ScanResult, tqdm
from .asset_discovery import (
    decode_inline_sourcemap,
    extract_asset_references,
    extract_sourcemap_refs,
    is_asset_url,
    is_js_or_css_asset,
    is_sourcemap_url,
    parse_sourcemap_json,
)
from .directory_listing import DirectoryListing, is_directory_listing, parse_directory_listing
from .endpoint_discovery import (
    decompress_gzip_sitemap,
    extract_html_sitemap_links,
    extract_link_header_sitemaps,
    extract_link_references,
    extract_robots_references,
    extract_sitemap_references,
    is_gzip_sitemap_url,
    is_robots_response,
    is_sitemap_response,
    is_sitemap_url,
)
from .filtering import ResponseFilter
from .recursion import RecursionManager


@dataclass
class CrawlTask:
    """Single item in the live recursive crawl work queue."""

    url: str
    depth: int
    source_page: str
    discovery_source: str = "crawl"
    context_label: str = "source"
    raw_ref: Optional[str] = None
    prefetched_resp: Any = None
    redirect_hops: int = 0
    sitemap_depth: int = 0
    note_tag: str = ""


class RecursiveCrawler:
    """Controlled queue-based crawler that discovers and queues nested endpoints live."""

    def __init__(
        self,
        *,
        base_url: str,
        registry: DeduplicationRegistry,
        recursion_manager: RecursionManager,
        response_filter: ResponseFilter,
        request_fn: Callable[..., Any],
        on_result: Callable[[ScanResult], None],
        on_dir_listing: Callable[[DirectoryListing, str, str], None],
        given_url: Optional[str] = None,
        crawl_paths: Optional[List[str]] = None,
        max_depth: int = 4,
        max_pages: int = DEFAULT_MAX_CRAWL_PAGES,
        max_requests: int = DEFAULT_MAX_CRAWL_REQUESTS,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        max_sitemap_depth: int = DEFAULT_MAX_SITEMAP_DEPTH,
        max_sitemap_bytes: int = DEFAULT_MAX_SITEMAP_BYTES,
        max_sourcemap_bytes: int = DEFAULT_MAX_SOURCEMAP_BYTES,
        enable_sourcemaps: bool = True,
        allowed_codes: Optional[Set[int]] = None,
        source_map_sources: Optional[List[str]] = None,
        threads: int = 10,
        same_origin_only: bool = True,
        dont_scan: Optional[List[str]] = None,
        wp_detect: bool = False,
        collect_words: bool = False,
        extract_links_flag: bool = False,
        collect_exts: bool = False,
        do_extract_secrets: bool = False,
        discovered_words: Optional[Set[str]] = None,
        discovered_exts: Optional[Set[str]] = None,
        pending_secret_urls: Optional[List[Tuple[str, str]]] = None,
        crawled_page_bodies: Optional[List[Tuple[str, str]]] = None,
        on_body: Optional[Callable[[str, str], None]] = None,
        on_sourcemap_paths: Optional[Callable[[str, List[str]], None]] = None,
        no_color: bool = False,
        stop_event: Optional[threading.Event] = None,
        cancel_event: Optional[threading.Event] = None,
        pause_event: Optional[threading.Event] = None,
        interrupt_poll: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.given_url = (given_url if given_url.endswith("/") else given_url + "/") if given_url else self.base_url
        self.registry = registry
        self.recursion_manager = recursion_manager
        self.response_filter = response_filter
        self.request_fn = request_fn
        self.on_result = on_result
        self.on_dir_listing = on_dir_listing
        self.crawl_paths = list(crawl_paths or [])
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.max_requests = max_requests
        self.max_redirects = max_redirects
        self.max_sitemap_depth = max(1, int(max_sitemap_depth))
        self.max_sitemap_bytes = max(1024, int(max_sitemap_bytes))
        self.max_sourcemap_bytes = max(1024, int(max_sourcemap_bytes))
        self.enable_sourcemaps = enable_sourcemaps
        self.allowed_codes = set(allowed_codes) if allowed_codes is not None else None
        self.source_map_sources = source_map_sources if source_map_sources is not None else []
        self._seen_sm_sources: Set[str] = set()
        self.threads = max(1, min(int(threads), 16))
        self.same_origin_only = same_origin_only
        self.dont_scan = dont_scan or []
        self.wp_detect = wp_detect
        self.collect_words = collect_words
        self.extract_links_flag = extract_links_flag
        self.collect_exts = collect_exts
        self.do_extract_secrets = do_extract_secrets
        self.discovered_words = discovered_words if discovered_words is not None else set()
        self.discovered_exts = discovered_exts if discovered_exts is not None else set()
        self.pending_secret_urls = pending_secret_urls if pending_secret_urls is not None else []
        self.crawled_page_bodies = crawled_page_bodies if crawled_page_bodies is not None else []
        self.on_body = on_body
        self.on_sourcemap_paths = on_sourcemap_paths
        self.no_color = no_color
        self._stop = stop_event or threading.Event()
        self._cancel = cancel_event
        self._pause = pause_event
        self._interrupt_poll = interrupt_poll

        self._lock = threading.Lock()
        self._pages_crawled = 0
        self._requests_issued = 0
        self._work_queue: queue.Queue[CrawlTask] = queue.Queue()
        self._queued_keys: Set[str] = set()
        self._host_sem = threading.Semaphore(self.threads)

    def _is_aborted(self) -> bool:
        return self._stop.is_set() or (self._cancel is not None and self._cancel.is_set())

    def _wait_until_resumed(self) -> bool:
        while not self._is_aborted():
            if self._pause is not None and not self._pause.is_set():
                self._pause.wait(0.05)
                continue
            return True
        return False

    def _is_dont_scan(self, url: str) -> bool:
        return any(pat in url for pat in self.dont_scan)

    def _enqueue_task(self, task: CrawlTask) -> bool:
        if self._is_aborted():
            return False
        if self.max_depth > 0 and task.depth > self.max_depth:
            return False
        if self._is_dont_scan(task.url):
            return False
        if self.same_origin_only and not same_origin(task.url, self.base_url):
            return False

        ext = url_extension(task.url)
        if ext in CRAWL_JUNK_EXTS:
            return False

        key = self.registry.endpoint_key(task.url)
        self.registry.register_discovery(
            task.url,
            source_page=task.source_page,
            discovery_source=task.discovery_source,
            depth=task.depth,
        )
        with self._lock:
            if key in self._queued_keys:
                return False
            if self._pages_crawled >= self.max_pages or self._requests_issued >= self.max_requests:
                return False
            self._queued_keys.add(key)

        self._work_queue.put(task)
        return True

    def _record_word_and_ext_signals(self, url: str) -> None:
        if self.collect_words or self.extract_links_flag:
            lpath = urlparse(url).path.strip("/")
            with self._lock:
                for seg in lpath.split("/"):
                    self._add_smart_word_locked(seg)
                    base_seg = seg.rsplit(".", 1)[0] if "." in seg else seg
                    self._add_smart_word_locked(base_seg)
        if self.collect_exts:
            self._add_useful_ext(url_extension(url))

    def _add_smart_word_locked(self, raw: str) -> None:
        seg = raw.strip()
        if not seg or len(seg) < 2 or len(seg) > 32:
            return
        low = seg.lower()
        if low.isdigit() or low in ("the", "and", "for", "with", "from", "this", "that", "null", "true", "false"):
            return
        # Reject long hex hashes / UUIDs / chunk hashes
        if re.fullmatch(r"[0-9a-f]{16,}", low) or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f\-]{27}", low):
            return
        if re.fullmatch(r"[a-z0-9._\-]+", low):
            self.discovered_words.add(seg)
        # Split compound kebab/snake/camel tokens (e.g. billing_reports, internal-portal, adminPanel)
        expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", seg)
        for tok in re.split(r"[\-_.\s]+", expanded):
            t = tok.strip().lower()
            if (
                2 <= len(t) <= 24
                and not t.isdigit()
                and not re.fullmatch(r"[0-9a-f]{12,}", t)
                and t not in ("the", "and", "for", "with", "from", "this", "that", "www", "com", "org", "net", "min", "bundle", "chunk", "vendor")
            ):
                self.discovered_words.add(t)

    def _add_useful_ext(self, raw_ext: str) -> None:
        ext = (raw_ext or "").lower().strip()
        if not ext or not ext.startswith(".") or not (2 <= len(ext) <= 8):
            return
        if ext in CRAWL_JUNK_EXTS or ext in (".min", ".bak", ".bak2", ".backup", ".bkp", ".old", ".orig", ".copy", ".dist", ".tmp", ".swp", ".save"):
            return
        if not ext[1:].isalnum() or ext[1:].isdigit():
            return
        with self._lock:
            self.discovered_exts.add(ext)

    def _record_header_signals(self, headers: Any) -> None:
        if not headers or not (self.collect_exts or self.collect_words or self.extract_links_flag):
            return
        low_hdrs = {str(k).lower(): str(v) for k, v in dict(headers).items()}
        if self.collect_exts:
            powered = low_hdrs.get("x-powered-by", "").lower()
            server = low_hdrs.get("server", "").lower()
            cookie = low_hdrs.get("set-cookie", "").lower()
            if "php" in powered or "phpsessid" in cookie:
                for e in (".php", ".phtml", ".inc"):
                    self._add_useful_ext(e)
            if "asp.net" in powered or "x-aspnet-version" in low_hdrs or "asp.net_sessionid" in cookie:
                for e in (".aspx", ".asp", ".ashx", ".asmx", ".config"):
                    self._add_useful_ext(e)
            if "jsessionid" in cookie or "tomcat" in server or "jetty" in server or "spring" in powered:
                for e in (".jsp", ".do", ".action"):
                    self._add_useful_ext(e)
            if "cfid=" in cookie or "cftoken=" in cookie:
                self._add_useful_ext(".cfm")
            if "connect.sid" in cookie or "express" in powered:
                for e in (".json", ".js"):
                    self._add_useful_ext(e)
        disp = low_hdrs.get("content-disposition", "")
        if disp:
            fm = re.search(r"""filename\*?=(?:UTF-8'')?["']?([^"';\r\n]+)["']?""", disp, re.IGNORECASE)
            if fm:
                fname = fm.group(1).strip()
                if self.collect_exts and "." in fname:
                    self._add_useful_ext("." + fname.rsplit(".", 1)[-1])
                if self.collect_words or self.extract_links_flag:
                    with self._lock:
                        self._add_smart_word_locked(fname.rsplit(".", 1)[0] if "." in fname else fname)

    def _build_note(self, task: CrawlTask, extra: str = "") -> str:
        parts = ["CRAWL"]
        if task.note_tag:
            parts.append(task.note_tag)
        if extra:
            parts.append(extra)
        return " | ".join(parts)

    def _code_allowed(self, status_code: int) -> bool:
        if self.allowed_codes is None:
            return status_code != 404
        return status_code in self.allowed_codes

    def _build_discovery_source(self, task: CrawlTask) -> str:
        if task.context_label == "source":
            return task.discovery_source
        if task.discovery_source in ("robots", "sitemap", "source_map", "browser_cdp"):
            return f"{task.discovery_source}:{task.context_label}"
        if task.discovery_source.startswith("asset_"):
            return f"{task.discovery_source}:{task.context_label}"
        return f"crawl:{task.context_label}"

    def _handle_sensitive_hit(self, task: CrawlTask) -> None:
        if not self.registry.try_claim_request(task.url):
            return
        with self._lock:
            if self._requests_issued >= self.max_requests:
                return
            self._requests_issued += 1

        with self._host_sem:
            resp = self.request_fn("HEAD", task.url, allow_redirects=False)
            if resp is None or getattr(resp, "status_code", 0) == 405:
                resp = self.request_fn("GET", task.url, allow_redirects=False)

        if resp is None or resp.status_code == 404:
            return
        if not self._code_allowed(resp.status_code):
            return
        if self.response_filter.should_filter(resp, request_url=task.url):
            return

        size = int(resp.headers.get("Content-Length", len(getattr(resp, "content", b"") or b"")) or 0)
        ct = resp.headers.get("Content-Type", "")
        fname = urlparse(task.url).path.rsplit("/", 1)[-1]
        fext = ("." + fname.rsplit(".", 1)[-1]).upper() if "." in fname else ""
        note = self._build_note(task, fext)
        if self.registry.try_claim_report(task.url):
            res = ScanResult(
                url=getattr(resp, "url", task.url) or task.url,
                status=resp.status_code,
                size=size,
                method="HEAD",
                note=note,
                content_type=ct,
                source_page=task.source_page,
                discovery_source=self._build_discovery_source(task),
                crawl_depth=task.depth,
                tested=True,
            )
            self.on_result(res)

    def _process_parsed_sourcemap(
        self,
        map_url: str,
        raw_text: str,
        task: CrawlTask,
    ) -> None:
        sm = parse_sourcemap_json(map_url, raw_text, max_bytes=self.max_sourcemap_bytes)
        if sm is None:
            return

        new_sources: List[str] = []
        with self._lock:
            for sp in sm.sources:
                if sp not in self._seen_sm_sources:
                    self._seen_sm_sources.add(sp)
                    self.source_map_sources.append(sp)
                    new_sources.append(sp)

        if self.do_extract_secrets:
            with self._lock:
                for orig_path, orig_content in sm.sources_content:
                    self.pending_secret_urls.append((f"{map_url} -> {orig_path}", orig_content))
        if self.crawled_page_bodies is not None:
            with self._lock:
                for orig_path, orig_content in sm.sources_content:
                    self.crawled_page_bodies.append((f"{map_url} -> {orig_path}", orig_content))

        if self.on_sourcemap_paths is not None and sm.sources:
            self.on_sourcemap_paths(map_url, list(sm.sources))
        if self.on_body is not None:
            for orig_path, orig_content in sm.sources_content:
                if orig_content:
                    self.on_body(f"{map_url} -> {orig_path}", orig_content)

        next_depth = task.depth + 1
        can_queue_children = self.max_depth <= 0 or next_depth <= self.max_depth
        if not can_queue_children:
            return

        # Extract same-origin endpoints/assets from original TS/JS sourcesContent
        for orig_path, orig_content in sm.sources_content:
            if self._is_aborted():
                break
            if not orig_content:
                continue
            for resolved_lnk, raw_ref in extract_link_references(
                self.base_url,
                orig_content,
                same_origin_only=self.same_origin_only,
                content_type="application/javascript",
            ):
                # Do not blindly request unserved .ts/.tsx files inferred from source paths
                if url_extension(resolved_lnk) in (".ts", ".tsx") and raw_ref.startswith("."):
                    continue
                self._record_word_and_ext_signals(resolved_lnk)
                for cand_u, ctx_lbl in expand_url_with_context_paths(
                    resolved_lnk,
                    self.base_url,
                    self.crawl_paths,
                    raw_ref=raw_ref,
                    case_sensitive=self.registry.case_sensitive_paths,
                    same_origin_only=self.same_origin_only,
                ):
                    self._enqueue_task(
                        CrawlTask(
                            url=cand_u,
                            depth=next_depth,
                            source_page=f"{map_url} -> {orig_path}",
                            discovery_source="source_map",
                            context_label=ctx_lbl,
                            raw_ref=raw_ref,
                            note_tag="SOURCE-MAP",
                        )
                    )

    def _process_task(self, task: CrawlTask) -> None:
        if not self._wait_until_resumed():
            return

        # Sensitive files: HEAD-check, report, never parse body (except gzipped sitemaps & enabled source maps)
        is_sm_file = self.enable_sourcemaps and is_sourcemap_url(task.url)
        if url_extension(task.url) in CRAWL_SENSITIVE_EXTS and not is_gzip_sitemap_url(task.url) and not is_sm_file:
            self._handle_sensitive_hit(task)
            return

        # Known open directory listings must not be crawled as normal HTML pages
        if self.recursion_manager.is_dir_listing(task.url):
            return

        resp = task.prefetched_resp
        was_prefetched = resp is not None

        if resp is None:
            if not self.registry.try_claim_request(task.url):
                # Already requested previously (e.g. during dirbust), still parse if body was never parsed?
                # If already requested without prefetched_resp, don't re-request unnecessarily!
                return
            with self._lock:
                if self._pages_crawled >= self.max_pages or self._requests_issued >= self.max_requests:
                    return
                self._requests_issued += 1

            with self._host_sem:
                resp = self.request_fn("GET", task.url, allow_redirects=False)
            if resp is None:
                return
        else:
            self.registry.mark_requested(task.url)

        sc = getattr(resp, "status_code", 0)
        if sc == 404:
            return
        if self.response_filter.should_filter(resp, request_url=task.url):
            return

        with self._lock:
            self._pages_crawled += 1

        content: bytes = getattr(resp, "content", b"") or b""
        size = len(content)
        ct = (resp.headers.get("Content-Type", "") if hasattr(resp, "headers") else "") or ""
        link_hdr = (resp.headers.get("Link", "") if hasattr(resp, "headers") else "") or ""
        bt = getattr(resp, "text", "") or ""
        if is_gzip_sitemap_url(task.url) or (
            is_sitemap_url(task.url) and ("gzip" in ct.lower() or content[:2] == b"\x1f\x8b")
        ):
            decoded = decompress_gzip_sitemap(content, max_bytes=self.max_sitemap_bytes)
            if decoded:
                bt = decoded
        lines_cnt = bt.count("\n") + 1 if bt.strip() else 0
        words_cnt = len(bt.split()) if bt.strip() else 0
        redir = resp.headers.get("Location", "") if sc in (301, 302, 303, 307, 308) else ""

        # Check directory listing BEFORE ordinary crawling
        if is_directory_listing(bt, status_code=sc, content_type=ct):
            listing = parse_directory_listing(
                task.url,
                bt,
                case_sensitive_paths=self.registry.case_sensitive_paths,
            )
            self.recursion_manager.mark_dir_listing(task.url)
            self.on_dir_listing(listing, task.source_page or task.url, "crawl")
            if self.do_extract_secrets:
                with self._lock:
                    self.pending_secret_urls.append((task.url, bt))
            return

        # Emit newly discovered crawl endpoint immediately (respecting allowed_codes when set)
        if not was_prefetched and self._code_allowed(sc) and self.registry.try_claim_report(task.url):
            res = ScanResult(
                url=task.url,
                status=sc,
                size=size,
                lines=lines_cnt,
                words=words_cnt,
                redirect=redir,
                method="GET",
                note=self._build_note(task),
                content_type=ct.split(";", 1)[0].strip(),
                source_page=task.source_page,
                discovery_source=self._build_discovery_source(task),
                crawl_depth=task.depth,
                tested=True,
            )
            self.on_result(res)

        # Follow same-origin redirects safely with loop & hop limits
        if sc in (301, 302, 303, 307, 308) and redir:
            resolved_redir = resolve_url(task.url, redir)
            if (
                resolved_redir
                and (not self.same_origin_only or same_origin(resolved_redir, self.base_url))
                and task.redirect_hops < self.max_redirects
                and self.registry.record_redirect(task.url, resolved_redir)
            ):
                self.recursion_manager.evaluate_response_for_dirs(
                    request_url=task.url,
                    resp=resp,
                    source="crawl",
                )
                self._enqueue_task(
                    CrawlTask(
                        url=resolved_redir,
                        depth=task.depth,
                        source_page=task.url,
                        discovery_source="crawl_redirect",
                        context_label=task.context_label,
                        redirect_hops=task.redirect_hops + 1,
                        sitemap_depth=task.sitemap_depth,
                        note_tag=task.note_tag,
                    )
                )
            return

        # Drop binary bodies from HTML/JS/CSS link parsing (still parse gzipped sitemaps)
        if not is_gzip_sitemap_url(task.url) and not (
            is_sitemap_url(task.url) and ("gzip" in ct.lower() or content[:2] == b"\x1f\x8b")
        ) and any(
            t in ct.lower()
            for t in ("image/", "video/", "audio/", "font/", "application/octet-stream", "application/pdf")
        ):
            return

        if not self.registry.try_claim_parse(task.url):
            return

        # Source map (.map) files: parse sources + sourcesContent instead of normal HTML crawling
        if self.enable_sourcemaps and is_sourcemap_url(task.url):
            if sc < 400 and bt:
                self._process_parsed_sourcemap(task.url, bt, task)
            return

        is_css_resp = "text/css" in ct.lower() or url_extension(task.url) == ".css"

        if sc < 400 and bt:
            with self._lock:
                self.crawled_page_bodies.append((task.url, bt))

        if sc < 400 and hasattr(resp, "headers") and resp.headers:
            self._record_header_signals(resp.headers)

        if self.do_extract_secrets and sc < 400 and bt:
            with self._lock:
                self.pending_secret_urls.append((task.url, bt))

        if self.on_body is not None and sc < 400 and bt:
            self.on_body(task.url, bt)

        if self.wp_detect and bt and not is_css_resp:
            detect_wp_assets(task.url, bt, self.no_color)

        # Source-map discovery from JS/CSS comments & SourceMap headers (both external & inline data: URIs)
        if self.enable_sourcemaps and sc < 400 and (is_js_or_css_asset(task.url) or "javascript" in ct.lower() or is_css_resp):
            hdr_dict = dict(resp.headers) if hasattr(resp, "headers") and resp.headers else {}
            ext_maps, inline_maps = extract_sourcemap_refs(
                task.url,
                bt,
                headers=hdr_dict,
                same_origin_only=self.same_origin_only,
            )
            for map_u in ext_maps:
                self._enqueue_task(
                    CrawlTask(
                        url=map_u,
                        depth=task.depth,
                        source_page=task.url,
                        discovery_source="source_map",
                        context_label=task.context_label,
                        note_tag="SOURCE-MAP",
                    )
                )
            for idx_in, data_uri in enumerate(inline_maps):
                decoded_sm = decode_inline_sourcemap(data_uri, max_bytes=self.max_sourcemap_bytes)
                if decoded_sm:
                    self._process_parsed_sourcemap(f"{task.url}#inline-map-{idx_in}", decoded_sm, task)

        # Extract links, JS/TS/CSS assets, robots.txt directives, and *sitemap* entries
        is_robots = not is_css_resp and is_robots_response(task.url, bt, content_type=ct)
        is_sitemap = not is_css_resp and is_sitemap_response(task.url, bt, content_type=ct)
        robots_refs = (
            extract_robots_references(task.url, bt, same_origin_only=self.same_origin_only)
            if is_robots
            else []
        )
        sitemap_refs = (
            extract_sitemap_references(
                task.url,
                bt,
                same_origin_only=self.same_origin_only,
                content_type=ct,
            )
            if is_sitemap
            else []
        )
        advertised_sitemaps: List[Tuple[str, str]] = []
        if not is_css_resp:
            advertised_sitemaps.extend(
                extract_link_header_sitemaps(task.url, link_hdr, same_origin_only=self.same_origin_only)
            )
            advertised_sitemaps.extend(
                extract_html_sitemap_links(task.url, bt, same_origin_only=self.same_origin_only)
            )
        asset_refs = extract_asset_references(
            task.url,
            bt,
            same_origin_only=self.same_origin_only,
            content_type=ct,
        )
        link_refs = (
            []
            if is_css_resp
            else extract_link_references(
                task.url,
                bt,
                same_origin_only=self.same_origin_only,
                content_type=ct,
            )
        )

        # Expand robots.txt directive paths against origin, given URL, and target base-directory URL
        robots_expanded_urls: List[str] = []
        robots_task_specs: List[Tuple[str, str, str, str, str, int, int]] = []
        seen_robots_keys: Set[str] = set()
        next_depth = task.depth + 1
        can_queue_children = self.max_depth <= 0 or next_depth <= self.max_depth

        for resolved_r, raw_ref, directive in robots_refs:
            is_sitemap_dir = directive == "sitemap" or is_sitemap_url(resolved_r)
            eff_depth = task.depth if is_sitemap_dir else next_depth
            eff_sm_depth = (task.sitemap_depth + 1) if is_sitemap_dir else task.sitemap_depth
            disc_src = "sitemap" if is_sitemap_dir else "robots"
            tag = "SITEMAP" if is_sitemap_dir else "ROBOTS"

            for cand_u, ctx_lbl in expand_discovery_url(
                raw_ref,
                task.url,
                target_url=self.base_url,
                given_url=self.given_url,
                case_sensitive=self.registry.case_sensitive_paths,
                same_origin_only=self.same_origin_only,
            ):
                k = self.registry.endpoint_key(cand_u)
                if k not in seen_robots_keys:
                    seen_robots_keys.add(k)
                    robots_expanded_urls.append(cand_u)
                    if is_sitemap_dir:
                        if eff_sm_depth <= self.max_sitemap_depth:
                            robots_task_specs.append((cand_u, ctx_lbl, disc_src, tag, raw_ref, eff_depth, eff_sm_depth))
                    elif can_queue_children:
                        robots_task_specs.append((cand_u, ctx_lbl, disc_src, tag, raw_ref, eff_depth, eff_sm_depth))

            if self.crawl_paths:
                for cand_u, ctx_lbl in expand_url_with_context_paths(
                    resolved_r,
                    self.base_url,
                    self.crawl_paths,
                    raw_ref=raw_ref,
                    case_sensitive=self.registry.case_sensitive_paths,
                    same_origin_only=self.same_origin_only,
                ):
                    if ctx_lbl == "source":
                        continue
                    k = self.registry.endpoint_key(cand_u)
                    if k not in seen_robots_keys:
                        seen_robots_keys.add(k)
                        robots_expanded_urls.append(cand_u)
                        if is_sitemap_dir:
                            if eff_sm_depth <= self.max_sitemap_depth:
                                robots_task_specs.append((cand_u, ctx_lbl, disc_src, tag, raw_ref, eff_depth, eff_sm_depth))
                        elif can_queue_children:
                            robots_task_specs.append((cand_u, ctx_lbl, disc_src, tag, raw_ref, eff_depth, eff_sm_depth))

        sitemap_all_keys: Set[str] = {
            self.registry.endpoint_key(resolved_s)
            for resolved_s, _raw_s, _is_child_sm in sitemap_refs
        }
        for adv_u, _adv_raw in advertised_sitemaps:
            sitemap_all_keys.add(self.registry.endpoint_key(adv_u))

        extracted_urls = [u for u, _ in link_refs]
        for ru in robots_expanded_urls:
            if ru not in extracted_urls:
                extracted_urls.append(ru)
        for adv_u, _ in advertised_sitemaps:
            if adv_u not in extracted_urls:
                extracted_urls.append(adv_u)
        for au, _raw_a, _kind in asset_refs:
            if au not in extracted_urls:
                extracted_urls.append(au)

        # Feed directories discovered from response/links into unified recursion queue (skip pure CSS)
        if not is_css_resp:
            self.recursion_manager.evaluate_response_for_dirs(
                request_url=task.url,
                resp=resp,
                source="crawl",
                extracted_links=extracted_urls,
            )

        # Queue robots.txt directives first (preserving ROBOTS/SITEMAP source tags & multi-base expansion)
        for cand_u, ctx_lbl, disc_src, tag, orig_ref, eff_depth, eff_sm_depth in robots_task_specs:
            if self._is_aborted():
                break
            self._record_word_and_ext_signals(cand_u)
            self._enqueue_task(
                CrawlTask(
                    url=cand_u,
                    depth=eff_depth,
                    source_page=task.url,
                    discovery_source=disc_src,
                    context_label=ctx_lbl,
                    raw_ref=orig_ref,
                    sitemap_depth=eff_sm_depth,
                    note_tag=tag,
                )
            )

        # Queue sitemaps advertised via HTTP Link header or HTML <link rel="sitemap">
        for adv_u, adv_raw in advertised_sitemaps:
            if self._is_aborted():
                break
            if task.sitemap_depth + 1 > self.max_sitemap_depth:
                continue
            self._record_word_and_ext_signals(adv_u)
            self._enqueue_task(
                CrawlTask(
                    url=adv_u,
                    depth=task.depth,
                    source_page=task.url,
                    discovery_source="sitemap",
                    context_label="source",
                    raw_ref=adv_raw,
                    sitemap_depth=task.sitemap_depth + 1,
                    note_tag="SITEMAP",
                )
            )

        # Queue nested <sitemapindex> / *sitemap* child sitemaps and sitemap page URLs
        # Relative/root-relative sitemap paths also expand against origin, given URL, and base dir!
        for resolved_s, raw_s, is_child_sm in sitemap_refs:
            if self._is_aborted():
                break
            eff_child = is_child_sm or is_sitemap_url(resolved_s)
            eff_sm_depth = (task.sitemap_depth + 1) if eff_child else task.sitemap_depth
            if eff_child:
                if eff_sm_depth > self.max_sitemap_depth:
                    continue
            elif not can_queue_children:
                continue
            self._record_word_and_ext_signals(resolved_s)
            eff_depth = task.depth if eff_child else next_depth

            expanded_s = expand_discovery_url(
                raw_s,
                task.url,
                target_url=self.base_url,
                given_url=self.given_url,
                case_sensitive=self.registry.case_sensitive_paths,
                same_origin_only=self.same_origin_only,
            )
            seen_sm_cand: Set[str] = {self.registry.endpoint_key(u) for u, _ in expanded_s}
            if self.crawl_paths:
                for cand_u, ctx_lbl in expand_url_with_context_paths(
                    resolved_s,
                    self.base_url,
                    self.crawl_paths,
                    raw_ref=raw_s,
                    case_sensitive=self.registry.case_sensitive_paths,
                    same_origin_only=self.same_origin_only,
                ):
                    k = self.registry.endpoint_key(cand_u)
                    if ctx_lbl != "source" and k not in seen_sm_cand:
                        seen_sm_cand.add(k)
                        expanded_s.append((cand_u, ctx_lbl))

            for cand_u, ctx_lbl in expanded_s:
                self._enqueue_task(
                    CrawlTask(
                        url=cand_u,
                        depth=eff_depth,
                        source_page=task.url,
                        discovery_source="sitemap",
                        context_label=ctx_lbl,
                        raw_ref=raw_s,
                        sitemap_depth=eff_sm_depth,
                        note_tag="SITEMAP",
                    )
                )

        # Queue discovered JS/TS/CSS/JSON/MAP assets (including static & dynamic imports)
        asset_keys: Set[str] = set()
        for resolved_a, raw_a, asset_kind in asset_refs:
            if self._is_aborted():
                break
            k_a = self.registry.endpoint_key(resolved_a)
            asset_keys.add(k_a)
            if not can_queue_children and not is_asset_url(resolved_a):
                continue
            # Preserve JS/CSS/map asset discovery even at shallow depths
            eff_a_depth = task.depth if is_sourcemap_url(resolved_a) else (next_depth if can_queue_children else task.depth)
            self._record_word_and_ext_signals(resolved_a)
            tag_a = "SOURCE-MAP" if is_sourcemap_url(resolved_a) else "ASSET"
            disc_a = "source_map" if is_sourcemap_url(resolved_a) else f"asset_{asset_kind}"
            for cand_u, ctx_lbl in expand_url_with_context_paths(
                resolved_a,
                self.base_url,
                self.crawl_paths,
                raw_ref=raw_a,
                case_sensitive=self.registry.case_sensitive_paths,
                same_origin_only=self.same_origin_only,
            ):
                self._enqueue_task(
                    CrawlTask(
                        url=cand_u,
                        depth=eff_a_depth,
                        source_page=task.url,
                        discovery_source=disc_a,
                        context_label=ctx_lbl,
                        raw_ref=raw_a,
                        note_tag=tag_a,
                    )
                )

        # Immediately expand remaining discovered links with source context + --crawl-path contexts and queue
        for resolved_lnk, raw_ref in link_refs:
            if self._is_aborted():
                break
            k_lnk = self.registry.endpoint_key(resolved_lnk)
            if k_lnk in sitemap_all_keys or k_lnk in asset_keys:
                continue
            if is_robots and k_lnk in seen_robots_keys:
                continue
            lnk_is_sitemap = is_sitemap_url(resolved_lnk)
            if not can_queue_children and not lnk_is_sitemap:
                continue
            self._record_word_and_ext_signals(resolved_lnk)

            eff_depth = task.depth if lnk_is_sitemap else next_depth
            eff_sm_depth = (task.sitemap_depth + 1) if lnk_is_sitemap else task.sitemap_depth
            if lnk_is_sitemap and eff_sm_depth > self.max_sitemap_depth:
                continue
            disc_src = "sitemap" if (lnk_is_sitemap or is_sitemap) else "crawl"
            tag = "SITEMAP" if (lnk_is_sitemap or is_sitemap) else ""

            expanded = expand_url_with_context_paths(
                resolved_lnk,
                self.base_url,
                self.crawl_paths,
                raw_ref=raw_ref,
                case_sensitive=self.registry.case_sensitive_paths,
                same_origin_only=self.same_origin_only,
            )
            for candidate_url, ctx_label in expanded:
                self._enqueue_task(
                    CrawlTask(
                        url=candidate_url,
                        depth=eff_depth,
                        source_page=task.url,
                        discovery_source=disc_src if ctx_label == "source" else ("sitemap" if disc_src == "sitemap" else "crawl_context"),
                        context_label=ctx_label,
                        raw_ref=raw_ref,
                        sitemap_depth=eff_sm_depth,
                        note_tag=tag,
                    )
                )

    def crawl(self, seed_tasks: List[CrawlTask]) -> None:
        """Run concurrent queue-based recursive crawling from initial seed pages."""
        for seed in seed_tasks:
            # Allow prefetched seeds to bypass _queued_keys if never parsed yet
            if seed.prefetched_resp is not None:
                key = self.registry.endpoint_key(seed.url)
                with self._lock:
                    if key in self._queued_keys:
                        continue
                    self._queued_keys.add(key)
                self._work_queue.put(seed)
            else:
                self._enqueue_task(seed)

        if self._work_queue.empty():
            return

        active_lock = threading.Lock()
        active_workers = 0

        def _worker() -> None:
            nonlocal active_workers
            while not self._is_aborted():
                if not self._wait_until_resumed():
                    return
                try:
                    task = self._work_queue.get(timeout=0.05)
                except queue.Empty:
                    with active_lock:
                        if active_workers == 0 and self._work_queue.empty():
                            return
                    continue

                with active_lock:
                    active_workers += 1
                try:
                    if self._wait_until_resumed():
                        self._process_task(task)
                finally:
                    with active_lock:
                        active_workers -= 1
                    self._work_queue.task_done()

        workers = [threading.Thread(target=_worker, daemon=True) for _ in range(self.threads)]
        for t in workers:
            t.start()
        while True:
            if self._interrupt_poll is not None:
                self._interrupt_poll()
            if self._is_aborted():
                break
            alive = [t for t in workers if t.is_alive()]
            if not alive:
                break
            alive[0].join(timeout=0.05)
