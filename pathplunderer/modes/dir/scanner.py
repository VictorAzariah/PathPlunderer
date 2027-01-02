"""Main PathPlunderer dir-mode scanner orchestrator."""

from __future__ import annotations

import hashlib
import json
import re
import signal
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from random import choice
from string import ascii_letters
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ...config import load_quick_wordlist, load_wordlist, normalize_cli_path, resolve_default_wordlist
from ...constants import (
    AUTO_SITEMAP_FILENAMES,
    BACKUP_EXTS,
    CRAWL_JUNK_EXTS,
    MAX_AUTO_EXTS,
    MAX_AUTO_WORDS_PER_DIR,
    DEFAULT_BLACKLIST,
    DEFAULT_BROWSER_NAV_TIMEOUT,
    DEFAULT_BROWSER_SETTLE_TIME,
    DEFAULT_DEPTH,
    DEFAULT_MAX_BROWSER_RESOURCE_BYTES,
    DEFAULT_MAX_BROWSER_RESOURCES,
    DEFAULT_MAX_CRAWL_PAGES,
    DEFAULT_MAX_CRAWL_REQUESTS,
    DEFAULT_MAX_PROBE_DIRS,
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_SITEMAP_DEPTH,
    DEFAULT_RATE_LIMIT,
    DEFAULT_RESP_LIMIT,
    DEFAULT_RETRY,
    DEFAULT_STATUS_CODES,
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
    USER_AGENT_LIST,
)
from ...core.deduplication import DeduplicationRegistry
from ...core.http_client import HttpClient, create_session, detect_scheme, parse_headers_string
from ...core.rate_limiter import AdaptiveRequestController, RateLimiter
from ...core.response_analyzer import (
    WildcardProfile,
    build_wildcard_profile,
    format_status_codes,
    lister,
)
from ...core.secrets import (
    deduplicate_secrets,
    extract_secrets,
    redact_secret,
    secret_dedup_key,
    summarize_secrets,
)
from ...core.url_utils import (
    canonical_dir_url,
    canonicalize_url,
    expand_url_with_context_paths,
    extract_parent_dirs,
    normalize_context_path,
    origin_url,
    resolve_url,
    same_origin,
    url_extension,
)
from ...core.validators import validate_regex
from ...output import (
    Fore,
    ScanResult,
    Style,
    colorize_status,
    divider,
    pretty_banner,
    tqdm,
    write_csv_results,
    write_jsonl_results,
)
from ...version import VERSION
from .browser_sources import (
    BrowserDiscoveryConfig,
    BrowserDiscoveryReport,
    BrowserResource,
    discover_browser_sources,
)
from .crawler import CrawlTask, RecursiveCrawler
from .directory_listing import (
    DirectoryListing,
    enumerate_listing_entries,
    is_directory_listing,
    parse_directory_listing,
)
from .endpoint_discovery import (
    extract_link_references,
    extract_links,
    mine_params,
    run_bypass_for_target,
    run_secrets_crawl,
    run_secrets_pass,
    run_wayback,
)
from .filtering import ResponseFilter
from .interrupt import InterruptController
from .js_versions import (
    detect_js_library_versions,
    detect_js_versions_from_sourcemap_paths,
    summarize_js_versions,
)
from .param_audit import VULN_PARAM_CATEGORIES, audit_vulnerable_parameters, summarize_vuln_params
from .probe import ProbeRunner
from .recursion import RecursionManager

try:
    from requests.auth import HTTPBasicAuth
    from requests.utils import default_user_agent
    import requests
except ImportError:
    HTTPBasicAuth = None  # type: ignore[assignment]
    requests = None  # type: ignore[assignment]

    def default_user_agent() -> str:  # type: ignore[misc]
        return f"PathPlunderer/{VERSION}"


class PathPlunderer:
    """Web directory/file scanner, recursive crawler, prober, 403 bypasser, and secret extractor."""

    def __init__(
        self,
        url: str,
        wordfile: Optional[str] = None,
        threads: int = DEFAULT_THREADS,
        exts: Optional[list] = None,
        logfile: Optional[str] = None,
        codes: Optional[list] = None,
        blacklist_codes: Optional[list] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        force: bool = False,
        user_agent: Optional[str] = None,
        random_agent: bool = False,
        proxy_url: str = "",
        replay_proxy: str = "",
        insecure: bool = False,
        timeout: int = DEFAULT_TIMEOUT,
        follow_redirect: bool = False,
        cookies: str = "",
        headers: str = "",
        no_canonicalize_headers: bool = False,
        methods: str = "GET",
        data: str = "",
        data_json: str = "",
        data_urlencoded: str = "",
        add_slash: bool = False,
        bypass_403: bool = False,
        bypass_only: bool = False,
        bypass_urls: Optional[list] = None,
        wayback: bool = False,
        wayback_only: bool = False,
        wayback_all: bool = False,
        wayback_output: Optional[str] = None,
        wayback_filter_status: Optional[list] = None,
        extract_secrets: bool = True,
        extract_links: bool = False,
        wp_detect: bool = False,
        probe: bool = True,
        list_dir: bool = False,
        no_redirect: bool = False,
        param_mine: bool = False,
        vuln_params: bool = True,
        detect_js_versions: bool = True,
        crawl_secrets_only: bool = False,
        crawl: bool = True,
        rate_limit: float = DEFAULT_RATE_LIMIT,
        delay: float = 0.0,
        retry: bool = False,
        retry_attempts: int = DEFAULT_RETRY,
        quiet: bool = False,
        no_progress: bool = False,
        no_error: bool = False,
        no_color: bool = False,
        no_status: bool = False,
        hide_length: bool = False,
        output_json: bool = False,
        verbose: int = 0,
        no_recursion: bool = False,
        smart_recurse: bool = True,
        depth: int = DEFAULT_DEPTH,
        filter_size: Optional[list] = None,
        filter_words: Optional[list] = None,
        filter_lines: Optional[list] = None,
        filter_regex: Optional[str] = None,
        filter_status: Optional[list] = None,
        filter_similar: Optional[str] = None,
        exclude_length: Optional[list] = None,
        collect_backups: bool = False,
        collect_extensions: bool = False,
        collect_words: bool = False,
        wordlist_offset: int = 0,
        client_cert: Optional[str] = None,
        client_key: Optional[str] = None,
        debug: bool = False,
        auto_throttle: bool = False,
        burp: bool = False,
        query_params: str = "",
        pattern_file: Optional[str] = None,
        dont_scan: Optional[list] = None,
        response_size_limit: int = DEFAULT_RESP_LIMIT,
        # v4.3 additions
        crawl_paths: Optional[List[str]] = None,
        probe_paths: Optional[List[str]] = None,
        case_sensitive_paths: bool = False,
        debug_recursion: bool = False,
        max_crawl_depth: Optional[int] = None,
        max_crawl_pages: int = DEFAULT_MAX_CRAWL_PAGES,
        max_crawl_requests: int = DEFAULT_MAX_CRAWL_REQUESTS,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        max_sitemap_depth: int = DEFAULT_MAX_SITEMAP_DEPTH,
        max_probe_dirs: int = DEFAULT_MAX_PROBE_DIRS,
        enable_sourcemaps: bool = True,
        browser: bool = True,
        browser_assets: bool = False,
        browser_settle_time: float = DEFAULT_BROWSER_SETTLE_TIME,
        browser_timeout: float = DEFAULT_BROWSER_NAV_TIMEOUT,
        max_browser_resources: int = DEFAULT_MAX_BROWSER_RESOURCES,
        quick_wordlist: bool = False,
        output_jsonl: Optional[str] = None,
        output_csv: Optional[str] = None,
        save_state_file: Optional[str] = None,
        resume_state_file: Optional[str] = None,
        interrupt_prompt: Optional[Callable[[str, str, int], str]] = None,
    ) -> None:
        # ── Wordlist loading ──
        self.wordlist: List[str] = []
        self.quick_wordlist = bool(quick_wordlist)
        self.quick_wordlist_files: List[str] = []
        skip_wordlist = bool(bypass_only or wayback_only or crawl_secrets_only or (wayback_all and not wayback))
        if self.quick_wordlist and not skip_wordlist:
            self.wordlist, q_paths = load_quick_wordlist(
                offset=wordlist_offset,
                pattern_file=pattern_file,
            )
            self.quick_wordlist_files = [p.name for p in q_paths]
            wordfile = "quick (" + ", ".join(self.quick_wordlist_files) + ")"
            skip_wordlist = True
        if wordfile and wordfile != "-" and not self.quick_wordlist:
            wordfile = normalize_cli_path(wordfile) or wordfile

        default_wl = resolve_default_wordlist()
        if wordfile is None and not skip_wordlist:
            if default_wl.is_file():
                wordfile = str(default_wl)
            else:
                raise ValueError(
                    f"No wordlist specified and default common.txt not found (checked {default_wl}).\n"
                    "  Use -w <file>, -w ? to choose interactively, or --list-wordlists."
                )

        if wordfile == "-" and default_wl.is_file() and not skip_wordlist:
            if sys.stdin.isatty():
                wordfile = str(default_wl)

        if not skip_wordlist and wordfile is not None:
            if wordfile == "-":
                if not sys.stdin.isatty():
                    self.wordlist = [line.strip() for line in sys.stdin if line.strip()]
                else:
                    raise ValueError(
                        f"No wordlist specified and default not found at {default_wl}.\n"
                        "  Use -w <file>  or pass -w ? to choose interactively."
                    )
            else:
                self.wordlist = load_wordlist(
                    wordfile,
                    offset=wordlist_offset,
                    pattern_file=pattern_file,
                    allow_stdin=False,
                )

        # ── URL ──
        if not url.startswith(("http://", "https://")):
            url = detect_scheme(url, no_color=no_color)
        self.url = self.base_url = url if url.endswith("/") else url + "/"
        self.wordfile = wordfile

        # ── Options ──
        self.threads = max(1, int(threads))
        self.exts = lister(exts) if exts else [""]
        self.logfile = logfile
        self.codes = lister(codes) if codes else DEFAULT_STATUS_CODES[:]
        self.blacklist_codes = lister(blacklist_codes) if blacklist_codes else DEFAULT_BLACKLIST[:]
        self.user = user
        self.password = password
        self.force = force
        self.random_agent = random_agent
        self.user_agent = choice(USER_AGENT_LIST) if random_agent else (user_agent or default_user_agent())
        self.proxy_url = proxy_url
        self.replay_proxy = replay_proxy
        self.insecure = insecure
        self.timeout = timeout
        self.follow_redirect = follow_redirect
        self.cookies_raw = cookies
        self.headers_raw = headers
        self.no_canon_hdrs = no_canonicalize_headers
        self.methods = methods.upper()
        self.data = data
        self.add_slash = add_slash
        self.crawl_secrets_only = bool(crawl_secrets_only)
        self.vuln_params = bool(vuln_params)
        self.vuln_params_findings: List[Dict[str, Any]] = []
        self.detect_js_versions = bool(detect_js_versions)
        self.js_versions: List[Dict[str, Any]] = []
        self.bypass_403 = False if self.crawl_secrets_only else bypass_403
        self.bypass_only = bypass_only
        self.bypass_urls = bypass_urls or []
        self.wayback = False if self.crawl_secrets_only else wayback
        self.wayback_only = wayback_only
        self.wayback_all = False if self.crawl_secrets_only else wayback_all
        self.wayback_output = wayback_output
        self.wayback_filter_status = [int(s) for s in wayback_filter_status] if wayback_filter_status else []
        self.do_extract_secrets = True if self.crawl_secrets_only else extract_secrets
        self.do_extract_links = extract_links
        self.wp_detect = wp_detect
        self.probe_paths = [normalize_context_path(p).rstrip("/") or "/" for p in (probe_paths or []) if p and p.strip()]
        self.probe = False if self.crawl_secrets_only else bool(probe or self.probe_paths)
        self.list_dir = False if self.crawl_secrets_only else list_dir
        self.no_redirect = no_redirect
        self.param_mine = False if self.crawl_secrets_only else param_mine
        self.crawl = True if self.crawl_secrets_only else crawl
        self.crawl_paths = [normalize_context_path(p).rstrip("/") or "/" for p in (crawl_paths or []) if p and p.strip()]
        self.case_sensitive_paths = case_sensitive_paths
        self.debug_recursion = debug_recursion
        self.max_crawl_depth = max_crawl_depth if max_crawl_depth is not None else (depth if depth > 0 else DEFAULT_DEPTH)
        self.max_crawl_pages = max_crawl_pages
        self.max_crawl_requests = max_crawl_requests
        self.max_redirects = max_redirects
        self.max_sitemap_depth = max(1, int(max_sitemap_depth))
        self.max_probe_dirs = max(1, int(max_probe_dirs))
        self.enable_sourcemaps = bool(enable_sourcemaps)
        self.browser = bool(browser or browser_assets)
        self.browser_assets = self.browser
        self.browser_settle_time = max(0.0, float(browser_settle_time))
        self.browser_timeout = max(1.0, float(browser_timeout))
        self.max_browser_resources = max(1, int(max_browser_resources))
        self.browser_report: Optional[BrowserDiscoveryReport] = None
        self._browser_resource_index: Dict[str, BrowserResource] = {}
        self._secret_provenance: Dict[str, Dict[str, Any]] = {}
        self.source_map_sources: List[str] = []

        self._stop = threading.Event()
        self._pause = threading.Event()
        self._pause.set()
        self.rate_limiter = RateLimiter(rate_limit, stop_event=self._stop, pause_event=self._pause)
        self.delay = delay
        self.retry = retry
        self.retry_attempts = retry_attempts
        self.quiet = quiet
        self.no_progress = no_progress
        self.no_error = no_error
        self.no_color = no_color
        self.no_status = no_status
        self.hide_length = hide_length
        self.output_json = output_json
        self.output_jsonl = output_jsonl
        self.output_csv = output_csv
        self.save_state_file = save_state_file
        self.resume_state_file = resume_state_file
        self.verbose = verbose
        self.no_recursion = no_recursion
        self.smart_recurse = smart_recurse
        self.depth = depth
        self.filter_size = [int(s) for s in filter_size] if filter_size else []
        self.filter_words = [int(w) for w in filter_words] if filter_words else []
        self.filter_lines = [int(l) for l in filter_lines] if filter_lines else []
        self.filter_regex = validate_regex(filter_regex)
        self.filter_status = [int(c) for c in filter_status] if filter_status else []
        self.exclude_length = [int(x) for x in exclude_length] if exclude_length else []
        self.filter_similar = filter_similar
        self.collect_backups = collect_backups
        self.collect_exts = collect_extensions
        self.collect_words = collect_words
        self.client_cert = client_cert
        self.client_key = client_key
        self.debug = debug
        self.auto_throttle = auto_throttle
        self.query_params = query_params
        self.dont_scan = dont_scan or []
        self.resp_size_limit = response_size_limit

        if burp:
            self.proxy_url = "http://127.0.0.1:8080"
            self.insecure = True

        if data_json:
            self.data = data_json
            if "content-type" not in headers.lower():
                self.headers_raw = (headers + ",Content-Type: application/json").lstrip(",")
            self.methods = "POST"
        elif data_urlencoded:
            self.data = data_urlencoded
            if "content-type" not in headers.lower():
                self.headers_raw = (headers + ",Content-Type: application/x-www-form-urlencoded").lstrip(",")
            self.methods = "POST"

        # ── State & subsystems ──
        self._reported_output_keys: Set[str] = set()
        self._reported_result_index: Dict[str, int] = {}
        self.results: List[ScanResult] = []
        self.found_paths: List[str] = []
        self.discovered_exts: Set[str] = set()
        self.discovered_words: Set[str] = set()
        self._wordlist_lower: Set[str] = {w.strip().rstrip("/").lower() for w in self.wordlist if w.strip()}
        self.all_secrets: List[Dict[str, Any]] = []
        self.directory_listings: Dict[str, DirectoryListing] = {}
        self.dir_listing_dirs: Set[str] = set()
        self.wildcard_hash: Optional[str] = None
        self.wildcard_body: Optional[bytes] = None
        self.wildcard_profile: WildcardProfile = WildcardProfile()
        self.filter_similar_body: Optional[bytes] = None

        self._lock = threading.Lock()
        self._live_lock = threading.Lock()
        self._live_analyzed_keys: Set[Tuple[str, int]] = set()
        self._live_secret_keys: Set[Tuple[str, int, str]] = set()
        self._live_vuln_param_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self._live_js_version_keys: Set[Tuple[str, str, str]] = set()
        self._print_lock = threading.Lock()
        self.auth: Any = None
        self.start_time = 0.0
        self._pending_secret_urls: List[Tuple[str, str]] = []
        self._pending_bypass: List[Tuple[str, str]] = []
        self._crawl_page_bodies: List[Tuple[str, str]] = []
        self._dir_prefetched_resps: List[Tuple[str, Any, str]] = []
        self._prefetched_by_key: Dict[str, Any] = {}
        self._initial_base_resp: Any = None

        self.registry = DeduplicationRegistry(case_sensitive_paths=self.case_sensitive_paths)
        self.recursion_manager = RecursionManager(
            base_url=self.url,
            max_depth=self.depth,
            no_recursion=self.no_recursion,
            smart_recurse=self.smart_recurse,
            case_sensitive_paths=self.case_sensitive_paths,
            dont_scan=self.dont_scan,
            debug_recursion=self.debug_recursion,
            no_color=self.no_color,
        )
        self._interrupt = InterruptController(
            stop_event=self._stop,
            resume_event=self._pause,
            remaining_dirs_fn=self.recursion_manager.pending_count,
            prompt_fn=interrupt_prompt,
            no_color=self.no_color,
        )
        self.controller = AdaptiveRequestController(
            max_threads=self.threads,
            rate_limiter=self.rate_limiter,
            auto_throttle=self.auto_throttle,
            on_log=lambda msg: tqdm.write((Fore.YELLOW + msg + Fore.RESET) if not self.no_color else msg),
        )
        self.http_client = HttpClient(
            session_factory=self._make_session,
            timeout=self.timeout,
            follow_redirect=self.follow_redirect,
            retry=self.retry,
            retry_attempts=self.retry_attempts,
            delay=self.delay,
            rate_limiter=self.rate_limiter,
            controller=self.controller,
            dont_scan=self.dont_scan,
            query_params=self.query_params,
            response_size_limit=self.resp_size_limit,
            verbose=self.verbose,
            debug=self.debug,
            no_error=self.no_error,
            no_color=self.no_color,
            stop_event=self._stop,
            pause_event=self._pause,
        )
        self.response_filter = self._build_response_filter()
        self._replay_session: Any = None

    @property
    def _timeout_count(self) -> int:
        return self.controller.timeout_count

    @property
    def _throttled(self) -> bool:
        return self.controller.throttled

    @property
    def _current_threads(self) -> int:
        return self.controller.current_threads

    @property
    def _requested_targets(self) -> Set[str]:
        return self.registry._requested_keys

    def _build_response_filter(self) -> ResponseFilter:
        return ResponseFilter(
            filter_status=self.filter_status,
            blacklist_codes=self.blacklist_codes,
            filter_size=self.filter_size,
            exclude_length=self.exclude_length,
            filter_words=self.filter_words,
            filter_lines=self.filter_lines,
            filter_regex=self.filter_regex,
            wildcard_hash=self.wildcard_hash,
            wildcard_profile=self.wildcard_profile,
            filter_similar_body=self.filter_similar_body,
        )

    def _make_session(self) -> Any:
        return create_session(
            insecure=self.insecure,
            proxy_url=self.proxy_url,
            user_agent=self.user_agent,
            random_agent=self.random_agent,
            headers_raw=self.headers_raw,
            no_canonicalize_headers=self.no_canon_hdrs,
            cookies_raw=self.cookies_raw,
            client_cert=self.client_cert,
            client_key=self.client_key,
            auth=self.auth,
        )

    def _request(
        self,
        session: Any,
        method: str,
        url: str,
        headers: Optional[dict] = None,
        data: Any = None,
        allow_redirects: Optional[bool] = None,
    ) -> Any:
        return self.http_client.request(
            method,
            url,
            headers=headers,
            data=data,
            session=session,
            allow_redirects=allow_redirects,
        )

    def _should_filter(self, resp: Any, request_url: str = "") -> bool:
        return self.response_filter.should_filter(resp, request_url=request_url)

    def _replay_hit(self, result: ScanResult) -> None:
        if not self.replay_proxy or result.status == 0:
            return
        try:
            if self._replay_session is None:
                self._replay_session = create_session(
                    insecure=True,
                    proxy_url=self.replay_proxy,
                    user_agent=self.user_agent,
                    headers_raw=self.headers_raw,
                    no_canonicalize_headers=self.no_canon_hdrs,
                    cookies_raw=self.cookies_raw,
                    auth=self.auth,
                )
            self._replay_session.request(
                result.method or "GET",
                result.url,
                timeout=self.timeout,
                allow_redirects=False,
            )
        except Exception:
            pass

    def _format_result(self, result: ScanResult) -> str:
        nc = self.no_color

        def col(s: str, clr: str) -> str:
            return s if nc else (clr + s + Fore.RESET)

        sc = result.status
        if sc == 0:
            sc_col = Fore.CYAN
        elif sc < 200:
            sc_col = Fore.WHITE
        elif sc < 300:
            sc_col = Fore.GREEN
        elif sc < 400:
            sc_col = Fore.BLUE
        elif sc in (401, 403):
            sc_col = Fore.YELLOW
        elif sc >= 500:
            sc_col = Fore.MAGENTA
        else:
            sc_col = Fore.RED

        sc_str = "IDX" if sc == 0 else f"{sc:<3}"
        sc_s = col(sc_str, sc_col)
        meth_s = col(f"{result.method:<4}", Fore.CYAN)

        if not self.hide_length:
            lc_s = col(f"{result.lines:>5}l", Fore.WHITE)
            wc_s = col(f"{result.words:>7}w", Fore.WHITE)
            sz_s = col(f"{result.size:>9}c", Fore.WHITE)
            metrics = f" {lc_s} {wc_s} {sz_s}"
        else:
            metrics = ""

        redir = f"  {col(chr(8594), Fore.BLUE)} {col(result.redirect, Fore.BLUE)}" if result.redirect else ""

        meta_bits: List[str] = []
        if result.note:
            meta_bits.append(result.note)
        if result.discovery_source and result.discovery_source not in ("wordlist", "root", "seed") and result.discovery_source not in result.note.lower():
            meta_bits.append(f"via:{result.discovery_source}")
        if result.content_type and ("CRAWL" in result.note or "PROBE" in result.note):
            meta_bits.append(f"ct:{result.content_type}")
        if result.source_page and ("CRAWL" in result.note or "PROBE" in result.note or "LISTING" in result.note):
            meta_bits.append(f"src:{result.source_page}")
        if result.crawl_depth > 0 and "CRAWL" in result.note:
            meta_bits.append(f"depth:{result.crawl_depth}")
        note = f"  {col('[' + ' | '.join(meta_bits) + ']', Fore.YELLOW)}" if meta_bits else ""

        sec = f"  {col('[SECRETS!]', Fore.RED + Style.BRIGHT)}" if result.secrets else ""
        url_s = col(result.url, sc_col if sc < 300 else Fore.WHITE)

        if self.no_status:
            return f"  {url_s}{metrics}{redir}{note}{sec}"
        return f"  {sc_s}  {meth_s}{metrics}  {url_s}{redir}{note}{sec}"

    def _result_dedup_key(self, result: ScanResult) -> str:
        """Compute canonical global output dedup key across dirbusting, crawl, browser, probe, and wayback."""
        ep_key = self.registry.endpoint_key(result.url)
        note_up = (result.note or "").upper()
        if note_up.startswith("PARAM"):
            return f"param|{ep_key}|{result.method}|{result.note}"
        if "403BYPASS" in note_up:
            return f"bypass|{result.method}|{result.url.strip()}"
        return ep_key

    def _record_and_print_result(self, result: ScanResult, *, print_line: bool = True) -> None:
        dedup_key = self._result_dedup_key(result)
        is_special = dedup_key.startswith(("param|", "bypass|"))
        upgraded = False
        with self._lock:
            if dedup_key in self._reported_output_keys:
                # Allow live --list-dir result to upgrade an untested DIR-LISTING-ENTRY placeholder in place
                existing_idx = self._reported_result_index.get(dedup_key)
                if (
                    not is_special
                    and existing_idx is not None
                    and self.results[existing_idx].status == 0
                    and not self.results[existing_idx].tested
                    and result.status > 0
                    and result.tested
                ):
                    self.results[existing_idx] = result
                    upgraded = True
                else:
                    return
            else:
                self._reported_output_keys.add(dedup_key)
                self._reported_result_index[dedup_key] = len(self.results)
                self.results.append(result)
                if not is_special:
                    self.registry.try_claim_report(result.url)

        if print_line or upgraded:
            line = self._format_result(result)
            with self._print_lock:
                tqdm.write(line)
                if self.logfile:
                    self._log(line)
        self._replay_hit(result)

    def _handle_directory_listing(
        self,
        listing: DirectoryListing,
        source_page: str,
        discovery_source: str,
    ) -> None:
        """Report an open directory listing and record its visible entries without crawling them."""
        norm_dir = listing.url if listing.url.endswith("/") else listing.url + "/"
        with self._lock:
            is_new_listing = norm_dir not in self.directory_listings
            self.directory_listings[norm_dir] = listing
            self.dir_listing_dirs.add(norm_dir)
        self.recursion_manager.mark_dir_listing(norm_dir)

        if not is_new_listing:
            return

        yel = "" if self.no_color else Fore.YELLOW
        rst = "" if self.no_color else Fore.RESET
        with self._print_lock:
            tqdm.write(f"{yel}  [DIR-LIST] Open directory listing: {norm_dir}{rst}")
            tqdm.write(
                f"{yel}  [DIR-LIST] Parsed {len(listing.entries)} visible entries "
                f"({len(listing.files)} file(s), {len(listing.directories)} dir(s)) from {norm_dir}{rst}"
            )
            if self.logfile:
                self._log(f"  [DIR-LIST] Open directory listing: {norm_dir} ({len(listing.entries)} entries)")

        # Record the listing URL itself if not yet recorded
        if self.registry.try_claim_report(norm_dir):
            listing_res = ScanResult(
                url=norm_dir,
                status=200,
                size=0,
                method="GET",
                note="DIR-LISTING",
                content_type="text/html",
                source_page=source_page,
                discovery_source=discovery_source,
                tested=True,
            )
            dk = self._result_dedup_key(listing_res)
            with self._lock:
                if dk not in self._reported_output_keys:
                    self._reported_output_keys.add(dk)
                    self._reported_result_index[dk] = len(self.results)
                    self.results.append(listing_res)

        # Record parsed entries passively WITHOUT issuing HTTP requests per item
        for entry in listing.entries:
            self.registry.register_discovery(
                entry.url,
                source_page=norm_dir,
                discovery_source="dir_listing_parse",
            )
            if self.registry.try_claim_report(entry.url):
                entry_res = ScanResult(
                    url=entry.url,
                    status=0,
                    size=0,
                    method="LIST",
                    note="DIR-LISTING-ENTRY (DIR)" if entry.is_dir else "DIR-LISTING-ENTRY (FILE)",
                    source_page=norm_dir,
                    discovery_source="dir_listing_parse",
                    tested=False,
                )
                ek = self._result_dedup_key(entry_res)
                with self._lock:
                    if ek not in self._reported_output_keys:
                        self._reported_output_keys.add(ek)
                        self._reported_result_index[ek] = len(self.results)
                        self.results.append(entry_res)
                if self.logfile:
                    self._log(f"  [DIR-LIST-ENTRY] {'DIR ' if entry.is_dir else 'FILE'} {entry.url}")

    def _prechecks(self, session: Any) -> bool:
        cyn = "" if self.no_color else Fore.CYAN
        yel = "" if self.no_color else Fore.YELLOW
        red = "" if self.no_color else Fore.RED
        rst = "" if self.no_color else Fore.RESET

        tqdm.write(f"{cyn}  [*] Calibrating server...{rst}")
        if not self.url or self.url in ("http://", "https://", "http:/", "https:/"):
            tqdm.write(f"{red}  [!] Invalid or empty URL — use -u https://target.com{rst}")
            return False

        if self.no_redirect:
            tqdm.write(f"{cyn}  [*] --no-redirect: using provided URL as fixed base, skipping redirect follow.{rst}")

        try:
            probe = session.get(
                self.url,
                timeout=max(5, self.timeout),
                allow_redirects=True,
                verify=not self.insecure,
                proxies={"http": self.proxy_url, "https": self.proxy_url} if self.proxy_url else None,
            )
            self._initial_base_resp = probe
            if probe.url != self.url and not self.no_redirect:
                landed = probe.url
                orig_parsed = urlparse(self.url)
                land_parsed = urlparse(landed)
                landed_path = land_parsed.path
                cross_host = not same_origin(self.url, landed)
                is_file = "." in landed_path.rsplit("/", 1)[-1]
                if cross_host:
                    tqdm.write(
                        f"{yel}  [*] Cross-host redirect ignored: {self.url} → {landed} (keeping original base){rst}"
                    )
                elif is_file:
                    tqdm.write(
                        f"{yel}  [*] Redirect to file ignored: {self.url} → {landed} (keeping base URL for scan){rst}"
                    )
                else:
                    tqdm.write(f"{yel}  [*] Redirected: {self.url} → {landed}{rst}")
                    self.url = landed if landed.endswith("/") else landed + "/"
                    self.recursion_manager.base_url = self.url
        except requests.exceptions.SSLError as exc:
            tqdm.write(f"{red}  [!] SSL error — try -k / --insecure to skip TLS verification\n      ({exc}){rst}")
            return False
        except requests.exceptions.ProxyError as exc:
            tqdm.write(f"{red}  [!] Proxy error: {exc}{rst}")
            return False
        except (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout, requests.exceptions.Timeout):
            tqdm.write(
                f"{red}  [!] Connection timed out reaching {self.url}"
                f"\n      → Try --timeout {max(30, self.timeout * 2)} to allow more time.{rst}"
            )
            return False
        except requests.exceptions.ConnectionError as exc:
            err_str = str(exc).lower()
            hint = ""
            if "ssl" in err_str or "certificate" in err_str:
                hint = "\n      → Try -k / --insecure to skip TLS verification"
            elif "getaddrinfo" in err_str or "name or service not known" in err_str:
                hint = "\n      → Check the hostname is correct and DNS resolves"
            elif "connection refused" in err_str:
                hint = "\n      → Is the server running and port open?"
            tqdm.write(f"{red}  [!] Cannot reach {self.url}{hint}\n      ({exc}){rst}")
            return False
        except Exception as exc:
            tqdm.write(f"{red}  [!] Connection error: {exc}{rst}")
            return False

        # Latency calibration
        latencies: List[float] = []
        for _ in range(3):
            t0 = time.monotonic()
            try:
                session.get(self.url, timeout=15, allow_redirects=False)
                latencies.append(time.monotonic() - t0)
            except Exception:
                pass
        if latencies:
            avg_ms = sum(latencies) / len(latencies) * 1000
            p95_ms = sorted(latencies)[int(len(latencies) * 0.95)] * 1000
            if self.timeout == DEFAULT_TIMEOUT:
                self.timeout = max(5, int(sorted(latencies)[-1] * 5) + 2)
                self.http_client.timeout = self.timeout
            tqdm.write(
                f"{cyn}  [*] Latency avg={avg_ms:.0f}ms p95={p95_ms:.0f}ms → "
                f"timeout={self.timeout}s threads={self._current_threads}{rst}"
            )
        else:
            tqdm.write(f"{yel}  [!] Could not measure latency — using defaults{rst}")

        # Multi-probe soft-404 / wildcard / catch-all calibration
        probes: List[Tuple[str, Any]] = []
        tokens = [
            "".join(choice(ascii_letters) for _ in range(24)),
            "".join(choice(ascii_letters) for _ in range(24)),
        ]
        probe_urls = [self.url + tokens[0], self.url + tokens[1] + "/"]
        first_ext = next((e for e in self.exts if e), "")
        if first_ext:
            ext_tok = "".join(choice(ascii_letters) for _ in range(20)) + first_ext
            tokens.append(ext_tok)
            probe_urls.append(self.url + ext_tok)

        for tok, p_url in zip(tokens, probe_urls):
            r = self._request(session, "GET", p_url, allow_redirects=False)
            probes.append((tok, r))

        self.wildcard_profile = build_wildcard_profile(probes, self.url)
        if self.wildcard_profile.is_wildcard:
            first_resp = next((resp for _, resp in probes if resp and resp.status_code not in (400, 404, 410)), None)
            if first_resp is not None:
                self.wildcard_body = getattr(first_resp, "content", b"")
            codes_str = ",".join(map(str, sorted(self.wildcard_profile.status_codes)))
            if self.crawl_secrets_only:
                tqdm.write(f"{yel}  [WARN] Wildcard/catch-all detected (→{codes_str}) — continuing in --crawl-secrets-only mode.{rst}")
            elif not self.force:
                tqdm.write(f"{yel}  [WARN] Wildcard detected (→{codes_str}). Use --force to scan anyway.{rst}")
                return False
            else:
                tqdm.write(f"{yel}  [WARN] Wildcard detected (→{codes_str}), --force enabled.{rst}")

        if self.filter_similar:
            r2 = self._request(session, "GET", self.filter_similar)
            if r2:
                self.filter_similar_body = r2.content

        if self.user and self.password and HTTPBasicAuth is not None:
            self.auth = HTTPBasicAuth(self.user, self.password)
            self.http_client.reset_sessions()
            session.auth = self.auth
            r3 = self._request(session, "GET", self.url)
            if r3 and r3.status_code == 401:
                tqdm.write(f"{red}  [AUTH] Credentials rejected (401). Aborting.{rst}")
                return False

        self.response_filter = self._build_response_filter()
        return True

    def _brute(
        self,
        base: str,
        filename: str,
        pbar: Any = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> None:
        if not self._interrupt.wait_until_resumed(cancel_event):
            if pbar:
                pbar.update(1)
            return

        filename = filename.lstrip("/")
        target = base + filename
        if self.add_slash and not target.endswith("/"):
            target += "/"

        if any(pat in target for pat in self.dont_scan):
            if pbar:
                pbar.update(1)
            return

        if not self.registry.try_claim_request(target):
            if pbar:
                pbar.update(1)
            return

        resp = self.http_client.request(
            self.methods,
            target,
            data=self.data,
            cancel_event=cancel_event,
        )
        if pbar:
            pbar.update(1)
        if resp is None or not self._interrupt.wait_until_resumed(cancel_event):
            return
        if resp.status_code not in self.codes:
            return
        if self._should_filter(resp, request_url=target):
            return

        content = getattr(resp, "content", b"") or b""
        size = len(content)
        redirect = resp.headers.get("Location", "") if resp.status_code in (301, 302, 303, 307, 308) else ""
        ct = (resp.headers.get("Content-Type", "") if hasattr(resp, "headers") else "").split(";", 1)[0].strip()
        bt = getattr(resp, "text", "") or ""
        lines_cnt = bt.count("\n") + 1 if bt.strip() else 0
        words_cnt = len(bt.split()) if bt.strip() else 0

        is_listing = is_directory_listing(bt, status_code=resp.status_code, content_type=ct)
        if is_listing:
            listing = parse_directory_listing(
                target,
                bt,
                case_sensitive_paths=self.case_sensitive_paths,
            )
            self._handle_directory_listing(listing, base, "wordlist")
            if self.do_extract_secrets:
                with self._lock:
                    self._pending_secret_urls.append((target, bt))
            return

        # Redirect to a directory: follow once (without duplicating paths) to check if it's a listing
        redirect_is_listing = False
        if resp.status_code in (301, 302, 303, 307, 308) and redirect:
            resolved_redir = resolve_url(target, redirect)
            if resolved_redir and same_origin(resolved_redir, self.base_url) and resolved_redir.endswith("/"):
                if self.registry.try_claim_request(resolved_redir):
                    follow_resp = self.http_client.request(
                        "GET",
                        resolved_redir,
                        allow_redirects=False,
                        cancel_event=cancel_event,
                    )
                    if not self._interrupt.wait_until_resumed(cancel_event):
                        return
                    if follow_resp and follow_resp.status_code == 200:
                        f_ct = (follow_resp.headers.get("Content-Type", "") if hasattr(follow_resp, "headers") else "").split(";", 1)[0].strip()
                        f_bt = getattr(follow_resp, "text", "") or ""
                        if is_directory_listing(f_bt, status_code=200, content_type=f_ct):
                            redirect_is_listing = True
                            listing = parse_directory_listing(
                                resolved_redir,
                                f_bt,
                                case_sensitive_paths=self.case_sensitive_paths,
                            )
                            self._handle_directory_listing(listing, target, "wordlist_redirect")
                            if self.do_extract_secrets:
                                with self._lock:
                                    self._pending_secret_urls.append((resolved_redir, f_bt))
                        else:
                            redir_key = self.registry.endpoint_key(resolved_redir)
                            with self._lock:
                                self._prefetched_by_key[redir_key] = follow_resp
                                self._dir_prefetched_resps.append((resolved_redir, follow_resp, target))
                                if f_bt:
                                    self._crawl_page_bodies.append((resolved_redir, f_bt))
                                if self.do_extract_secrets and f_bt:
                                    self._pending_secret_urls.append((resolved_redir, f_bt))

        if self._interrupt.is_aborted(cancel_event):
            return

        extracted_urls = (
            extract_links(target, bt, same_origin_only=True, content_type=ct)
            if (resp.status_code < 400 and bt)
            else []
        )

        # Evaluate directory candidates from this response (trailing slash, redirect Location, child links)
        added_dirs = self.recursion_manager.evaluate_response_for_dirs(
            request_url=target,
            resp=resp,
            source="wordlist",
            is_dir_listing_hit=False,
            extracted_links=extracted_urls,
        )
        with self._lock:
            for d in added_dirs:
                if d not in self.found_paths:
                    self.found_paths.append(d)

        result = ScanResult(
            url=getattr(resp, "url", target) or target,
            status=resp.status_code,
            size=size,
            lines=lines_cnt,
            words=words_cnt,
            redirect=redirect,
            method=self.methods,
            content_type=ct,
            source_page=base,
            discovery_source="wordlist",
            crawl_depth=self.recursion_manager.relative_depth(base),
            tested=True,
        )

        with self._lock:
            if self.do_extract_secrets and resp.status_code < 400 and bt:
                self._pending_secret_urls.append((result.url, bt))
            if self.bypass_403 and resp.status_code == 403:
                self._pending_bypass.append((base, filename))
            if resp.status_code < 400 and bt and not redirect_is_listing:
                self._crawl_page_bodies.append((result.url, bt))
                self._dir_prefetched_resps.append((result.url, resp, base))

        if resp.status_code < 400 and bt and not redirect_is_listing:
            self._analyze_body_live(result.url, bt)

            if self.collect_exts:
                if hasattr(resp, "headers") and resp.headers:
                    self._infer_exts_from_headers(resp.headers)
                if "." in filename:
                    self._record_ext_if_useful("." + filename.rsplit(".", 1)[-1])
                for lnk in extracted_urls:
                    self._record_ext_if_useful(url_extension(lnk))

            if self.collect_words or self.do_extract_links:
                if hasattr(resp, "headers") and resp.headers:
                    self._collect_words_from_headers(resp.headers)
                for lnk in extracted_urls:
                    lpath = urlparse(lnk).path.strip("/")
                    for seg in lpath.split("/"):
                        self._record_word_if_useful(seg)
                        base_seg = seg.rsplit(".", 1)[0] if "." in seg else seg
                        self._record_word_if_useful(base_seg)

        if not redirect_is_listing and not self._interrupt.is_aborted(cancel_event):
            if self.registry.try_claim_report(result.url):
                self._record_and_print_result(result, print_line=True)

        if self.collect_backups and resp.status_code < 500:
            src_hash = hashlib.md5(content).hexdigest() if (resp.status_code == 200 and content) else ""
            self._check_backups(target, resp.status_code, result.url, source_body_hash=src_hash, cancel_event=cancel_event)

    def _record_ext_if_useful(self, raw_ext: str) -> None:
        ext = (raw_ext or "").lower().strip()
        if not ext or not ext.startswith(".") or not (2 <= len(ext) <= 8):
            return
        if ext in CRAWL_JUNK_EXTS or ext in (".min", ".bak", ".bak2", ".backup", ".bkp", ".old", ".orig", ".copy", ".dist", ".tmp", ".swp", ".save"):
            return
        if not ext[1:].isalnum() or ext[1:].isdigit():
            return
        with self._lock:
            self.discovered_exts.add(ext)

    def _record_word_if_useful(self, raw: str) -> None:
        seg = (raw or "").strip()
        if not seg or len(seg) < 2 or len(seg) > 32:
            return
        low = seg.lower()
        stop = {"the", "and", "for", "with", "from", "this", "that", "null", "true", "false", "www", "com", "org", "net", "min", "bundle", "chunk", "vendor"}
        if low.isdigit() or low in stop:
            return
        if re.fullmatch(r"[0-9a-f]{16,}", low) or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f\-]{27}", low):
            return
        with self._lock:
            if low not in self._wordlist_lower and re.fullmatch(r"[a-z0-9._\-]+", low):
                self.discovered_words.add(seg)
            expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", seg)
            for tok in re.split(r"[\-_.\s]+", expanded):
                t = tok.strip().lower()
                if (
                    2 <= len(t) <= 24
                    and not t.isdigit()
                    and t not in stop
                    and t not in self._wordlist_lower
                    and not re.fullmatch(r"[0-9a-f]{12,}", t)
                ):
                    self.discovered_words.add(t)

    def _infer_exts_from_headers(self, headers: Any) -> None:
        low_hdrs = {str(k).lower(): str(v) for k, v in dict(headers).items()}
        powered = low_hdrs.get("x-powered-by", "").lower()
        server = low_hdrs.get("server", "").lower()
        cookie = low_hdrs.get("set-cookie", "").lower()
        if "php" in powered or "phpsessid" in cookie:
            for e in (".php", ".phtml", ".inc"):
                self._record_ext_if_useful(e)
        if "asp.net" in powered or "x-aspnet-version" in low_hdrs or "asp.net_sessionid" in cookie:
            for e in (".aspx", ".asp", ".ashx", ".asmx", ".config"):
                self._record_ext_if_useful(e)
        if "jsessionid" in cookie or "tomcat" in server or "jetty" in server or "spring" in powered:
            for e in (".jsp", ".do", ".action"):
                self._record_ext_if_useful(e)
        if "cfid=" in cookie or "cftoken=" in cookie:
            self._record_ext_if_useful(".cfm")
        if "connect.sid" in cookie or "express" in powered:
            for e in (".json", ".js"):
                self._record_ext_if_useful(e)
        disp = low_hdrs.get("content-disposition", "")
        if disp:
            fm = re.search(r"""filename\*?=(?:UTF-8'')?["']?([^"';\r\n]+)["']?""", disp, re.IGNORECASE)
            if fm and "." in fm.group(1):
                self._record_ext_if_useful("." + fm.group(1).strip().rsplit(".", 1)[-1])

    def _collect_words_from_headers(self, headers: Any) -> None:
        low_hdrs = {str(k).lower(): str(v) for k, v in dict(headers).items()}
        disp = low_hdrs.get("content-disposition", "")
        if disp:
            fm = re.search(r"""filename\*?=(?:UTF-8'')?["']?([^"';\r\n]+)["']?""", disp, re.IGNORECASE)
            if fm:
                fname = fm.group(1).strip()
                self._record_word_if_useful(fname.rsplit(".", 1)[0] if "." in fname else fname)

    def _build_backup_candidates(self, base_target: str) -> List[str]:
        """Generate smart backup, Vim swap, stem-swap, and dir-archive candidates."""
        parsed = urlparse(base_target)
        parent, _, leaf = parsed.path.rpartition("/")
        if not leaf:
            return []
        prefix = f"{parsed.scheme}://{parsed.netloc}{parent}/"
        cands: List[str] = [base_target + bext for bext in BACKUP_EXTS]

        if "." in leaf and not leaf.startswith("."):
            stem, _, ext = leaf.rpartition(".")
            if stem and ext:
                # Vim dot-prefixed swap files (.config.php.swp, .swo, .swn)
                for swp in (".swp", ".swo", ".swn"):
                    cands.append(f"{prefix}.{leaf}{swp}")
                # Stem-rewritten backups (config.bak, config.bak.php, config_old.php, config-backup.php)
                cands.extend([
                    f"{prefix}{stem}.bak",
                    f"{prefix}{stem}.bak.{ext}",
                    f"{prefix}{stem}.old.{ext}",
                    f"{prefix}{stem}_old.{ext}",
                    f"{prefix}{stem}-backup.{ext}",
                ])
        elif not leaf.startswith("."):
            # Directory / extensionless app endpoints: common archive backups
            cands.extend([f"{base_target}.zip", f"{base_target}.tar.gz"])

        return list(dict.fromkeys(cands))

    def _check_backups(
        self,
        target_url: str,
        status_code: int,
        source_page: str,
        *,
        source_body_hash: str = "",
        cancel_event: Optional[threading.Event] = None,
    ) -> None:
        """Probe smart backup variants (suffixes, Vim dot-swap, stem-swap, dir archives) with FP suppression."""
        if not self.collect_backups or status_code >= 500:
            return
        base_target = target_url.split("?", 1)[0].split("#", 1)[0]
        if base_target.endswith("/"):
            base_target = base_target.rstrip("/")
        if not base_target or base_target == origin_url(self.url).rstrip("/") or base_target == self.url.rstrip("/"):
            return
        low_target = base_target.lower()
        if any(low_target.endswith(bx.lower()) for bx in BACKUP_EXTS) or low_target.endswith((".swo", ".swn")):
            return
        ext = url_extension(base_target).lower()
        if ext in CRAWL_JUNK_EXTS:
            return

        for b_url in self._build_backup_candidates(base_target):
            if not self._interrupt.wait_until_resumed(cancel_event):
                break
            if not self.registry.try_claim_request(b_url):
                continue
            bresp = self.http_client.request("GET", b_url, cancel_event=cancel_event)
            if bresp is None or bresp.status_code >= 400 or bresp.status_code not in self.codes:
                continue
            if self._should_filter(bresp, request_url=b_url):
                continue
            b_content = getattr(bresp, "content", b"") or b""
            # Soft-backup FP guard: skip if 200 backup returns exact same body as live target
            if source_body_hash and bresp.status_code == 200 and b_content:
                if hashlib.md5(b_content).hexdigest() == source_body_hash:
                    continue
            if self._interrupt.is_aborted(cancel_event):
                break
            b_bt = getattr(bresp, "text", "") or ""
            b_ct = (bresp.headers.get("Content-Type", "") if hasattr(bresp, "headers") else "").split(";", 1)[0].strip()
            if b_bt:
                self._analyze_body_live(b_url, b_bt)
            if self.registry.try_claim_report(b_url):
                br = ScanResult(
                    url=getattr(bresp, "url", b_url) or b_url,
                    status=bresp.status_code,
                    size=len(b_content),
                    lines=b_bt.count("\n") + 1 if b_bt.strip() else 0,
                    words=len(b_bt.split()) if b_bt.strip() else 0,
                    method="GET",
                    note="BACKUP",
                    content_type=b_ct,
                    source_page=source_page,
                    discovery_source="backup",
                    tested=True,
                )
                self._record_and_print_result(br, print_line=True)

    def _scan_dir(
        self,
        base_url: str,
        extra_words: Optional[List[str]] = None,
        extra_exts: Optional[List[str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> None:
        if extra_words is not None or extra_exts is not None:
            combos: List[str] = []
            if extra_words:
                combos += [
                    (w.strip().rstrip("/") if e == "" else w.strip().rstrip("/") + e)
                    for w in extra_words
                    for e in self.exts
                    if w.strip()
                ]
            if extra_exts:
                combos += [
                    (w.strip().rstrip("/") + e)
                    for w in self.wordlist
                    for e in extra_exts
                    if w.strip()
                ]
        else:
            combos = [
                (w.strip().rstrip("/") if e == "" else w.strip().rstrip("/") + e)
                for w in self.wordlist
                for e in self.exts
                if w.strip()
            ]

        if not combos or self._interrupt.is_aborted(cancel_event):
            return

        pbar = None
        if not self.no_progress:
            label = base_url.rstrip("/").rsplit("/", 1)[-1] or "/"
            suffix = " [+words]" if extra_words else " [+exts]" if extra_exts else ""
            pbar = tqdm(total=len(combos), desc=f"  {label}{suffix}", leave=False)
            self._interrupt.set_pbar(pbar)

        executor = None
        window = max(self._current_threads * 4, 64)
        combo_iter = iter(combos)
        pending: Set[Future[Any]] = set()
        try:
            executor = ThreadPoolExecutor(max_workers=self._current_threads)
            for combo in combo_iter:
                pending.add(executor.submit(self._brute, base_url, combo, None, cancel_event))
                if len(pending) >= window:
                    break

            while pending:
                self._interrupt.poll()
                if self._interrupt.is_aborted(cancel_event):
                    for fut in pending:
                        fut.cancel()
                    break

                done, pending = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
                for fut in done:
                    if pbar:
                        pbar.update(1)
                    try:
                        fut.result()
                    except Exception as exc:
                        if self.debug and not self.no_error:
                            red = "" if self.no_color else Fore.RED
                            rst = "" if self.no_color else Fore.RESET
                            tqdm.write(f"{red}  [ERR] {exc}{rst}")

                if self._interrupt.is_aborted(cancel_event):
                    for fut in pending:
                        fut.cancel()
                    break

                while len(pending) < window:
                    try:
                        next_combo = next(combo_iter)
                    except StopIteration:
                        break
                    pending.add(executor.submit(self._brute, base_url, next_combo, None, cancel_event))
        finally:
            self._interrupt.set_pbar(None)
            if executor:
                try:
                    executor.shutdown(wait=False, cancel_futures=True)
                except TypeError:
                    executor.shutdown(wait=False)
            if pbar:
                pbar.close()

    def _build_robots_sitemap_seeds(self) -> List[Tuple[str, str]]:
        """Build deduplicated robots.txt and common *sitemap* URLs to check across target & origin."""
        roots: List[str] = []
        seen_roots: Set[str] = set()
        for candidate_root in (self.base_url, self.url, origin_url(self.url) + "/"):
            if not candidate_root:
                continue
            norm_root = canonical_dir_url(candidate_root, case_sensitive=True)
            root_key = canonical_dir_url(candidate_root, case_sensitive=self.case_sensitive_paths)
            if root_key in seen_roots:
                continue
            seen_roots.add(root_key)
            roots.append(norm_root)

        seed_specs: List[Tuple[str, str]] = [("robots.txt", "robots")] + [
            (fname, "sitemap") for fname in AUTO_SITEMAP_FILENAMES
        ]
        seeds: List[Tuple[str, str]] = []
        seen_urls: Set[str] = set()
        for root in roots:
            for fname, disc_src in seed_specs:
                u = root + fname
                key = self.registry.endpoint_key(u)
                if key not in seen_urls:
                    seen_urls.add(key)
                    seeds.append((u, disc_src))
        return seeds

    def _build_probe_dirs(self) -> List[str]:
        """Collect all deduplicated non-listing directories to probe (keeping --crawl-path isolated)."""
        excluded_sources: Set[str] = set()
        for cp in self.crawl_paths:
            norm_cp = normalize_context_path(cp).rstrip("/") or "/"
            excluded_sources.add(f"crawl:{norm_cp}")
            excluded_sources.add(f"robots:{norm_cp}")
            excluded_sources.add(f"sitemap:{norm_cp}")

        origin_root = origin_url(self.url) + "/"
        raw_dirs: List[str] = [self.url, self.base_url, origin_root]
        raw_dirs.extend(self.recursion_manager.scanned_urls())
        raw_dirs.extend(self.recursion_manager.list_scheduled_urls())

        with self._lock:
            results_snapshot = list(self.results)

        for res in results_snapshot:
            if res.status <= 0 or res.status >= 404:
                continue
            if res.discovery_source in excluded_sources:
                continue
            if res.discovery_source in ("dir_listing_parse", "probe"):
                continue
            if not same_origin(res.url, self.url):
                continue

            parsed = urlparse(res.url)
            if (parsed.path or "/").endswith("/"):
                raw_dirs.append(canonical_dir_url(res.url, case_sensitive=True))
            elif res.redirect:
                resolved_redir = resolve_url(res.url, res.redirect)
                if (
                    resolved_redir
                    and same_origin(resolved_redir, self.url)
                    and (urlparse(resolved_redir).path or "/").endswith("/")
                ):
                    raw_dirs.append(canonical_dir_url(resolved_redir, case_sensitive=True))

            raw_dirs.extend(
                extract_parent_dirs(
                    res.url,
                    origin_root,
                    case_sensitive=self.case_sensitive_paths,
                )
            )

        deduped: List[str] = []
        seen_keys: Set[str] = set()
        for d in raw_dirs:
            if not d or not same_origin(d, self.url):
                continue
            norm_d = canonical_dir_url(d, case_sensitive=True)
            key = canonical_dir_url(norm_d, case_sensitive=self.case_sensitive_paths)
            if key in seen_keys or self.recursion_manager.is_dir_listing(norm_d):
                continue
            seen_keys.add(key)
            deduped.append(norm_d)
        return sorted(deduped)

    def _merge_vuln_param(self, item: Dict[str, Any]) -> bool:
        """Merge a vuln-param candidate thread-safely; return True if newly discovered."""
        conf_rank = {"low": 1, "medium": 2, "high": 3}
        key = (
            str(item.get("method") or "GET").upper(),
            str(item.get("endpoint") or "").lower(),
            str(item.get("parameter") or "").lower(),
        )
        with self._live_lock:
            existing = self._live_vuln_param_map.get(key)
            if existing is not None:
                for c in item.get("categories") or ():
                    if c not in existing["categories"]:
                        existing["categories"].append(c)
                for src in item.get("sources") or ():
                    if src not in existing["sources"]:
                        existing["sources"].append(src)
                if conf_rank.get(str(item.get("confidence")), 0) > conf_rank.get(str(existing.get("confidence")), 0):
                    existing["confidence"] = item["confidence"]
                if int(existing.get("line", 1)) <= 1 and int(item.get("line", 1)) > 1:
                    existing["line"] = item["line"]
                if item.get("from_source_map") and not existing.get("from_source_map"):
                    existing["from_source_map"] = True
                    existing["original_source_path"] = item.get("original_source_path", "")
                    existing["source_file"] = item.get("source_file", existing["source_file"])
                return False
            self._live_vuln_param_map[key] = dict(item)
            self.vuln_params_findings.append(self._live_vuln_param_map[key])
            return True

    def _record_js_version_hits(self, hits: List[Dict[str, Any]]) -> None:
        if not hits:
            return
        new_hits: List[Dict[str, Any]] = []
        with self._live_lock:
            for h in hits:
                jk = (
                    str(h.get("library") or "").lower(),
                    str(h.get("version") or ""),
                    str(h.get("source_file") or "").lower(),
                )
                if jk in self._live_js_version_keys:
                    continue
                self._live_js_version_keys.add(jk)
                self.js_versions.append(h)
                new_hits.append(h)
        if not new_hits:
            return
        blu = "" if self.no_color else Fore.CYAN
        yel = "" if self.no_color else Fore.YELLOW
        rst = "" if self.no_color else Fore.RESET
        for h in new_hits:
            sm_tag = " [from source map]" if h.get("from_source_map") else ""
            msg = (
                f"  [JS-VERSION] {h['library']} {h['version']}  "
                f"→ {h['source_file']}:{h['line']}  ({h['detection_method']}){sm_tag}"
            )
            tqdm.write(f"{blu}{msg}{rst}")
            self._log(msg)

    def _analyze_sourcemap_paths_live(self, map_url: str, sources: List[str]) -> None:
        if not self.detect_js_versions or not sources:
            return
        try:
            hits = detect_js_versions_from_sourcemap_paths(map_url, sources)
            self._record_js_version_hits(hits)
        except Exception:
            if self.debug:
                import traceback
                traceback.print_exc()

    def _analyze_body_live(self, source_url: str, body: str) -> None:
        """Run secrets, vuln-params, and JS-version detection simultaneously as each file arrives."""
        if not source_url or (not body and not self.detect_js_versions):
            return
        body_str = body if isinstance(body, str) else ""
        a_key = (source_url, len(body_str))
        with self._live_lock:
            if a_key in self._live_analyzed_keys:
                return
            self._live_analyzed_keys.add(a_key)

        prov = self._secret_provenance.get(source_url, {})
        src_file_hint = prov.get("original_source_path") or (
            source_url.split(" -> ", 1)[1].strip() if " -> " in source_url else None
        )

        # 1. Live Secrets Detection
        if self.do_extract_secrets and body_str:
            extracted = extract_secrets(
                source_url,
                body_str,
                source_file=src_file_hint,
                target_url=prov.get("target_url") or self.url,
                resource_url=prov.get("resource_url"),
                original_source_path=prov.get("original_source_path"),
                from_source_map=prov.get("from_source_map"),
                source_map_url=prov.get("source_map_url"),
            )
            if extracted:
                new_secs: List[Dict[str, Any]] = []
                with self._live_lock:
                    if not self._live_secret_keys and self.all_secrets:
                        for ex in self.all_secrets:
                            self._live_secret_keys.add(secret_dedup_key(ex))
                    for s in extracted:
                        sk = secret_dedup_key(s)
                        if sk in self._live_secret_keys:
                            continue
                        self._live_secret_keys.add(sk)
                        self.all_secrets.append(s)
                        new_secs.append(s)
                if new_secs:
                    red = "" if self.no_color else Fore.RED
                    yel = "" if self.no_color else Fore.YELLOW
                    rst = "" if self.no_color else Fore.RESET
                    for s in new_secs:
                        cls = str(s.get("classification") or "")
                        conf = str(s.get("confidence") or "")
                        method = str(s.get("detection_method") or "")
                        preview = str(s.get("redacted_value") or redact_secret(str(s.get("value") or ""), cls))
                        tags = ", ".join(t for t in (conf, cls, method) if t)
                        sm_tag = " [from source map]" if s.get("from_source_map") else ""
                        line_out = f"  [SECRET] [{s['type']}] ({tags}) {preview[:140]}{sm_tag}"
                        loc_out = f"    Source: {s.get('source_file', source_url)}:{s.get('line', 1)}  ({source_url})"
                        tqdm.write(f"{red}{line_out}{rst}")
                        tqdm.write(f"{yel}{loc_out}{rst}")
                        self._log(line_out)
                        self._log(loc_out)
            br_res = self._browser_resource_index.get(source_url)
            if br_res is not None:
                br_res.analyzed = True

        # 2. Live Passive Vulnerable-Parameter Detection
        if self.vuln_params and body_str:
            vp_hits = audit_vulnerable_parameters(
                target_url=self.url,
                page_bodies=[(source_url, body_str)],
                secret_provenance=self._secret_provenance,
            )
            if vp_hits:
                mag = "" if self.no_color else Fore.MAGENTA
                rst = "" if self.no_color else Fore.RESET
                for vp in vp_hits:
                    if self._merge_vuln_param(vp):
                        cats_str = ", ".join(vp["categories"])
                        sm_tag = " [from source map]" if vp.get("from_source_map") else ""
                        msg = (
                            f"  [VULN-PARAM] [{cats_str}] ({vp['confidence']}) "
                            f"{vp['method']} {vp['endpoint']}  param={vp['parameter']}  "
                            f"({vp['source_file']}:{vp['line']}){sm_tag}"
                        )
                        tqdm.write(f"{mag}{msg}{rst}")
                        self._log(msg)

        # 3. Live JS Library & Framework Version Detection
        if self.detect_js_versions:
            js_hits = detect_js_library_versions(
                source_url,
                body_str,
                secret_provenance=self._secret_provenance,
            )
            self._record_js_version_hits(js_hits)

    def _run_crawl_from_seeds(
        self,
        seed_urls: List[CrawlTask],
        cancel_event: Optional[threading.Event] = None,
    ) -> None:
        if not seed_urls or self._interrupt.is_aborted(cancel_event):
            return

        def _on_crawl_result(res: ScanResult) -> None:
            if not self._interrupt.is_aborted(cancel_event):
                self._record_and_print_result(res, print_line=True)

        crawler = RecursiveCrawler(
            base_url=self.url,
            given_url=self.base_url,
            registry=self.registry,
            recursion_manager=self.recursion_manager,
            response_filter=self.response_filter,
            request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=cancel_event, **kw),
            on_result=_on_crawl_result,
            on_dir_listing=self._handle_directory_listing,
            crawl_paths=self.crawl_paths,
            max_depth=self.max_crawl_depth,
            max_pages=self.max_crawl_pages,
            max_requests=self.max_crawl_requests,
            max_redirects=self.max_redirects,
            max_sitemap_depth=self.max_sitemap_depth,
            enable_sourcemaps=self.enable_sourcemaps,
            allowed_codes=set(self.codes),
            source_map_sources=self.source_map_sources,
            threads=self.threads,
            same_origin_only=True,
            dont_scan=self.dont_scan,
            wp_detect=self.wp_detect,
            collect_words=self.collect_words,
            extract_links_flag=self.do_extract_links,
            collect_exts=self.collect_exts,
            do_extract_secrets=self.do_extract_secrets,
            discovered_words=self.discovered_words,
            discovered_exts=self.discovered_exts,
            pending_secret_urls=self._pending_secret_urls,
            crawled_page_bodies=self._crawl_page_bodies,
            on_body=self._analyze_body_live,
            on_sourcemap_paths=self._analyze_sourcemap_paths_live,
            no_color=self.no_color,
            stop_event=self._stop,
            cancel_event=cancel_event,
            pause_event=self._pause,
            interrupt_poll=self._interrupt.poll,
        )
        crawler.crawl(seed_urls)

    def _save_checkpoint(self, path: str) -> None:
        payload = {
            "version": VERSION,
            "url": self.url,
            "registry": self.registry.export_state(),
            "recursion": self.recursion_manager.export_state(),
            "results": [r.to_dict() for r in self.results],
            "all_secrets": self.all_secrets,
        }
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _load_checkpoint(self, path: str) -> None:
        src = Path(path)
        if not src.exists():
            return
        data = json.loads(src.read_text(encoding="utf-8"))
        self.registry.restore_state(data.get("registry", {}))
        self.recursion_manager.restore_state(data.get("recursion", {}))
        for item in data.get("results", []):
            sr = ScanResult(**item)
            dk = self._result_dedup_key(sr)
            if dk not in self._reported_output_keys:
                self._reported_output_keys.add(dk)
                self._reported_result_index[dk] = len(self.results)
                self.results.append(sr)
        self.all_secrets.extend(data.get("all_secrets", []))

    def checkAndRun(self) -> List[ScanResult]:
        """Execute full directory discovery, crawling, probing, bypass, secrets, and Wayback phases."""
        if not self.quiet:
            tqdm.write(pretty_banner(self.no_color))

        yel = "" if self.no_color else Fore.YELLOW
        rst = "" if self.no_color else Fore.RESET

        prev_sigint: Any = None
        sigint_installed = False
        try:
            prev_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, self._interrupt.handle_sigint)
            sigint_installed = True
        except (OSError, ValueError):
            pass

        try:
            return self._execute_scan_pipeline()
        except KeyboardInterrupt:
            self._stop.set()
            tqdm.write(f"{yel}\n  [!] Ctrl+C — stopping completely...{rst}")
            if self.save_state_file and (self.results or self.recursion_manager.scanned_urls()):
                self._save_checkpoint(self.save_state_file)
            if self.start_time:
                self._print_summary()
            return self.results
        finally:
            if sigint_installed:
                try:
                    signal.signal(signal.SIGINT, prev_sigint)
                except (OSError, ValueError):
                    pass

    def _execute_scan_pipeline(self) -> List[ScanResult]:
        """Internal scan execution pipeline guarded by checkAndRun signal management."""
        session = self._make_session()
        self._interrupt.set_precheck(True)
        try:
            if not self._prechecks(session):
                return []
        finally:
            self._interrupt.set_precheck(False)

        if self.logfile:
            Path(self.logfile).write_text("", encoding="utf-8")
        if not self.quiet:
            self._print_header()
        self.start_time = time.perf_counter()

        yel = "" if self.no_color else Fore.YELLOW
        cyn = "" if self.no_color else Fore.CYAN
        rst = "" if self.no_color else Fore.RESET

        if self.wayback_only or (self.wayback_all and not self.wayback):
            wb_cancel = self._interrupt.begin_scope("phase", "Wayback Machine")
            try:
                run_wayback(
                    target_url=self.url,
                    session=session,
                    results=self.results,
                    all_secrets=self.all_secrets,
                    request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=wb_cancel, **kw),
                    should_filter_fn=self._should_filter,
                    wayback_all=self.wayback_all,
                    wayback_output=self.wayback_output,
                    wayback_filter_status=self.wayback_filter_status,
                    do_extract_secrets=self.do_extract_secrets,
                    threads=self.threads,
                    no_progress=self.no_progress,
                    no_color=self.no_color,
                    debug=self.debug,
                    stop_event=self._stop,
                    cancel_event=wb_cancel,
                    pause_event=self._pause,
                    interrupt_poll=self._interrupt.poll,
                    set_pbar=self._interrupt.set_pbar,
                    on_result=lambda r2: self._record_and_print_result(r2, print_line=False),
                    on_bypass_target=lambda base, p: run_bypass_for_target(
                        base=base,
                        path=p,
                        request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=wb_cancel, **kw),
                        should_filter_fn=self._should_filter,
                        threads=self.threads,
                        verbose=self.verbose,
                        no_color=self.no_color,
                        stop_event=self._stop,
                        cancel_event=wb_cancel,
                        pause_event=self._pause,
                        interrupt_poll=self._interrupt.poll,
                        on_result=lambda r, log_s: (self._record_and_print_result(r, print_line=False), self._log(log_s)),
                    ),
                )
            finally:
                self._interrupt.end_scope(wb_cancel)
                wb_cancel.set()
            self._print_summary()
            return self.results

        if self.bypass_only:
            targets: List[str] = []
            seen_bp: Set[str] = set()
            for raw in [self.url.rstrip("/")] + self.bypass_urls:
                if raw not in seen_bp:
                    seen_bp.add(raw)
                    targets.append(raw)
            tqdm.write(f"{yel}\n  [403 BYPASS] Bypass-only — {len(targets)} target(s){rst}")
            bp_cancel = self._interrupt.begin_scope("phase", "403 Bypass")
            try:
                for raw_url in targets:
                    self._interrupt.poll()
                    if self._interrupt.is_aborted(bp_cancel):
                        break
                    if not raw_url.startswith(("http://", "https://")):
                        raw_url = detect_scheme(raw_url, no_color=self.no_color)
                    parsed = urlparse(raw_url.rstrip("/"))
                    run_bypass_for_target(
                        base=f"{parsed.scheme}://{parsed.netloc}",
                        path=parsed.path or "/",
                        request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=bp_cancel, **kw),
                        should_filter_fn=self._should_filter,
                        threads=self.threads,
                        verbose=self.verbose,
                        no_color=self.no_color,
                        stop_event=self._stop,
                        cancel_event=bp_cancel,
                        pause_event=self._pause,
                        interrupt_poll=self._interrupt.poll,
                        on_result=lambda r, log_s: (self._record_and_print_result(r, print_line=False), self._log(log_s)),
                    )
            finally:
                self._interrupt.end_scope(bp_cancel)
                bp_cancel.set()
            self._print_summary()
            return self.results

        if self.resume_state_file:
            self._load_checkpoint(self.resume_state_file)
        if not self.recursion_manager.has_pending() and not self.recursion_manager.scanned_urls():
            self.recursion_manager.seed_root()

        crawl_banner_printed = False

        # Check if initial base URL itself is an open directory listing
        if self._initial_base_resp is not None and self._initial_base_resp.status_code == 200:
            init_ct = (
                self._initial_base_resp.headers.get("Content-Type", "")
                if hasattr(self._initial_base_resp, "headers")
                else ""
            )
            init_bt = getattr(self._initial_base_resp, "text", "") or ""
            if is_directory_listing(init_bt, status_code=200, content_type=init_ct):
                listing = parse_directory_listing(
                    self.url,
                    init_bt,
                    case_sensitive_paths=self.case_sensitive_paths,
                )
                self._handle_directory_listing(listing, self.url, "root")
            elif init_bt:
                self._analyze_body_live(self.url, init_bt)

        try:
            while not self._stop.is_set():
                self._interrupt.poll()
                if self._stop.is_set():
                    break
                cand = self.recursion_manager.pop_next()
                if cand is None:
                    break

                base = cand.url
                if self.recursion_manager.is_dir_listing(base):
                    continue

                dir_cancel = self._interrupt.begin_scope("dir", base)
                try:
                    if not self.crawl_secrets_only:
                        tqdm.write(f"{cyn}\n  [DIR] Scanning: {base}{rst}")
                    results_before = len(self.results)
                    prefetch_before = len(self._dir_prefetched_resps)
                    words_before = set(self.discovered_words)
                    exts_before = set(self.discovered_exts)

                    if not self.crawl_secrets_only and self.wordlist and not self._interrupt.is_aborted(dir_cancel):
                        self._scan_dir(base, cancel_event=dir_cancel)

                    if not self.crawl_secrets_only and (self.collect_words or self.do_extract_links) and not self._interrupt.is_aborted(dir_cancel):
                        new_words = sorted(
                            w for w in (self.discovered_words - words_before)
                            if w.lower() not in self._wordlist_lower
                        )[:MAX_AUTO_WORDS_PER_DIR]
                        if new_words:
                            words_before.update(new_words)
                            tqdm.write(f"{cyn}  [-g] {len(new_words)} new word(s) discovered — rescanning {base}{rst}")
                            self._scan_dir(base, extra_words=new_words, cancel_event=dir_cancel)

                    if not self.crawl_secrets_only and self.collect_exts and not self._interrupt.is_aborted(dir_cancel):
                        new_exts = [e for e in sorted(self.discovered_exts - exts_before) if e not in self.exts]
                        avail_ext_slots = max(0, MAX_AUTO_EXTS - max(0, len(self.exts) - 1))
                        new_exts = new_exts[:avail_ext_slots]
                        if new_exts:
                            exts_before.update(new_exts)
                            self.exts.extend(new_exts)
                            tqdm.write(
                                f"{cyn}  [-E] {len(new_exts)} new extension(s) found: {' '.join(new_exts)} — rescanning {base}{rst}"
                            )
                            self._scan_dir(base, extra_exts=new_exts, cancel_event=dir_cancel)

                    results_before_crawl = len(self.results)

                    if self.crawl and not self._interrupt.is_aborted(dir_cancel):
                        if not crawl_banner_printed:
                            tqdm.write(f"{cyn}\n  [CRAWL] Crawling discovered paths...{rst}")
                            crawl_banner_printed = True

                        seed_tasks: List[CrawlTask] = []
                        if cand.depth == 0 and self._initial_base_resp is not None:
                            seed_tasks.append(
                                CrawlTask(
                                    url=base,
                                    depth=0,
                                    source_page=base,
                                    discovery_source="seed",
                                    prefetched_resp=self._initial_base_resp,
                                )
                            )
                        else:
                            base_key = self.registry.endpoint_key(base)
                            with self._lock:
                                pf_base = self._prefetched_by_key.get(base_key)
                            seed_tasks.append(
                                CrawlTask(
                                    url=base,
                                    depth=cand.depth,
                                    source_page=base,
                                    discovery_source="dir_seed",
                                    prefetched_resp=pf_base,
                                )
                            )
                            with self._lock:
                                saved_body = next(
                                    (
                                        b_txt
                                        for b_url, b_txt in self._crawl_page_bodies
                                        if self.registry.endpoint_key(b_url) == base_key
                                    ),
                                    None,
                                )
                            if saved_body:
                                for child_u, raw_ref in extract_link_references(base, saved_body, same_origin_only=True):
                                    for cand_u, ctx_lbl in expand_url_with_context_paths(
                                        child_u,
                                        self.url,
                                        self.crawl_paths,
                                        raw_ref=raw_ref,
                                        case_sensitive=self.case_sensitive_paths,
                                        same_origin_only=True,
                                    ):
                                        if not self.registry.is_requested(cand_u):
                                            seed_tasks.append(
                                                CrawlTask(
                                                    url=cand_u,
                                                    depth=cand.depth + 1,
                                                    source_page=base,
                                                    discovery_source="crawl" if ctx_lbl == "source" else "crawl_context",
                                                    context_label=ctx_lbl,
                                                    raw_ref=raw_ref,
                                                )
                                            )
                        prefetched_slice = self._dir_prefetched_resps[prefetch_before:]
                        prefetched_map = {
                            u: (r_obj, src_b)
                            for u, r_obj, src_b in prefetched_slice
                        }
                        added_pf: Set[str] = set()
                        for res in self.results[results_before:]:
                            if 0 < res.status < 400 and not self.recursion_manager.is_dir_listing(res.url):
                                pf_obj, pf_src = prefetched_map.get(res.url, (None, base))
                                added_pf.add(self.registry.endpoint_key(res.url))
                                seed_tasks.append(
                                    CrawlTask(
                                        url=res.url,
                                        depth=cand.depth,
                                        source_page=pf_src,
                                        discovery_source="dirbust_seed",
                                        prefetched_resp=pf_obj,
                                    )
                                )
                        for pf_url, r_obj, src_b in prefetched_slice:
                            k_pf = self.registry.endpoint_key(pf_url)
                            if k_pf not in added_pf:
                                added_pf.add(k_pf)
                                seed_tasks.append(
                                    CrawlTask(
                                        url=pf_url,
                                        depth=cand.depth,
                                        source_page=src_b,
                                        discovery_source="dirbust_redirect_seed",
                                        prefetched_resp=r_obj,
                                    )
                                )
                        if cand.depth == 0:
                            base_key = self.registry.endpoint_key(base)
                            for rs_url, rs_source in self._build_robots_sitemap_seeds():
                                k_rs = self.registry.endpoint_key(rs_url)
                                if k_rs not in added_pf and k_rs != base_key:
                                    added_pf.add(k_rs)
                                    seed_tasks.append(
                                        CrawlTask(
                                            url=rs_url,
                                            depth=0,
                                            source_page=base,
                                            discovery_source=rs_source,
                                            note_tag="ROBOTS" if rs_source == "robots" else "SITEMAP",
                                        )
                                    )
                        self._run_crawl_from_seeds(seed_tasks, cancel_event=dir_cancel)

                        # Post-crawl dynamic discovery: check backups on crawled files and rescan newly found words/exts on base
                        if not self.crawl_secrets_only and not self._interrupt.is_aborted(dir_cancel):
                            if self.collect_backups:
                                crawl_new = [
                                    r for r in self.results[results_before_crawl:]
                                    if r.status < 500
                                    and r.discovery_source not in ("backup", "dir_listing_parse", "probe")
                                    and not r.url.rstrip("/").endswith(tuple(BACKUP_EXTS))
                                    and not self.recursion_manager.is_dir_listing(r.url)
                                    and bool(url_extension(r.url))
                                ][:50]
                                with self._lock:
                                    body_hash_map = {
                                        u: hashlib.md5(b.encode("utf-8", errors="replace")).hexdigest()
                                        for u, b in self._crawl_page_bodies
                                        if b
                                    }
                                for cr in crawl_new:
                                    if self._interrupt.is_aborted(dir_cancel):
                                        break
                                    self._check_backups(
                                        cr.url,
                                        cr.status,
                                        cr.source_page or base,
                                        source_body_hash=body_hash_map.get(cr.url, ""),
                                        cancel_event=dir_cancel,
                                    )

                            if (self.collect_words or self.do_extract_links) and not self._interrupt.is_aborted(dir_cancel):
                                crawl_words = sorted(
                                    w for w in (self.discovered_words - words_before)
                                    if w.lower() not in self._wordlist_lower
                                )[:MAX_AUTO_WORDS_PER_DIR]
                                if crawl_words:
                                    words_before.update(crawl_words)
                                    tqdm.write(f"{cyn}  [-g] {len(crawl_words)} new word(s) from crawl — rescanning {base}{rst}")
                                    self._scan_dir(base, extra_words=crawl_words, cancel_event=dir_cancel)

                            if self.collect_exts and not self._interrupt.is_aborted(dir_cancel):
                                avail_ext_slots = max(0, MAX_AUTO_EXTS - max(0, len(self.exts) - 1))
                                crawl_exts = [e for e in sorted(self.discovered_exts - exts_before) if e not in self.exts][:avail_ext_slots]
                                if crawl_exts:
                                    exts_before.update(crawl_exts)
                                    self.exts.extend(crawl_exts)
                                    tqdm.write(
                                        f"{cyn}  [-E] {len(crawl_exts)} new extension(s) from crawl: {' '.join(crawl_exts)} — rescanning {base}{rst}"
                                    )
                                    self._scan_dir(base, extra_exts=crawl_exts, cancel_event=dir_cancel)

                    self._interrupt.poll()
                    if dir_cancel.is_set() and not self._stop.is_set():
                        rem = self.recursion_manager.pending_count()
                        if rem > 0:
                            tqdm.write(
                                f"{yel}  [DIR] Skipped {base} — moving to next directory ({rem} queued).{rst}"
                            )
                        else:
                            tqdm.write(f"{yel}  [DIR] Skipped {base} — no more directories queued.{rst}")
                finally:
                    self._interrupt.end_scope(dir_cancel)
                    dir_cancel.set()

                if self.save_state_file:
                    self._save_checkpoint(self.save_state_file)

                if self.crawl_secrets_only:
                    break

        except Exception as exc:
            if self.debug:
                import traceback
                traceback.print_exc()
                red = "" if self.no_color else Fore.RED
                tqdm.write(f"{red}  [SCAN ERR] {exc}{rst}")

        # PHASE 1b — Headless Browser Sources Discovery (ON by default; disable with --no-browser)
        if self.browser and not self._stop.is_set():
            br_cancel = self._interrupt.begin_scope("phase", "Browser Sources Discovery")
            try:
                tqdm.write(f"{cyn}\n  [BROWSER] Launching headless Sources discovery on {self.url}...{rst}")
                hdr_dict = parse_headers_string(self.headers_raw, self.no_canon_hdrs)
                if self.cookies_raw:
                    hdr_dict["Cookie"] = "; ".join(
                        part.strip() for part in self.cookies_raw.split(",") if "=" in part
                    )
                br_cfg = BrowserDiscoveryConfig(
                    nav_timeout=self.browser_timeout,
                    launch_timeout=min(max(10.0, self.browser_timeout), 20.0),
                    resource_timeout=min(max(5.0, float(self.timeout)), 15.0),
                    settle_time=self.browser_settle_time,
                    max_resources=self.max_browser_resources,
                    max_resource_bytes=min(
                        max(self.resp_size_limit, DEFAULT_MAX_BROWSER_RESOURCE_BYTES)
                        if self.resp_size_limit >= DEFAULT_MAX_BROWSER_RESOURCE_BYTES
                        else self.resp_size_limit,
                        DEFAULT_MAX_BROWSER_RESOURCE_BYTES,
                    )
                    if self.resp_size_limit > 0
                    else DEFAULT_MAX_BROWSER_RESOURCE_BYTES,
                    same_origin_only=True,
                    respect_tls_insecure=self.insecure,
                    extra_headers=hdr_dict or None,
                    no_color=self.no_color,
                    enable_sourcemaps=self.enable_sourcemaps,
                    proxy_url=self.proxy_url,
                    stop_event=self._stop,
                    cancel_event=br_cancel,
                )
                br_report = discover_browser_sources(self.url, br_cfg)
                self.browser_report = br_report

                if br_report.status in ("completed", "partial"):
                    for orig_src in br_report.original_sources:
                        if orig_src not in self.source_map_sources:
                            self.source_map_sources.append(orig_src)

                    # Record browser-collected resources in main results & feed into secrets pipeline
                    for bres in br_report.resources:
                        self._browser_resource_index[bres.url] = bres
                        if bres.downloaded:
                            # Mark as already fetched so crawl/probe/secrets-crawl do not re-request it
                            self.registry.mark_requested(bres.url)
                        if bres.downloaded and bres.body:
                            with self._lock:
                                self._crawl_page_bodies.append((bres.url, bres.body))
                                if self.do_extract_secrets:
                                    self._pending_secret_urls.append((bres.url, bres.body))
                                if self.do_extract_secrets or self.vuln_params or self.param_mine or self.detect_js_versions:
                                    self._secret_provenance[bres.url] = {
                                        "target_url": self.url,
                                        "resource_url": bres.url,
                                        "original_source_path": "",
                                        "from_source_map": False,
                                    }
                            self._analyze_body_live(bres.url, bres.body)
                        elif self.detect_js_versions and bres.url:
                            self._analyze_body_live(bres.url, "")
                        if bres.status_code in self.codes or (bres.status_code == 0 and bres.downloaded):
                            sc_out = bres.status_code or 200
                            note_parts = ["BROWSER", bres.origin_source.upper()]
                            if bres.resource_type and bres.resource_type != "Other":
                                note_parts.append(bres.resource_type)
                            self._record_and_print_result(
                                ScanResult(
                                    url=bres.url,
                                    status=sc_out,
                                    size=bres.size_bytes,
                                    lines=bres.body.count("\n") + 1 if bres.body.strip() else 0,
                                    words=len(bres.body.split()) if bres.body.strip() else 0,
                                    method="CDP",
                                    note=" | ".join(note_parts),
                                    content_type=bres.mime_type.split(";", 1)[0].strip(),
                                    source_page=self.url,
                                    discovery_source=f"browser_{bres.origin_source}",
                                    tested=bres.downloaded,
                                ),
                                print_line=True,
                            )

                    # Feed recovered source-map original sources (sourcesContent & HTTP-recovered) live
                    if br_report.original_sources:
                        self._analyze_sourcemap_paths_live(self.url, br_report.original_sources)
                    for sres in br_report.recovered_sources:
                        self._browser_resource_index[sres.url] = sres
                        if sres.downloaded and sres.body:
                            with self._lock:
                                if self.do_extract_secrets:
                                    self._pending_secret_urls.append((sres.url, sres.body))
                                if self.vuln_params or self.param_mine or self.detect_js_versions:
                                    self._crawl_page_bodies.append((sres.url, sres.body))
                                if self.do_extract_secrets or self.vuln_params or self.param_mine or self.detect_js_versions:
                                    self._secret_provenance[sres.url] = {
                                        "target_url": self.url,
                                        "resource_url": sres.parent_map_url or sres.url,
                                        "original_source_path": sres.original_source_path,
                                        "from_source_map": True,
                                        "source_map_url": sres.parent_map_url,
                                    }
                            self._analyze_body_live(sres.url, sres.body)
                        if sres.origin_source == "source_map_http" and sres.downloaded:
                            self.registry.mark_requested(sres.url)
                            self._record_and_print_result(
                                ScanResult(
                                    url=sres.url,
                                    status=sres.status_code or 200,
                                    size=sres.size_bytes,
                                    lines=sres.body.count("\n") + 1 if sres.body.strip() else 0,
                                    words=len(sres.body.split()) if sres.body.strip() else 0,
                                    method="GET",
                                    note=f"SOURCE-MAP | orig:{sres.original_source_path}",
                                    source_page=sres.parent_map_url,
                                    discovery_source="source_map_http",
                                    tested=True,
                                ),
                                print_line=True,
                            )

                    # Verify, crawl (when enabled), and report unique API endpoints & files found in browser sources
                    _api_path_re = re.compile(
                        r'/(?:api|rest|graphql|gql|oauth|auth|admin|internal|v[1-9]\d*|webhooks?|swagger|openapi)(?:/|$)',
                        re.IGNORECASE,
                    )
                    ep_candidates: List[Tuple[str, str, str]] = []
                    seen_ep_keys: Set[str] = set()
                    for ep_u in br_report.discovered_endpoints:
                        if not same_origin(ep_u, self.url) or any(p in ep_u for p in self.dont_scan):
                            continue
                        ek = self.registry.endpoint_key(ep_u)
                        if ek in seen_ep_keys or ek in self._reported_output_keys:
                            continue
                        if self.registry.is_requested(ep_u):
                            continue
                        seen_ep_keys.add(ek)
                        src_ref = br_report.discovered_endpoint_sources.get(ep_u, self.url)
                        tag = "BROWSER-API" if _api_path_re.search(urlparse(ep_u).path or "") else "BROWSER-ENDPOINT"
                        self.registry.register_discovery(
                            ep_u,
                            source_page=src_ref,
                            discovery_source="browser_endpoint",
                        )
                        ep_candidates.append((ep_u, src_ref, tag))

                    if ep_candidates and not self._interrupt.is_aborted(br_cancel):
                        if self.crawl:
                            ep_tasks = [
                                CrawlTask(
                                    url=ep_u,
                                    depth=1,
                                    source_page=src_ref,
                                    discovery_source="browser_endpoint",
                                    note_tag=tag,
                                )
                                for ep_u, src_ref, tag in ep_candidates
                            ]
                            self._run_crawl_from_seeds(ep_tasks, cancel_event=br_cancel)
                        else:
                            def _check_browser_ep(item: Tuple[str, str, str]) -> None:
                                ep_u, src_ref, tag = item
                                if not self._interrupt.wait_until_resumed(br_cancel):
                                    return
                                if not self.registry.try_claim_request(ep_u):
                                    return
                                resp = self.http_client.request("GET", ep_u, allow_redirects=False, cancel_event=br_cancel)
                                if resp is None or resp.status_code not in self.codes:
                                    return
                                if self._should_filter(resp, request_url=ep_u):
                                    return
                                content_b = getattr(resp, "content", b"") or b""
                                bt = getattr(resp, "text", "") or ""
                                ct = (resp.headers.get("Content-Type", "") if hasattr(resp, "headers") else "").split(";", 1)[0].strip()
                                redir = resp.headers.get("Location", "") if resp.status_code in (301, 302, 303, 307, 308) else ""
                                if resp.status_code < 400 and bt:
                                    with self._lock:
                                        if self.do_extract_secrets:
                                            self._pending_secret_urls.append((ep_u, bt))
                                        self._crawl_page_bodies.append((ep_u, bt))
                                    self._analyze_body_live(ep_u, bt)
                                self._record_and_print_result(
                                    ScanResult(
                                        url=ep_u,
                                        status=resp.status_code,
                                        size=len(content_b),
                                        lines=bt.count("\n") + 1 if bt.strip() else 0,
                                        words=len(bt.split()) if bt.strip() else 0,
                                        redirect=redir,
                                        method="GET",
                                        note=tag,
                                        content_type=ct,
                                        source_page=src_ref,
                                        discovery_source="browser_endpoint",
                                        tested=True,
                                    ),
                                    print_line=True,
                                )

                            with ThreadPoolExecutor(max_workers=max(1, min(self.threads, 16))) as ep_ex:
                                list(ep_ex.map(_check_browser_ep, ep_candidates))

                    tqdm.write(
                        f"{cyn}  [BROWSER] {br_report.engine}: "
                        f"{br_report.resources_discovered} discovered, "
                        f"{br_report.resources_retrieved} retrieved, "
                        f"{br_report.js_sources} JS source(s), "
                        f"{br_report.source_maps_found} source map(s), "
                        f"{br_report.original_sources_found} original source(s), "
                        f"{len(br_report.discovered_endpoints)} endpoint(s)/file(s) extracted.{rst}"
                    )
                else:
                    tqdm.write(f"{yel}  [BROWSER] Status: {br_report.status} — continuing without browser results.{rst}")
            finally:
                self._interrupt.end_scope(br_cancel)
                br_cancel.set()

        # PHASE 2 — Probe
        if self.probe and not self._stop.is_set():
            probe_cancel = self._interrupt.begin_scope("phase", "Probe")
            try:
                probe_dirs = self._build_probe_dirs()
                probe_crawl_seeds: List[CrawlTask] = []
                probe_seed_lock = threading.Lock()

                def _on_probe_response(p_url: str, p_resp: Any, p_src: str) -> None:
                    p_bt = getattr(p_resp, "text", "") or ""
                    p_content = getattr(p_resp, "content", b"") or b""
                    if p_bt:
                        with self._lock:
                            self._crawl_page_bodies.append((p_url, p_bt))
                    if self.collect_backups and getattr(p_resp, "status_code", 0) < 400:
                        p_hash = hashlib.md5(p_content).hexdigest() if (getattr(p_resp, "status_code", 0) == 200 and p_content) else ""
                        self._check_backups(p_url, int(p_resp.status_code), p_src, source_body_hash=p_hash, cancel_event=probe_cancel)
                    if self.crawl:
                        with probe_seed_lock:
                            probe_crawl_seeds.append(
                                CrawlTask(
                                    url=p_url,
                                    depth=0,
                                    source_page=p_src,
                                    discovery_source="probe_seed",
                                    prefetched_resp=p_resp,
                                )
                            )

                prober = ProbeRunner(
                    base_url=self.url,
                    registry=self.registry,
                    response_filter=self.response_filter,
                    request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=probe_cancel, **kw),
                    on_result=lambda r, _log_s: self._record_and_print_result(r, print_line=True),
                    probe_paths=self.probe_paths,
                    allowed_codes=set(self.codes),
                    max_probe_dirs=self.max_probe_dirs,
                    threads=self.threads,
                    dont_scan=self.dont_scan,
                    do_extract_secrets=self.do_extract_secrets,
                    all_secrets=self.all_secrets,
                    on_body=self._analyze_body_live,
                    on_response=_on_probe_response,
                    no_color=self.no_color,
                    stop_event=self._stop,
                    cancel_event=probe_cancel,
                    pause_event=self._pause,
                    interrupt_poll=self._interrupt.poll,
                )
                source_pages = list(self._crawl_page_bodies)
                if not source_pages and self._initial_base_resp is not None:
                    source_pages = [(self.url, getattr(self._initial_base_resp, "text", "") or "")]
                prober.run(probe_dirs, source_pages=source_pages)
                if self.crawl and probe_crawl_seeds and not self._interrupt.is_aborted(probe_cancel):
                    tqdm.write(
                        f"{cyn}  [PROBE] Crawling links/assets inside {len(probe_crawl_seeds)} probe-discovered file(s)...{rst}"
                    )
                    self._run_crawl_from_seeds(probe_crawl_seeds, cancel_event=probe_cancel)
            finally:
                self._interrupt.end_scope(probe_cancel)
                probe_cancel.set()

        # PHASE 2b — List-dir (--list-dir explicit HEAD verification)
        if self.list_dir and not self._stop.is_set() and self.directory_listings:
            b_yel = "" if self.no_color else (Fore.YELLOW + Style.BRIGHT)
            s_rst = "" if self.no_color else Style.RESET_ALL
            tqdm.write(
                f"{b_yel}\n  [LIST-DIR] Enumerating {len(self.directory_listings)} open listing(s)...{s_rst}"
            )
            ld_cancel = self._interrupt.begin_scope("phase", "Directory Listing Enumeration")
            try:
                for listing_url in sorted(self.directory_listings):
                    self._interrupt.poll()
                    if self._interrupt.is_aborted(ld_cancel):
                        break
                    listing = self.directory_listings[listing_url]
                    enumerate_listing_entries(
                        listing,
                        lambda m, u: self.http_client.request(m, u, cancel_event=ld_cancel),
                        threads=self.threads,
                        no_color=self.no_color,
                        stop_event=self._stop,
                        cancel_event=ld_cancel,
                        pause_event=self._pause,
                        interrupt_poll=self._interrupt.poll,
                        on_result=lambda r, line: (
                            self.registry.mark_requested(r.url),
                            self._record_and_print_result(r, print_line=False),
                            tqdm.write(line),
                            self._log(line),
                        ),
                    )
            finally:
                self._interrupt.end_scope(ld_cancel)
                ld_cancel.set()

        # PHASE 2c — Parameter mining
        if self.param_mine and not self._stop.is_set():
            pm_cancel = self._interrupt.begin_scope("phase", "Parameter Mining")
            try:
                mine_targets = sorted(
                    {
                        r.url
                        for r in self.results
                        if 200 <= r.status < 300
                        and r.url.rsplit(".", 1)[-1].lower()
                        not in {"css", "js", "png", "jpg", "jpeg", "gif", "ico", "svg", "woff", "woff2", "ttf", "map"}
                    }
                )
                if self.url not in mine_targets:
                    mine_targets = [self.url] + mine_targets
                pm_bodies: List[Tuple[str, str]] = []
                with self._lock:
                    pm_bodies.extend(self._pending_secret_urls)
                    pm_bodies.extend(self._crawl_page_bodies)
                mine_params(
                    urls=mine_targets,
                    results=self.results,
                    discovered_words=self.discovered_words,
                    request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=pm_cancel, **kw),
                    no_progress=self.no_progress,
                    no_color=self.no_color,
                    stop_event=self._stop,
                    cancel_event=pm_cancel,
                    pause_event=self._pause,
                    interrupt_poll=self._interrupt.poll,
                    set_pbar=self._interrupt.set_pbar,
                    target_url=self.url,
                    page_bodies=pm_bodies,
                    secret_provenance=self._secret_provenance,
                    on_result=lambda r, line: (self._record_and_print_result(r, print_line=False), self._log(line)),
                )
            finally:
                self._interrupt.end_scope(pm_cancel)
                pm_cancel.set()

        # PHASE 3 — 403 Bypass
        if self.bypass_403 and not self._stop.is_set() and self._pending_bypass:
            tqdm.write(f"{yel}\n  [403 BYPASS] Running on {len(self._pending_bypass)} forbidden URLs...{rst}")
            bp_cancel = self._interrupt.begin_scope("phase", "403 Bypass")
            try:
                for base, path in self._pending_bypass:
                    self._interrupt.poll()
                    if self._interrupt.is_aborted(bp_cancel):
                        break
                    run_bypass_for_target(
                        base=base,
                        path=path,
                        request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=bp_cancel, **kw),
                        should_filter_fn=self._should_filter,
                        threads=self.threads,
                        verbose=self.verbose,
                        no_color=self.no_color,
                        stop_event=self._stop,
                        cancel_event=bp_cancel,
                        pause_event=self._pause,
                        interrupt_poll=self._interrupt.poll,
                        on_result=lambda r, log_s: (self._record_and_print_result(r, print_line=False), self._log(log_s)),
                    )
            finally:
                self._interrupt.end_scope(bp_cancel)
                bp_cancel.set()
        self._pending_bypass.clear()

        # PHASE 4 — Secret extraction
        if self.do_extract_secrets and not self._stop.is_set():
            sec_cancel = self._interrupt.begin_scope("phase", "Secret Extraction")
            try:
                def _mark_analyzed(src_url: str) -> None:
                    br_res = self._browser_resource_index.get(src_url)
                    if br_res is not None:
                        br_res.analyzed = True

                with self._lock:
                    pending_remaining = [
                        (u, b)
                        for u, b in self._pending_secret_urls
                        if (u, len(b)) not in self._live_analyzed_keys
                    ]
                run_secrets_pass(
                    pending_secret_urls=pending_remaining,
                    all_secrets=self.all_secrets,
                    no_color=self.no_color,
                    stop_event=self._stop,
                    cancel_event=sec_cancel,
                    interrupt_poll=self._interrupt.poll,
                    on_log=self._log,
                    secret_provenance=self._secret_provenance,
                    on_analyzed=_mark_analyzed,
                    target_url=self.url,
                )
                if not self._interrupt.is_aborted(sec_cancel):
                    cached_bodies: Dict[str, str] = {}
                    with self._lock:
                        for b_url, b_txt in self._pending_secret_urls:
                            if b_txt:
                                cached_bodies[b_url] = b_txt
                        for b_url, b_txt in self._crawl_page_bodies:
                            if b_txt and b_url not in cached_bodies:
                                cached_bodies[b_url] = b_txt
                    run_secrets_crawl(
                        results=self.results,
                        all_secrets=self.all_secrets,
                        request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=sec_cancel, **kw),
                        threads=self.threads,
                        no_color=self.no_color,
                        stop_event=self._stop,
                        cached_bodies=cached_bodies,
                        registry=self.registry,
                        same_origin_only=True,
                        cancel_event=sec_cancel,
                        pause_event=self._pause,
                        interrupt_poll=self._interrupt.poll,
                    )
            finally:
                self._interrupt.end_scope(sec_cancel)
                sec_cancel.set()

        # PHASE 4b — Finalize passive vulnerable-parameter audit (merge URL query & active param_mine hits + any unanalyzed body)
        if self.vuln_params and not self._stop.is_set():
            vp_bodies: List[Tuple[str, str]] = []
            with self._lock:
                for u, b in self._pending_secret_urls + self._crawl_page_bodies:
                    if b and (u, len(b)) not in self._live_analyzed_keys:
                        vp_bodies.append((u, b))
            extra_vp = audit_vulnerable_parameters(
                target_url=self.url,
                results=self.results,
                page_bodies=vp_bodies,
                secret_provenance=self._secret_provenance,
            )
            for vp in extra_vp:
                self._merge_vuln_param(vp)
            conf_rank = {"low": 1, "medium": 2, "high": 3}
            self.vuln_params_findings.sort(
                key=lambda item: (
                    -conf_rank.get(str(item.get("confidence")), 0),
                    str(item.get("endpoint") or ""),
                    str(item.get("method") or ""),
                    str(item.get("parameter") or "").lower(),
                )
            )

        # PHASE 5 — Wayback Machine
        if (self.wayback or self.wayback_all) and not self._stop.is_set():
            wb_cancel = self._interrupt.begin_scope("phase", "Wayback Machine")
            try:
                run_wayback(
                    target_url=self.url,
                    session=session,
                    results=self.results,
                    all_secrets=self.all_secrets,
                    request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=wb_cancel, **kw),
                    should_filter_fn=self._should_filter,
                    wayback_all=self.wayback_all,
                    wayback_output=self.wayback_output,
                    wayback_filter_status=self.wayback_filter_status,
                    do_extract_secrets=self.do_extract_secrets,
                    threads=self.threads,
                    no_progress=self.no_progress,
                    no_color=self.no_color,
                    debug=self.debug,
                    stop_event=self._stop,
                    cancel_event=wb_cancel,
                    pause_event=self._pause,
                    interrupt_poll=self._interrupt.poll,
                    set_pbar=self._interrupt.set_pbar,
                    on_result=lambda r2: self._record_and_print_result(r2, print_line=False),
                    on_bypass_target=lambda base, p: run_bypass_for_target(
                        base=base,
                        path=p,
                        request_fn=lambda m, u, **kw: self.http_client.request(m, u, cancel_event=wb_cancel, **kw),
                        should_filter_fn=self._should_filter,
                        threads=self.threads,
                        verbose=self.verbose,
                        no_color=self.no_color,
                        stop_event=self._stop,
                        cancel_event=wb_cancel,
                        pause_event=self._pause,
                        interrupt_poll=self._interrupt.poll,
                        on_result=lambda r, log_s: (self._record_and_print_result(r, print_line=False), self._log(log_s)),
                    ),
                )
            finally:
                self._interrupt.end_scope(wb_cancel)
                wb_cancel.set()

        if self.save_state_file:
            self._save_checkpoint(self.save_state_file)

        self._print_summary()
        return self.results

    def _log(self, text: str) -> None:
        if self.logfile and text:
            with self._lock:
                with open(self.logfile, "a", encoding="utf-8") as f:
                    f.write(text + "\n")

    def _divider(self, char: str = "═", width: Optional[int] = None) -> None:
        tqdm.write(divider(char=char, width=width, color=Fore.CYAN, no_color=self.no_color))

    def _print_header(self) -> None:
        self._divider()
        nc = self.no_color

        def col(s: str, clr: str) -> str:
            return s if nc else (clr + s + Fore.RESET)

        def bold(s: str) -> str:
            return s if nc else (Style.BRIGHT + s + Style.RESET_ALL)

        info: List[Tuple[str, str]] = [
            ("Target URL", self.url),
            ("Wordlist", "(skipped — crawl+secrets only)" if self.crawl_secrets_only else str(self.wordfile)),
            ("Threads", str(self.threads)),
            ("Extensions", ",".join(e.lstrip(".") for e in self.exts if e) or "(none)"),
            ("Status Codes", format_status_codes(self.codes)),
            ("Blacklist", ",".join(map(str, self.blacklist_codes))),
            ("Method", self.methods),
            ("User-Agent", (self.user_agent[:55] + "...") if len(self.user_agent) > 55 else self.user_agent),
            ("Timeout", f"{self.timeout}s"),
            ("Follow Redir", "YES" if self.follow_redirect else "no"),
            (
                "Recursion",
                "OFF (crawl+secrets only)"
                if self.crawl_secrets_only
                else f"SMART (depth={self.depth})"
                if (not self.no_recursion and self.smart_recurse)
                else f"FULL (depth={self.depth})"
                if not self.no_recursion
                else "OFF",
            ),
            ("Crawl", "ON" if self.crawl else "OFF"),
            ("Sourcemaps", "ON" if ((self.crawl or self.browser) and self.enable_sourcemaps) else "OFF"),
            ("Browser", f"ON (settle={self.browser_settle_time:.1f}s)" if self.browser else "OFF"),
            ("403 Bypass", "ON" if self.bypass_403 else "OFF"),
            ("Wayback", "ON" if (self.wayback or self.wayback_only) else "OFF"),
            ("Probe", "ON" if self.probe else "OFF"),
            ("Secrets", "ON" if self.do_extract_secrets else "OFF"),
            ("Vuln Params", "ON (passive, live)" if self.vuln_params else "OFF"),
            ("JS Versions", "ON (live)" if self.detect_js_versions else "OFF"),
            ("Param Miner", "ON" if self.param_mine else "OFF"),
        ]
        if self.crawl_secrets_only:
            info.insert(1, ("Mode", "CRAWL + SECRETS ONLY"))
        if self.crawl_paths:
            info.append(("Crawl Paths", ", ".join(self.crawl_paths)))
        if self.probe_paths:
            info.append(("Probe Paths", ", ".join(self.probe_paths)))
        if self.case_sensitive_paths:
            info.append(("Path Case", "CASE-SENSITIVE"))

        for k, v in info:
            tqdm.write(f"  {col(k.ljust(16), Fore.CYAN)}  {bold(v)}")

        if not self.crawl_secrets_only:
            total_reqs = len(self.wordlist) * len(self.exts)
            assumed_rps = max(self.threads * 0.8, 1)
            eta_secs = total_reqs / assumed_rps
            eta_str = (
                f"~{eta_secs:.0f}s"
                if eta_secs < 60
                else f"~{eta_secs/60:.1f}m"
                if eta_secs < 3600
                else f"~{eta_secs/3600:.1f}h"
            )
            tqdm.write(f"  {col('ETA', Fore.CYAN).ljust(16 if nc else 24)}  {total_reqs} requests  {col(eta_str, Fore.YELLOW)}")
        self._divider()

    def _print_summary(self) -> None:
        elapsed = max(0.0, time.perf_counter() - self.start_time) if self.start_time else 0.0
        self._divider()
        by_status: Dict[int, List[ScanResult]] = defaultdict(list)
        for r in self.results:
            by_status[r.status].append(r)

        cyn_b = "" if self.no_color else (Fore.CYAN + Style.BRIGHT)
        rst = "" if self.no_color else Fore.RESET
        rst_all = "" if self.no_color else Style.RESET_ALL
        tqdm.write(f"{cyn_b}\n  ╔══ SUMMARY ══╗{rst_all}")
        for status in sorted(by_status):
            urls = by_status[status]
            label = "INDEX" if status == 0 else colorize_status(status, no_color=self.no_color)
            tqdm.write(f"  ║  {label} : {len(urls)} result(s)")
            if self.verbose >= 1:
                for r in urls:
                    tqdm.write(f"  ║    {r.url}")
        tqdm.write(f"  ╚{'═'*13}╝")

        if self.browser_report is not None:
            br = self.browser_report
            cyn_h = "" if self.no_color else (Fore.CYAN + Style.BRIGHT)
            tqdm.write(f"{cyn_h}\n  [Browser Discovery]{rst_all}")
            tqdm.write(f"  Browser Engine          : {br.engine} ({br.status})")
            tqdm.write(f"  Resources Discovered    : {br.resources_discovered}")
            tqdm.write(f"  Resources Retrieved     : {br.resources_retrieved}")
            tqdm.write(f"  JavaScript Sources      : {br.js_sources}")
            tqdm.write(f"  Source Maps Found       : {br.source_maps_found}")
            tqdm.write(f"  Source Maps Parsed      : {br.source_maps_parsed}")
            tqdm.write(f"  Original Sources Found  : {br.original_sources_found}")
            tqdm.write(f"  Endpoints Extracted     : {len(br.discovered_endpoints)}")
            tqdm.write(f"  Resources Analyzed      : {br.resources_analyzed}")

        sec_counts = summarize_secrets(self.all_secrets)
        if self.do_extract_secrets and (sec_counts["total"] > 0 or self.browser_report is not None):
            cyn_h = "" if self.no_color else (Fore.CYAN + Style.BRIGHT)
            tqdm.write(f"{cyn_h}\n  [Secrets Detection]{rst_all}")
            tqdm.write(f"  API Keys                : {sec_counts['api_keys']}")
            tqdm.write(f"  Hardcoded Usernames     : {sec_counts['usernames']}")
            tqdm.write(f"  Potential Passwords     : {sec_counts['passwords']}")
            tqdm.write(f"  AES Key/IV Findings     : {sec_counts['aes_findings']}")
            tqdm.write(f"  Firebase Configurations : {sec_counts['firebase_configs']}")
            tqdm.write(f"  Base64 Findings         : {sec_counts['base64_findings']}")

        if self.all_secrets:
            uniq_secrets = deduplicate_secrets(self.all_secrets)
            self.all_secrets = uniq_secrets
            red_b = "" if self.no_color else (Fore.RED + Style.BRIGHT)
            red = "" if self.no_color else Fore.RED
            yel = "" if self.no_color else Fore.YELLOW
            rst = "" if self.no_color else Fore.RESET
            tqdm.write(f"{red_b}\n  ⚡ {len(uniq_secrets)} SECRET FINDING(S) REPORTED (deduped by file+line+value):{rst_all}")
            for s in uniq_secrets:
                cls = str(s.get("classification") or "")
                conf = str(s.get("confidence") or "")
                method = str(s.get("detection_method") or "")
                preview = str(s.get("redacted_value") or redact_secret(str(s.get("value") or ""), cls))
                src_file = str(s.get("source_file") or s.get("url") or "")
                line_no = s.get("line", 1)
                tags = ", ".join(t for t in (conf, cls, method) if t)
                sm_tag = " [from source map]" if s.get("from_source_map") else ""
                tqdm.write(f"{red}    [{s['type']}] ({tags}) {preview[:120]}{sm_tag}{rst}")
                tqdm.write(f"{yel}      → {src_file}:{line_no}  ({s.get('url', '')}){rst}")
                if s.get("decoded_preview"):
                    tqdm.write(f"{yel}      ↳ decoded match: {s['decoded_preview'][:100]}{rst}")
                if s.get("crypto_context"):
                    cc = s["crypto_context"]
                    cc_str = " ".join(f"{k}={v}" for k, v in cc.items() if k != "context_id")
                    tqdm.write(f"{yel}      ↳ crypto: {cc_str[:140]}{rst}")
        if self.source_map_sources and self.browser_report is None:
            cyn = "" if self.no_color else Fore.CYAN
            tqdm.write(f"{cyn}  [SOURCE-MAPS] Discovered {len(self.source_map_sources)} original source path(s) from .map files{rst}")

        vp_summary = summarize_vuln_params(self.vuln_params_findings)
        if self.vuln_params:
            cyn_h = "" if self.no_color else (Fore.CYAN + Style.BRIGHT)
            yel = "" if self.no_color else Fore.YELLOW
            mag = "" if self.no_color else Fore.MAGENTA
            rst = "" if self.no_color else Fore.RESET
            tqdm.write(f"{cyn_h}\n  [Potential Vulnerable Parameters] (passive heuristic — not confirmed vulns){rst_all}")
            tqdm.write(f"  Total Candidates        : {vp_summary['total']}")
            for cat in VULN_PARAM_CATEGORIES:
                cnt = vp_summary["by_category"].get(cat, 0)
                if cnt > 0:
                    tqdm.write(f"  {cat:<24}: {cnt}")
            if vp_summary["by_method"]:
                methods_str = ", ".join(f"{m}={c}" for m, c in vp_summary["by_method"].items())
                tqdm.write(f"  HTTP Methods            : {methods_str}")
            for vp in self.vuln_params_findings:
                cats_str = ", ".join(vp["categories"])
                srcs_str = ", ".join(vp["sources"])
                sm_tag = " [from source map]" if vp.get("from_source_map") else ""
                tqdm.write(
                    f"{mag}    [{cats_str}] ({vp['confidence']}) {vp['method']} {vp['endpoint']}  param={vp['parameter']}{sm_tag}{rst}"
                )
                tqdm.write(f"{yel}      → {vp['source_file']}:{vp['line']}  ({srcs_str}){rst}")

        js_ver_summary = summarize_js_versions(self.js_versions)
        if self.detect_js_versions and self.js_versions:
            cyn_h = "" if self.no_color else (Fore.CYAN + Style.BRIGHT)
            blu = "" if self.no_color else Fore.CYAN
            yel = "" if self.no_color else Fore.YELLOW
            tqdm.write(f"{cyn_h}\n  [JS Library Versions]{rst_all}")
            tqdm.write(f"  Unique Library Versions : {js_ver_summary['unique_library_versions']}  ({js_ver_summary['total_occurrences']} file occurrence(s))")
            for jv in sorted(self.js_versions, key=lambda x: (str(x["library"]).lower(), str(x["version"]), str(x["source_file"]).lower())):
                sm_tag = " [from source map]" if jv.get("from_source_map") else ""
                tqdm.write(f"{blu}    {jv['library']} {jv['version']}  → {jv['source_file']}:{jv['line']}  ({jv['detection_method']}){sm_tag}{rst}")

        tqdm.write(f"\n  Total: {len(self.results)} results  |  Time: {elapsed:.2f}s")
        yel = "" if self.no_color else Fore.YELLOW
        grn = "" if self.no_color else Fore.GREEN
        rst = "" if self.no_color else Fore.RESET
        if self._throttled:
            tqdm.write(f"{yel}  [THROTTLE] Thread count was reduced (ended at {self._current_threads}/{self.threads}){rst}")
        if self._timeout_count > 0:
            tqdm.write(f"{yel}  [!] {self._timeout_count} timeouts. Try --timeout {self.timeout*2} or --rate-limit 50{rst}")
        self._divider()

        if self.output_json and not self.logfile:
            tqdm.write(f"{yel}  [WARN] --json requires -o/--output; no JSON file written.{rst}")
        elif self.logfile and self.output_json:
            json_path = re.sub(r"\.txt$", ".json", self.logfile) if self.logfile.endswith(".txt") else self.logfile + ".json"
            data = {
                "meta": {
                    "url": self.url,
                    "elapsed": elapsed,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "version": VERSION,
                },
                "results": [r.to_dict() for r in self.results],
                "secrets": self.all_secrets,
                "secrets_summary": sec_counts,
                "vuln_params": self.vuln_params_findings,
                "vuln_params_summary": vp_summary,
                "js_versions": self.js_versions,
                "js_versions_summary": js_ver_summary,
                "browser_discovery": (
                    {
                        "engine": self.browser_report.engine,
                        "status": self.browser_report.status,
                        "error": self.browser_report.error,
                        "resources_discovered": self.browser_report.resources_discovered,
                        "resources_retrieved": self.browser_report.resources_retrieved,
                        "js_sources": self.browser_report.js_sources,
                        "source_maps_found": self.browser_report.source_maps_found,
                        "source_maps_parsed": self.browser_report.source_maps_parsed,
                        "original_sources_found": self.browser_report.original_sources_found,
                        "original_sources": self.browser_report.original_sources,
                        "endpoints_extracted": len(self.browser_report.discovered_endpoints),
                        "discovered_endpoints": self.browser_report.discovered_endpoints,
                        "resources_analyzed": self.browser_report.resources_analyzed,
                        "cdp_scripts_enumerated": self.browser_report.cdp_scripts_enumerated,
                        "cdp_scripts_retrieved": self.browser_report.cdp_scripts_retrieved,
                        "worker_targets_count": self.browser_report.worker_targets_count,
                        "frames_count": self.browser_report.frames_count,
                    }
                    if self.browser_report is not None
                    else None
                ),
            }
            Path(json_path).write_text(json.dumps(data, indent=2), encoding="utf-8")
            tqdm.write(f"{grn}  [JSON] Saved → {json_path}{rst}")

        if self.output_jsonl:
            write_jsonl_results(self.output_jsonl, self.results)
            tqdm.write(f"{grn}  [JSONL] Saved → {self.output_jsonl}{rst}")

        if self.output_csv:
            write_csv_results(self.output_csv, self.results)
            tqdm.write(f"{grn}  [CSV] Saved → {self.output_csv}{rst}")
