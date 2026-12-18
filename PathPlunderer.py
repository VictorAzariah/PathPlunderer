#!/usr/bin/env python3
"""PathPlunderer v4.3.1 — Backwards-compatible CLI launcher and package facade.

Web Directory & File Brute Forcer + Recursive Crawler + Probe + 403 Bypass +
Secret Extractor + Param Miner + Wayback + Subdomain / VHost / Fuzz / Cloud / Xmlrpc
by VICTOR AZARIAH
"""

from __future__ import annotations

from pathplunderer.cli import MODES, main
from pathplunderer.constants import (
    ALL_METHODS,
    BACKUP_EXTS,
    BYPASS_HEADERS,
    CRAWL_JUNK_EXTS,
    CRAWL_PARSE_EXTS,
    CRAWL_SENSITIVE_EXTS,
    CRAWLABLE_CONTENT_TYPES,
    DEFAULT_BLACKLIST,
    DEFAULT_DEPTH,
    DEFAULT_RATE_LIMIT,
    DEFAULT_RESP_LIMIT,
    DEFAULT_RETRY,
    DEFAULT_STATUS_CODES,
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
    SECRET_PATTERNS,
    SENSITIVE_KEYWORDS,
    SENSITIVE_PATH_COMPONENTS,
    SMART_SKIP_DIRS,
    USER_AGENT_LIST,
)
from pathplunderer.core.rate_limiter import RateLimiter
from pathplunderer.core.response_analyzer import (
    extract_secrets,
    lister,
    looks_sensitive,
    page_hash,
    similarity_ratio,
)
from pathplunderer.modes.cloud import CloudScanner
from pathplunderer.modes.dir.endpoint_discovery import extract_links, generate_bypass_paths
from pathplunderer.modes.dir.scanner import PathPlunderer
from pathplunderer.modes.fuzz import FuzzScanner
from pathplunderer.modes.subdomain import HAS_DNSPY, SubdomainScanner
from pathplunderer.modes.vhost import VhostScanner
from pathplunderer.modes.xmlrpc import XmlRpcScanner
from pathplunderer.output import ScanResult, banner_line, c, colorize_status, pretty_banner
from pathplunderer.version import AUTHOR, VERSION, _do_self_update

__all__ = [
    "VERSION",
    "AUTHOR",
    "MODES",
    "PathPlunderer",
    "SubdomainScanner",
    "VhostScanner",
    "FuzzScanner",
    "CloudScanner",
    "XmlRpcScanner",
    "ScanResult",
    "RateLimiter",
    "extract_links",
    "extract_secrets",
    "generate_bypass_paths",
    "lister",
    "looks_sensitive",
    "page_hash",
    "similarity_ratio",
    "pretty_banner",
    "colorize_status",
    "banner_line",
    "c",
    "HAS_DNSPY",
    "_do_self_update",
    "main",
]

if __name__ == "__main__":
    main()
