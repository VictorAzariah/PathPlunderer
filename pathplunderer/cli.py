"""Command-line argument parsers and main entrypoint for PathPlunderer."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .config import normalize_cli_path
from .constants import (
    DEFAULT_BLACKLIST,
    DEFAULT_BROWSER_NAV_TIMEOUT,
    DEFAULT_BROWSER_SETTLE_TIME,
    DEFAULT_DEPTH,
    DEFAULT_MAX_BROWSER_RESOURCES,
    DEFAULT_MAX_CRAWL_PAGES,
    DEFAULT_MAX_CRAWL_REQUESTS,
    DEFAULT_MAX_SITEMAP_DEPTH,
    DEFAULT_RESP_LIMIT,
    DEFAULT_RETRY,
    DEFAULT_STATUS_CODES,
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
)
from .core.http_client import detect_scheme
from .core.response_analyzer import lister
from .core.validators import (
    validate_non_negative_float,
    validate_non_negative_int,
    validate_positive_int,
    validate_regex,
    validate_tls_cert_pair,
)
from .exceptions import ConfigError, DependencyError
from .modes.cloud import CloudScanner
from .modes.dir.scanner import PathPlunderer
from .modes.fuzz import FuzzScanner
from .modes.subdomain import HAS_DNSPY, SubdomainScanner
from .modes.vhost import VhostScanner
from .modes.xmlrpc import XmlRpcScanner
from .output import Fore, PPHelpFormatter, Style, divider, mode_header, pretty_banner, tqdm
from .version import VERSION, _do_self_update
from .wordlist_picker import choose_wordlist_interactive, print_bundled_wordlists


def _build_dir_parser() -> argparse.ArgumentParser:
    desc = mode_header(
        "dir",
        Fore.GREEN,
        "Web directory & file brute-force, recursive crawling, probing, 403 bypass, Wayback, secret extraction",
    )
    usage = (
        f"  {Fore.YELLOW}Usage:{Style.RESET_ALL}   PathPlunderer.py -m dir -u <URL> [-w <WORDLIST>] [options]\n"
        f"  {Fore.WHITE + Style.DIM}Short:   python PathPlunderer.py -m dir -u https://example.com{Style.RESET_ALL}\n"
        f"  {Fore.WHITE + Style.DIM}Crawl:   python PathPlunderer.py -m dir -u https://example.com/app/ \\\n"
        f"             --crawl-path /secure --crawl-path /portal{Style.RESET_ALL}\n"
        f"  {Fore.WHITE + Style.DIM}Probe:   python PathPlunderer.py -m dir -u https://example.com \\\n"
        f"             --probe-path /admin --probe-path /internal{Style.RESET_ALL}\n"
        f"  {Fore.WHITE + Style.DIM}Both:    python PathPlunderer.py -m dir -u https://example.com/app/ \\\n"
        f"             --crawl-path /secure --probe-path /admin --case-sensitive-paths{Style.RESET_ALL}\n"
        f"  {Fore.WHITE + Style.DIM}Context: Crawl and probe always keep the original source-page URL context by default;\n"
        f"           --crawl-path and --probe-path independently check extra path prefixes too.{Style.RESET_ALL}\n"
        f"  {Fore.WHITE + Style.DIM}Ctrl+C:  Press Ctrl+C during dir busting to choose [s]kip dir, [q]uit completely, or [c]ontinue.{Style.RESET_ALL}\n"
    )

    p = argparse.ArgumentParser(
        prog="PathPlunderer.py -m dir",
        description=desc + usage,
        formatter_class=PPHelpFormatter,
        add_help=False,
    )

    g = p.add_argument_group("Target")
    g.add_argument("-u", "--url", metavar="URL", help="Target URL (http/https, auto-detected if omitted)")
    g.add_argument("--url-file", metavar="FILE", dest="url_file", help="File of URLs, one per line (Windows-friendly)")

    g = p.add_argument_group("Wordlist")
    g.add_argument("-w", "--wordlist", metavar="FILE", dest="wordfile", default=None, help="Wordlist path  (- = STDIN, ? = interactive chooser; default: common.txt)")
    g.add_argument("--cw", "--choose-wordlist", nargs="?", const="__interactive__", default=None, metavar="PRESET", dest="choose_wordlist", help="Interactive wordlist selector, or '--cw quick' for deduplicated RAFT-medium wordlists (excludes small.txt)")
    g.add_argument("--list-wordlists", "--wordlists", action="store_true", dest="list_wordlists", default=False, help="List all bundled wordlists and exit")
    g.add_argument("--wo", "--wordlist-offset", metavar="N", dest="wordlist_offset", type=int, default=0, help="Skip first N words  (resume)")
    g.add_argument("-p", "--pattern", metavar="FILE", dest="pattern_file", help="Pattern file for {PATTERN} substitution")
    g.add_argument("-x", "--extensions", metavar="php,html", dest="exts", type=lister, help="File extensions to append to each word")
    g.add_argument("-X", "--ext-file", metavar="FILE", dest="exts_file", help="File with one extension per line")
    g.add_argument("-f", "--add-slash", action="store_true", dest="add_slash", default=False, help="Append / to every request")

    g = p.add_argument_group("Authentication")
    g.add_argument("-U", "--username", metavar="USER", dest="user", help="HTTP Basic Auth username")
    g.add_argument("-P", "--password", metavar="PASS", dest="password", help="HTTP Basic Auth password")

    g = p.add_argument_group("Request")
    g.add_argument("-m2", "--method", metavar="METHOD", dest="methods", default="GET", help="HTTP method  (default: GET)")
    g.add_argument("-H", "--headers", metavar="H:V,...", dest="headers", default="", help="Custom headers  e.g. 'X-Token:abc,Accept:*/*'")
    g.add_argument("--nch", action="store_true", dest="no_canonicalize_headers", default=False, help="Send headers with exact casing (no title-case)")
    g.add_argument("-c", "--cookies", metavar="K=V,...", dest="cookies", default="", help="Cookies  e.g. 'session=abc,csrf=xyz'")
    g.add_argument("-d", "--data", metavar="DATA", dest="data", default="", help="Raw request body")
    g.add_argument("--data-json", metavar="JSON", dest="data_json", default="", help="JSON POST body  (auto-sets Content-Type + switches to POST)")
    g.add_argument("--data-urlencoded", metavar="DATA", dest="data_urlencoded", default="", help="URL-encoded POST body")
    g.add_argument("-Q", "--query", metavar="K=V,...", dest="query_params", default="", help="Query params appended to every URL")
    g.add_argument("-a", "--useragent", metavar="UA", dest="user_agent", help="Custom User-Agent string")
    g.add_argument("--rua", "--random-agent", action="store_true", dest="random_agent", default=False, help="Pick a random User-Agent each session")
    g.add_argument("-r", "--follow-redirect", action="store_true", dest="follow_redirect", default=False, help="Follow HTTP redirects")

    g = p.add_argument_group("TLS & Proxy")
    g.add_argument("-k", "--insecure", action="store_true", dest="insecure", default=False, help="Skip TLS certificate verification")
    g.add_argument("--proxy", metavar="URL", dest="proxy_url", default="", help="Upstream proxy  http(s)://host:port  or  socks5://host:port")
    g.add_argument("--burp", action="store_true", dest="burp", default=False, help="Shortcut: proxy 127.0.0.1:8080 + insecure (Burp Suite)")
    g.add_argument("--replay-proxy", metavar="URL", dest="replay_proxy", default="", help="Replay found results through this proxy")
    g.add_argument("--client-cert", metavar="PEM", dest="client_cert", help="mTLS client certificate (PEM file)")
    g.add_argument("--client-key", metavar="PEM", dest="client_key", help="mTLS client private key (PEM file)")

    g = p.add_argument_group("Timing & Reliability")
    g.add_argument("-t", "--threads", metavar="N", dest="threads", type=int, default=DEFAULT_THREADS, help=f"Concurrent threads  (default: {DEFAULT_THREADS})")
    g.add_argument("--timeout", metavar="SEC", dest="timeout", type=int, default=DEFAULT_TIMEOUT, help=f"Per-request timeout  (default: {DEFAULT_TIMEOUT}s)")
    g.add_argument("--delay", metavar="SEC", dest="delay", type=float, default=0.0, help="Per-thread sleep between requests  e.g. 0.5")
    g.add_argument("--rate-limit", metavar="N/s", dest="rate_limit", type=float, default=0, help="Global max requests/sec across all threads  (0 = unlimited)")
    g.add_argument("--retry", action="store_true", dest="retry", default=False, help="Retry timed-out requests")
    g.add_argument("--ra", "--retry-attempts", metavar="N", dest="retry_attempts", type=int, default=DEFAULT_RETRY, help=f"Number of retries  (default: {DEFAULT_RETRY})")
    g.add_argument("--auto-throttle", action="store_true", dest="auto_throttle", default=False, help="Auto-halve threads when sustained error rate exceeds 80 percent")

    g = p.add_argument_group("Status Codes")
    g.add_argument("-s", "--status-codes", metavar="CODES", dest="codes", type=lister, default=DEFAULT_STATUS_CODES, help="Allow-list codes  (default: 200-399,401,403,500-599)")
    g.add_argument("-b", "--status-blacklist", metavar="CODES", dest="blacklist_codes", type=lister, default=DEFAULT_BLACKLIST, help="Deny-list codes   (default: 404)")

    g = p.add_argument_group("Scan Control & Crawl Contexts")
    g.add_argument("--recurse", action="store_true", dest="full_recurse", default=False, help="Full recursion into ALL discovered directories including static ones")
    g.add_argument("--no-recurse", action="store_true", dest="no_recurse", default=False, help="Disable all recursion including smart-recurse (completely flat scan)")
    g.add_argument("--depth", metavar="N", dest="depth", type=int, default=DEFAULT_DEPTH, help=f"Max recursion and crawl depth  (default: {DEFAULT_DEPTH})")
    g.add_argument("--case-sensitive-paths", action="store_true", dest="case_sensitive_paths", default=False, help="Treat paths with different letter casing as distinct")
    g.add_argument("--debug-recursion", action="store_true", dest="debug_recursion", default=False, help="Show detailed recursion selection, skip, and discovery-source logs")
    g.add_argument("--force", action="store_true", dest="force", default=False, help="Scan even when wildcard response detected")
    g.add_argument("--no-redirect", action="store_true", dest="no_redirect", default=False, help="Use the provided URL as-is — ignore any redirect the server returns during calibration")
    g.add_argument("--no-crawl", action="store_false", dest="crawl", default=True, help="Disable auto-crawl of discovered pages  (crawl is ON by default)")
    g.add_argument("--no-sourcemaps", action="store_false", dest="enable_sourcemaps", default=True, help="Disable source-map (.map / sourceMappingURL) discovery and inspection  (ON by default)")
    g.add_argument("--no-browser", action="store_false", dest="browser", default=True, help="Disable automatic headless Chromium/CDP browser Sources discovery  (ON by default)")
    g.add_argument("--browser-assets", action="store_true", dest="browser", help="Compatibility alias (browser Sources discovery is ON by default; use --no-browser to disable)")
    g.add_argument("--browser-settle", metavar="SEC", dest="browser_settle_time", type=float, default=DEFAULT_BROWSER_SETTLE_TIME, help=f"Settling wait after page load for dynamic chunks  (default: {DEFAULT_BROWSER_SETTLE_TIME}s)")
    g.add_argument("--browser-timeout", metavar="SEC", dest="browser_timeout", type=float, default=DEFAULT_BROWSER_NAV_TIMEOUT, help=f"Headless browser launch/navigation timeout  (default: {int(DEFAULT_BROWSER_NAV_TIMEOUT)}s)")
    g.add_argument("--max-browser-resources", metavar="N", dest="max_browser_resources", type=int, default=DEFAULT_MAX_BROWSER_RESOURCES, help=f"Max browser-collected resources per scan  (default: {DEFAULT_MAX_BROWSER_RESOURCES})")
    g.add_argument("--max-sitemap-depth", metavar="N", dest="max_sitemap_depth", type=int, default=DEFAULT_MAX_SITEMAP_DEPTH, help=f"Max recursive sitemap-index depth  (default: {DEFAULT_MAX_SITEMAP_DEPTH})")
    g.add_argument("--crawl-path", metavar="PATH", dest="crawl_paths", action="append", default=[], help="Additional path context for endpoints discovered through crawling. Can be specified multiple times (preserves original source-page context).")
    g.add_argument("--max-crawl-pages", metavar="N", dest="max_crawl_pages", type=int, default=DEFAULT_MAX_CRAWL_PAGES, help=f"Max pages processed per crawl phase  (default: {DEFAULT_MAX_CRAWL_PAGES})")
    g.add_argument("--max-crawl-requests", metavar="N", dest="max_crawl_requests", type=int, default=DEFAULT_MAX_CRAWL_REQUESTS, help=f"Max HTTP requests per crawl phase  (default: {DEFAULT_MAX_CRAWL_REQUESTS})")
    g.add_argument("--dont-scan", metavar="PAT", dest="dont_scan", nargs="*", default=[], help="URL substrings to never request")
    g.add_argument("--resp-limit", metavar="BYTES", dest="response_size_limit", type=int, default=DEFAULT_RESP_LIMIT, help=f"Max body bytes to read per response  (default: {DEFAULT_RESP_LIMIT//1024}KB)")

    g = p.add_argument_group("Response Filters")
    g.add_argument("-S", "--filter-size", metavar="N", dest="filter_size", nargs="*", help="Drop responses with this exact byte size")
    g.add_argument("-W", "--filter-words", metavar="N", dest="filter_words", nargs="*", help="Drop responses with this word count")
    g.add_argument("-N", "--filter-lines", metavar="N", dest="filter_lines", nargs="*", help="Drop responses with this line count")
    g.add_argument("-Xr", "--filter-regex", metavar="REGEX", dest="filter_regex", default=None, help="Drop responses matching this regex")
    g.add_argument("-C", "--filter-status", metavar="CODE", dest="filter_status", nargs="*", help="Drop responses with these status codes")
    g.add_argument("--filter-similar-to", metavar="URL", dest="filter_similar", default=None, help="Drop responses similar to this URL's body  (>95 pct match)")
    g.add_argument("--xl", "--exclude-length", metavar="N", dest="exclude_length", nargs="*", help="Drop responses of these exact content lengths")

    g = p.add_argument_group("Dynamic Discovery")
    g.add_argument("--db", "--discover-backup", action="store_true", dest="collect_backups", default=False, help="Check backup variants (.bak .old ~ .orig .swp) for found files")
    g.add_argument("-E", "--collect-extensions", action="store_true", dest="collect_extensions", default=False, help="Auto-collect new extensions seen in responses")
    g.add_argument("-g", "--collect-words", action="store_true", dest="collect_words", default=False, help="Auto-collect new words from response links")
    g.add_argument("--links", action="store_true", dest="extract_links", default=False, help="Extract and follow links during scan  (enables --collect-words)")

    g = p.add_argument_group("403 Bypass  (100+ techniques)")
    g.add_argument("--bypass-403", action="store_true", dest="bypass_403", default=False, help="After scan: run all bypass techniques on every 403 response")
    g.add_argument("--bypass-only", action="store_true", dest="bypass_only", default=False, help="Skip directory scan — only run bypass on the target URL(s)")
    g.add_argument("--bypass-urls", metavar="URL,URL", dest="bypass_urls_raw", default="", help="Additional comma-separated URLs to bypass  (use with --bypass-only)")

    g = p.add_argument_group("Wayback Machine")
    g.add_argument("--wayback", action="store_true", dest="wayback", default=False, help="After scan: query Wayback CDX API for sensitive-keyword URLs")
    g.add_argument("--wayback-only", action="store_true", dest="wayback_only", default=False, help="Skip directory scan — only run Wayback query")
    g.add_argument("--wayback-all", action="store_true", dest="wayback_all", default=False, help="Dump ALL archived URLs (no keyword filter, no live status check)")
    g.add_argument("--wayback-output", metavar="FILE", dest="wayback_output", default=None, help="Save Wayback results to this file  (always printed to screen too)")
    g.add_argument("--wayback-filter-status", metavar="CODES", dest="wayback_filter_status", type=lister, default=None, help="Only show Wayback results with these status codes  e.g. 200,301,403")

    g = p.add_argument_group("Probe & Secret Extraction")
    g.add_argument("--no-probe", action="store_false", dest="probe", default=True, help="Disable probing well-known sensitive files across discovered directories  (probe is ON by default)")
    g.add_argument("--probe-path", metavar="PATH", dest="probe_paths", action="append", default=[], help="Additional path context for endpoints discovered through probing. Can be specified multiple times (preserves target context).")
    g.add_argument("--list-dir", action="store_true", dest="list_dir", default=False, help="Enumerate and HEAD-check every file inside open directory listings found during scan")
    g.add_argument("--param-mine", action="store_true", dest="param_mine", default=False, help="Collect all params across all HTTP methods (with method, file & line, incl. browser Sources) + safe active hidden-param discovery  (OFF by default)")
    g.add_argument("--no-vuln-params", action="store_false", dest="vuln_params", default=True, help="Disable passive vulnerable-parameter detection across crawled & browser Sources files  (ON by default; no exploit payloads)")
    g.add_argument("--no-js-versions", action="store_false", dest="detect_js_versions", default=True, help="Disable automatic JS library/framework version detection (jQuery, Angular, Next.js, React, Vue, etc.)  (ON by default)")
    g.add_argument("--crawl-secrets-only", action="store_true", dest="crawl_secrets_only", default=False, help="Skip dirbusting, probing, 403 bypass, param-mine, and Wayback — ONLY crawl (plus browser Sources/source maps unless disabled) and find secrets")
    g.add_argument("--no-secrets", action="store_false", dest="extract_secrets", default=True, help="Disable response-body secret/credential extraction  (secrets is ON by default)")
    g.add_argument("--wp-detect", action="store_true", dest="wp_detect", default=False, help="Detect WordPress theme/plugin names and versions from HTML during crawl")

    g = p.add_argument_group("Composite Shortcuts")
    g.add_argument("--smart", action="store_true", default=False, help="Enable: --collect-words + --discover-backup")
    g.add_argument("--thorough", action="store_true", default=False, help="Enable: --smart + --collect-extensions + --param-mine  (probe & secrets are ON by default)")

    g = p.add_argument_group("Output & Checkpoints")
    g.add_argument("-o", "--output", metavar="FILE", dest="logfile", default=None, help="Write results to this file")
    g.add_argument("--json", action="store_true", dest="output_json", default=False, help="Also write JSON output alongside text log")
    g.add_argument("--jsonl", metavar="FILE", dest="output_jsonl", default=None, help="Write discovered endpoints in JSONL format")
    g.add_argument("--csv", metavar="FILE", dest="output_csv", default=None, help="Write discovered endpoints in CSV format")
    g.add_argument("--save-state", metavar="FILE", dest="save_state_file", default=None, help="Save scan/crawl checkpoint state to JSON file")
    g.add_argument("--resume", metavar="FILE", dest="resume_state_file", default=None, help="Resume scan/crawl from a saved checkpoint file")
    g.add_argument("-q", "--quiet", action="store_true", dest="quiet", default=False, help="Suppress banner and config header")
    g.add_argument("--np", "--no-progress", action="store_true", dest="no_progress", default=False, help="Hide the progress bar")
    g.add_argument("--ne", "--no-error", action="store_true", dest="no_error", default=False, help="Suppress connection / timeout error messages")
    g.add_argument("--nc", "--no-color", action="store_true", dest="no_color", default=False, help="Disable ANSI color output  (useful for piping)")
    g.add_argument("--no-status", action="store_true", dest="no_status", default=False, help="Omit HTTP status code column from output")
    g.add_argument("--hl", "--hide-length", action="store_true", dest="hide_length", default=False, help="Omit response body length from output")
    g.add_argument("-v", "--verbose", action="count", dest="verbose", default=0, help="-v lists URLs by status in summary  /  -vv also shows timeouts")
    g.add_argument("--debug", action="store_true", dest="debug", default=False, help="Print full error tracebacks and raw request errors")
    g.add_argument("-h", "--help", action="help", help="Show this help message and exit")

    return p


def _build_subdomain_parser() -> argparse.ArgumentParser:
    desc = mode_header("subdomain", Fore.MAGENTA, "DNS subdomain brute-force / enumeration")
    usage = (
        f"  {Fore.YELLOW}Usage:{Style.RESET_ALL}  PathPlunderer.py -m subdomain --domain target.com -w subdomains.txt\n"
        f"  {Style.DIM}e.g.    PathPlunderer.py -m subdomain --domain example.com -w subs.txt --resolver 8.8.8.8{Style.RESET_ALL}\n"
    )
    p = argparse.ArgumentParser(
        prog="PathPlunderer.py -m subdomain",
        description=desc + usage,
        formatter_class=PPHelpFormatter,
        add_help=False,
    )

    g = p.add_argument_group("Target")
    g.add_argument("--domain", "--do", metavar="DOMAIN", dest="domain", required=False, help="Target domain  e.g. example.com  (required)")

    g = p.add_argument_group("Wordlist")
    g.add_argument("-w", "--wordlist", metavar="FILE", dest="wordfile", help="Path to wordlist  (- = STDIN, ? = interactive chooser)")
    g.add_argument("--cw", "--choose-wordlist", action="store_true", dest="choose_wordlist", default=False, help="Launch interactive CLI wordlist selector")
    g.add_argument("--list-wordlists", "--wordlists", action="store_true", dest="list_wordlists", default=False, help="List all bundled wordlists and exit")
    g.add_argument("--url-file", metavar="FILE", dest="url_file", help="Alternative: file with hostnames/words, one per line")
    g.add_argument("--wo", "--wordlist-offset", metavar="N", dest="wordlist_offset", type=int, default=0, help="Skip first N words  (resume mid-scan)")
    g.add_argument("-p", "--pattern", metavar="FILE", dest="pattern_file", help="Pattern substitution file  ({PATTERN} replaced per word)")

    g = p.add_argument_group("DNS Options")
    g.add_argument("--resolver", metavar="HOST[:PORT]", dest="resolver", help="Custom DNS server  e.g. 8.8.8.8  or  1.1.1.1:53")
    g.add_argument("--protocol", metavar="udp|tcp", dest="protocol", default="udp", help="Protocol for custom resolver  (default: udp)")
    g.add_argument("-c", "--check-cname", action="store_true", dest="check_cname", default=False, help="Also resolve CNAME records for each found subdomain")
    g.add_argument("--wildcard", "--wc", action="store_true", dest="wildcard", default=False, help="Force scan even when wildcard DNS is detected")
    g.add_argument("--no-fqdn", "--nf", action="store_true", dest="no_fqdn", default=False, help="Do NOT append trailing dot — uses DNS search domain instead")
    g.add_argument("--dns-timeout", metavar="SEC", dest="timeout", type=float, default=1.0, help="DNS resolver timeout per query  (default: 1s)")

    g = p.add_argument_group("Performance")
    g.add_argument("-t", "--threads", metavar="N", dest="threads", type=int, default=10, help="Concurrent threads  (default: 10)")
    g.add_argument("-d", "--delay", metavar="SEC", dest="delay", type=float, default=0.0, help="Per-thread delay between queries")

    g = p.add_argument_group("Output")
    g.add_argument("-o", "--output", metavar="FILE", dest="output", help="Write found subdomains to file")
    g.add_argument("-q", "--quiet", action="store_true", dest="quiet", default=False, help="Suppress banner")
    g.add_argument("--np", "--no-progress", action="store_true", dest="no_progress", default=False, help="Hide progress bar")
    g.add_argument("--ne", "--no-error", action="store_true", dest="no_error", default=False, help="Suppress DNS error messages")
    g.add_argument("--nc", "--no-color", action="store_true", dest="no_color", default=False, help="Disable color output")
    g.add_argument("--debug", action="store_true", dest="debug", default=False, help="Show raw DNS errors")
    g.add_argument("-h", "--help", action="help", help="Show this help and exit")

    return p


def _build_vhost_parser() -> argparse.ArgumentParser:
    desc = mode_header("vhost", Fore.BLUE, "Virtual host brute-force via Host: header manipulation")
    usage = (
        f"  {Fore.YELLOW}Usage:{Style.RESET_ALL}  PathPlunderer.py -m vhost -u https://IP -w vhosts.txt [--append-domain]\n"
        f"  {Style.DIM}e.g.    PathPlunderer.py -m vhost -u https://10.10.10.5 -w names.txt --domain htb.local --append-domain{Style.RESET_ALL}\n"
    )
    p = argparse.ArgumentParser(
        prog="PathPlunderer.py -m vhost",
        description=desc + usage,
        formatter_class=PPHelpFormatter,
        add_help=False,
    )

    g = p.add_argument_group("Target")
    g.add_argument("-u", "--url", metavar="URL", dest="url", help="Target URL  (required)")
    g.add_argument("--url-file", metavar="FILE", dest="url_file", help="File of URLs, one per line")

    g = p.add_argument_group("Wordlist")
    g.add_argument("-w", "--wordlist", metavar="FILE", dest="wordfile", help="Wordlist path  (? = interactive chooser)")
    g.add_argument("--cw", "--choose-wordlist", action="store_true", dest="choose_wordlist", default=False, help="Launch interactive CLI wordlist selector")
    g.add_argument("--list-wordlists", "--wordlists", action="store_true", dest="list_wordlists", default=False, help="List all bundled wordlists and exit")
    g.add_argument("--url-file2", metavar="FILE", dest="wordfile_alt", help="Alternative word source file")
    g.add_argument("--wo", "--wordlist-offset", metavar="N", dest="wordlist_offset", type=int, default=0, help="Skip first N words")
    g.add_argument("-p", "--pattern", metavar="FILE", dest="pattern_file", help="Pattern substitution file")

    g = p.add_argument_group("VHost Options")
    g.add_argument("--append-domain", "--ad", action="store_true", dest="append_domain", default=False, help="Append domain to words  word → word.domain.com")
    g.add_argument("--domain", "--do", metavar="DOMAIN", dest="domain", help="Domain to append  (extracted from URL if omitted)")
    g.add_argument("--force", action="store_true", dest="force", default=False, help="Force scan even when result may be unreliable")
    g.add_argument("--xh", "--exclude-hostname-length", action="store_true", dest="exclude_hostname_length", default=False, help="Auto-adjust exclusion size for dynamic hostname-length in responses")
    g.add_argument("--xs", "--exclude-status", metavar="CODES", dest="exclude_status", help="Exclude responses with these status codes  e.g. 302,404")
    g.add_argument("--xl", "--exclude-length", metavar="N", dest="exclude_length", nargs="*", help="Exclude responses of these byte lengths")

    g = p.add_argument_group("Request")
    g.add_argument("-m2", "--method", metavar="M", dest="method", default="GET", help="HTTP method  (default: GET)")
    g.add_argument("-H", "--headers", metavar="H:V,...", dest="headers", default="", help="Custom headers")
    g.add_argument("--nch", action="store_true", dest="no_canonicalize_headers", default=False, help="Preserve header casing")
    g.add_argument("-c", "--cookies", metavar="K=V,...", dest="cookies", default="", help="Cookies")
    g.add_argument("-U", "--username", metavar="USER", dest="user", help="HTTP Basic Auth username")
    g.add_argument("-P", "--password", metavar="PASS", dest="password", help="HTTP Basic Auth password")
    g.add_argument("-r", "--follow-redirect", action="store_true", dest="follow_redirect", default=False, help="Follow redirects")
    g.add_argument("-a", "--useragent", metavar="UA", dest="user_agent", help="Custom User-Agent")
    g.add_argument("--rua", action="store_true", dest="random_agent", default=False, help="Random User-Agent")

    g = p.add_argument_group("TLS & Proxy")
    g.add_argument("-k", "--insecure", action="store_true", dest="insecure", default=False, help="Skip TLS verification")
    g.add_argument("--proxy", metavar="URL", dest="proxy_url", default="", help="Proxy URL")
    g.add_argument("--ccp", "--client-cert-pem", metavar="PEM", dest="client_cert", help="mTLS client cert")
    g.add_argument("--ccpk", "--client-cert-pem-key", metavar="PEM", dest="client_key", help="mTLS client key")

    g = p.add_argument_group("Performance")
    g.add_argument("-t", "--threads", metavar="N", dest="threads", type=int, default=10, help="Concurrent threads  (default: 10)")
    g.add_argument("--timeout", "--to", metavar="SEC", dest="timeout", type=int, default=DEFAULT_TIMEOUT, help="HTTP timeout  (default: 10s)")
    g.add_argument("-d", "--delay", metavar="SEC", dest="delay", type=float, default=0.0, help="Per-thread delay")
    g.add_argument("--retry", action="store_true", dest="retry", default=False, help="Retry on timeout")
    g.add_argument("--ra", "--retry-attempts", metavar="N", dest="retry_attempts", type=int, default=3, help="Retry count  (default: 3)")

    g = p.add_argument_group("Output")
    g.add_argument("-o", "--output", metavar="FILE", dest="output", help="Write results to file")
    g.add_argument("-q", "--quiet", action="store_true", dest="quiet", default=False, help="Suppress banner")
    g.add_argument("--np", "--no-progress", action="store_true", dest="no_progress", default=False, help="Hide progress bar")
    g.add_argument("--ne", "--no-error", action="store_true", dest="no_error", default=False, help="Suppress errors")
    g.add_argument("--nc", "--no-color", action="store_true", dest="no_color", default=False, help="Disable color")
    g.add_argument("--debug", action="store_true", dest="debug", default=False, help="Debug output")
    g.add_argument("-h", "--help", action="help", help="Show this help and exit")

    return p


def _build_fuzz_parser() -> argparse.ArgumentParser:
    desc = mode_header("fuzz", Fore.YELLOW, "URL / body / header fuzzer — replaces the FUZZ keyword with wordlist entries")
    usage = (
        f"  {Fore.YELLOW}Usage:{Style.RESET_ALL}  PathPlunderer.py -m fuzz -u 'https://target.com/FUZZ' -w payloads.txt\n"
        f"  {Style.DIM}e.g.    PathPlunderer.py -m fuzz -u 'https://target.com/api/FUZZ' -w apis.txt -b 404,400{Style.RESET_ALL}\n"
    )
    p = argparse.ArgumentParser(
        prog="PathPlunderer.py -m fuzz",
        description=desc + usage,
        formatter_class=PPHelpFormatter,
        add_help=False,
    )

    g = p.add_argument_group("Target")
    g.add_argument("-u", "--url", metavar="URL", dest="url", help="URL template (or target URL when fuzzing body/headers)  (required)")
    g.add_argument("--url-file", metavar="FILE", dest="url_file", help="File of URL templates, one per line")

    g = p.add_argument_group("Wordlist")
    g.add_argument("-w", "--wordlist", metavar="FILE", dest="wordfile", help="Wordlist path  (? = interactive chooser)")
    g.add_argument("--cw", "--choose-wordlist", action="store_true", dest="choose_wordlist", default=False, help="Launch interactive CLI wordlist selector")
    g.add_argument("--list-wordlists", "--wordlists", action="store_true", dest="list_wordlists", default=False, help="List all bundled wordlists and exit")
    g.add_argument("--wo", "--wordlist-offset", metavar="N", dest="wordlist_offset", type=int, default=0, help="Skip first N words")
    g.add_argument("-p", "--pattern", metavar="FILE", dest="pattern_file", help="Pattern substitution file")

    g = p.add_argument_group("Fuzz Options")
    g.add_argument("-B", "--body", metavar="BODY", dest="body", help="Raw POST body containing FUZZ  e.g. 'user=admin&pass=FUZZ'")
    g.add_argument("--data-urlencoded", metavar="DATA", dest="data_urlencoded", default="", help="URL-encoded body with FUZZ  (auto-sets Content-Type)")
    g.add_argument("--data-json", metavar="JSON", dest="data_json", default="", help="JSON body with FUZZ  (auto-sets Content-Type: application/json)")
    g.add_argument("-b", "--exclude-statuscodes", metavar="CODES", dest="exclude_status", help="Drop responses with these codes  e.g. 404,400-410")
    g.add_argument("--xl", "--exclude-length", metavar="N", dest="exclude_length", nargs="*", help="Drop responses with these byte lengths")

    g = p.add_argument_group("Request")
    g.add_argument("-m2", "--method", metavar="M", dest="method", default="GET", help="HTTP method  (default: GET)")
    g.add_argument("-H", "--headers", metavar="H:V,...", dest="headers", default="", help="Custom headers (supports FUZZ)")
    g.add_argument("--nch", action="store_true", dest="no_canonicalize_headers", default=False, help="Preserve header casing")
    g.add_argument("-c", "--cookies", metavar="K=V,...", dest="cookies", default="", help="Cookies (supports FUZZ)")
    g.add_argument("-U", "--username", metavar="USER", dest="user", help="HTTP Basic Auth username")
    g.add_argument("-P", "--password", metavar="PASS", dest="password", help="HTTP Basic Auth password")
    g.add_argument("-r", "--follow-redirect", action="store_true", dest="follow_redirect", default=False, help="Follow redirects")
    g.add_argument("-a", "--useragent", metavar="UA", dest="user_agent", help="Custom User-Agent")
    g.add_argument("--rua", action="store_true", dest="random_agent", default=False, help="Random User-Agent")

    g = p.add_argument_group("TLS & Proxy")
    g.add_argument("-k", "--insecure", action="store_true", dest="insecure", default=False, help="Skip TLS verification")
    g.add_argument("--proxy", metavar="URL", dest="proxy_url", default="", help="Proxy URL")
    g.add_argument("--ccp", metavar="PEM", dest="client_cert", help="mTLS client certificate (PEM file)")
    g.add_argument("--ccpk", metavar="PEM", dest="client_key", help="mTLS client private key (PEM file)")

    g = p.add_argument_group("Performance")
    g.add_argument("-t", "--threads", metavar="N", dest="threads", type=int, default=10, help="Concurrent threads  (default: 10)")
    g.add_argument("--timeout", "--to", metavar="SEC", dest="timeout", type=int, default=DEFAULT_TIMEOUT, help=f"HTTP timeout  (default: {DEFAULT_TIMEOUT}s)")
    g.add_argument("-d", "--delay", metavar="SEC", dest="delay", type=float, default=0.0, help="Per-thread delay")
    g.add_argument("--retry", action="store_true", dest="retry", default=False, help="Retry on timeout")
    g.add_argument("--ra", "--retry-attempts", metavar="N", dest="retry_attempts", type=int, default=3, help="Retry count  (default: 3)")

    g = p.add_argument_group("Output")
    g.add_argument("-o", "--output", metavar="FILE", dest="output", help="Write results to file")
    g.add_argument("-q", "--quiet", action="store_true", dest="quiet", default=False, help="Suppress banner")
    g.add_argument("--np", "--no-progress", action="store_true", dest="no_progress", default=False, help="Hide progress bar")
    g.add_argument("--ne", "--no-error", action="store_true", dest="no_error", default=False, help="Suppress errors")
    g.add_argument("--nc", "--no-color", action="store_true", dest="no_color", default=False, help="Disable color")
    g.add_argument("--debug", action="store_true", dest="debug", default=False, help="Debug output")
    g.add_argument("-h", "--help", action="help", help="Show this help and exit")

    return p


def _build_cloud_parser() -> argparse.ArgumentParser:
    desc = mode_header("cloud", Fore.GREEN, "Multi-cloud bucket enumeration — AWS S3, GCP Storage, Azure Blob  (cloud_enum methodology)")
    usage = (
        f"  {Fore.YELLOW}Usage:{Style.RESET_ALL}  PathPlunderer.py -m cloud -k <KEYWORD> [options]\n"
        f"  {Style.DIM}e.g.    PathPlunderer.py -m cloud -k acmecorp -k acme --disable-azure\n"
        f"          PathPlunderer.py -m cloud -kf keywords.txt -M mutations.txt -t 10{Style.RESET_ALL}\n"
    )
    p = argparse.ArgumentParser(
        prog="PathPlunderer.py -m cloud",
        description=desc + usage,
        formatter_class=PPHelpFormatter,
        add_help=False,
    )

    g = p.add_argument_group("Keywords  (at least one required)")
    g.add_argument("-k", "--keyword", metavar="KEYWORD", dest="keywords", action="append", default=[], help="Keyword to enumerate  (can repeat: -k acme -k corp)")
    g.add_argument("-kf", "--keyfile", metavar="FILE", dest="keyfile", help="File with one keyword per line")

    g = p.add_argument_group("Mutations & Brute-Force")
    g.add_argument("-M", "--mutations", metavar="FILE", dest="mutations", help="File with name mutations/suffixes  (? = interactive chooser)")
    g.add_argument("--cw", "--choose-wordlist", action="store_true", dest="choose_wordlist", default=False, help="Launch interactive CLI mutations selector")
    g.add_argument("--list-wordlists", "--wordlists", action="store_true", dest="list_wordlists", default=False, help="List all bundled wordlists and exit")
    g.add_argument("-qs", "--quickscan", action="store_true", dest="quickscan", default=False, help="Disable all mutations — test exact keywords only  (fast)")

    g = p.add_argument_group("Platform Selection")
    g.add_argument("--disable-aws", action="store_true", dest="disable_aws", default=False, help="Skip Amazon S3 checks")
    g.add_argument("--disable-gcp", action="store_true", dest="disable_gcp", default=False, help="Skip Google Cloud Storage checks")
    g.add_argument("--disable-azure", action="store_true", dest="disable_azure", default=False, help="Skip Azure Blob / DNS checks")

    g = p.add_argument_group("Options")
    g.add_argument("-t", "--threads", metavar="N", dest="threads", type=int, default=150, help="HTTP threads  (default: 150)")
    g.add_argument("--timeout", "--to", metavar="SEC", dest="timeout", type=int, default=10, help="HTTP timeout  (default: 10s)")
    g.add_argument("-ns", "--nameserver", metavar="IP", dest="nameserver", help="Custom DNS server  (for Azure DNS checks)")
    g.add_argument("-mf", "--max-files", metavar="N", dest="max_files", type=int, default=5, help="Max files to list from open buckets  (default: 5)")
    g.add_argument("--no-files", action="store_false", dest="show_files", default=True, help="Don't list files from open buckets")
    g.add_argument("--proxy", metavar="URL", dest="proxy_url", default="", help="Proxy URL")
    g.add_argument("--no-tls-validation", "--insecure", action="store_true", dest="insecure", default=False, help="Skip TLS certificate verification")

    g = p.add_argument_group("Output & Logging")
    g.add_argument("-l", "--logfile", metavar="FILE", dest="logfile", help="Append found items to this file")
    g.add_argument("-f", "--format", metavar="FMT", dest="log_format", default="text", help="Log format: text | json | csv  (default: text)")
    g.add_argument("-q", "--quiet", action="store_true", dest="quiet", default=False, help="Suppress banner")
    g.add_argument("--np", "--no-progress", action="store_true", dest="no_progress", default=False, help="Hide progress bar")
    g.add_argument("--ne", "--no-error", action="store_true", dest="no_error", default=False, help="Suppress errors")
    g.add_argument("--nc", "--no-color", action="store_true", dest="no_color", default=False, help="Disable color")
    g.add_argument("--debug", action="store_true", dest="debug", default=False, help="Debug output")
    g.add_argument("-h", "--help", action="help", help="Show this help and exit")

    return p


def _build_xmlrpc_parser() -> argparse.ArgumentParser:
    desc = mode_header("xmlrpc", Fore.RED, "WordPress XML-RPC brute-force — tests credentials via wp.getUsersBlogs")
    usage = (
        f"  {Fore.YELLOW}Usage:{Style.RESET_ALL}  PathPlunderer.py -m xmlrpc -u https://target.com -U admin -P passwords.txt\n"
        f"  {Style.DIM}e.g.    PathPlunderer.py -m xmlrpc -u https://target.com -U users.txt -P rockyou.txt -t 20{Style.RESET_ALL}\n"
    )
    p = argparse.ArgumentParser(
        prog="PathPlunderer.py -m xmlrpc",
        description=desc + usage,
        formatter_class=PPHelpFormatter,
        add_help=False,
    )

    g = p.add_argument_group("Target")
    g.add_argument("-u", "--url", metavar="URL", dest="url", required=False, help="WordPress target URL — xmlrpc.php appended automatically  (required)")

    g = p.add_argument_group("Credentials")
    g.add_argument("-U", "--username", metavar="USER|FILE", dest="userfile", required=False, help="Single username OR path to username list")
    g.add_argument("-P", "--password", metavar="FILE", dest="passfile", required=False, help="Path to password list  (? = interactive chooser)")
    g.add_argument("--cw", "--choose-wordlist", action="store_true", dest="choose_wordlist", default=False, help="Launch interactive password file prompt")
    g.add_argument("--list-wordlists", "--wordlists", action="store_true", dest="list_wordlists", default=False, help="List all bundled wordlists and exit")

    g = p.add_argument_group("Performance")
    g.add_argument("-t", "--threads", metavar="N", dest="threads", type=int, default=10, help="Concurrent threads  (default: 10  — keep low if proxying through Burp)")
    g.add_argument("--timeout", metavar="SEC", dest="timeout", type=int, default=10, help="Per-request timeout in seconds  (default: 10)")
    g.add_argument("--delay", metavar="SEC", dest="delay", type=float, default=0.0, help="Delay between requests per thread  (e.g. 0.5)")

    g = p.add_argument_group("Behaviour")
    g.add_argument("--stop-on-first", action="store_true", dest="stop_on_first", default=False, help="Stop immediately after the first valid credential is found")

    g = p.add_argument_group("TLS & Proxy")
    g.add_argument("-k", "--insecure", action="store_true", dest="insecure", default=False, help="Disable TLS certificate verification  (also auto-set when using --proxy)")
    g.add_argument("--proxy", metavar="URL", dest="proxy_url", default="", help="Upstream proxy  e.g. http://127.0.0.1:8080  (Burp Suite)")
    g.add_argument("--burp", action="store_true", dest="burp", default=False, help="Shortcut: proxy 127.0.0.1:8080 + insecure  (Burp Suite)")

    g = p.add_argument_group("Output")
    g.add_argument("-o", "--output", metavar="FILE", dest="output", default=None, help="Save found credentials to file  (format: username:password per line)")
    g.add_argument("-q", "--quiet", action="store_true", dest="quiet", default=False, help="Suppress banner")
    g.add_argument("--np", "--no-progress", action="store_true", dest="no_progress", default=False, help="Hide progress bar")
    g.add_argument("--nc", "--no-color", action="store_true", dest="no_color", default=False, help="Disable ANSI colours")
    g.add_argument("--debug", action="store_true", dest="debug", default=False, help="Show full error tracebacks")
    g.add_argument("-h", "--help", action="help", help="Show this help and exit")

    return p


MODES: Dict[str, Tuple[Callable[[], argparse.ArgumentParser], str, str]] = {
    "dir": (_build_dir_parser, Fore.GREEN, "Web directory & file brute-force + recursive crawl + probe + 403 bypass + Wayback + secrets"),
    "subdomain": (_build_subdomain_parser, Fore.MAGENTA, "DNS subdomain brute-force / enumeration"),
    "vhost": (_build_vhost_parser, Fore.BLUE, "Virtual host brute-force via Host: header"),
    "fuzz": (_build_fuzz_parser, Fore.YELLOW, "URL / body / header fuzzer  (replaces FUZZ keyword)"),
    "cloud": (_build_cloud_parser, Fore.CYAN, "Multi-cloud bucket enum  (S3 + GCP + Azure)"),
    "xmlrpc": (_build_xmlrpc_parser, Fore.RED, "WordPress XML-RPC brute-force via xmlrpc.php"),
}


def _print_root_help(no_color: bool = False) -> None:
    tqdm.write(pretty_banner(no_color=no_color))
    tqdm.write(divider("═", no_color=no_color))
    cyn_b = "" if no_color else (Fore.CYAN + Style.BRIGHT)
    yel = "" if no_color else Fore.YELLOW
    dim = "" if no_color else Style.DIM
    rst = "" if no_color else Style.RESET_ALL

    tqdm.write(f"{cyn_b}  USAGE{rst}")
    tqdm.write(f"    PathPlunderer.py {yel}-m <mode>{rst} [options]")
    tqdm.write(f"    PathPlunderer.py {yel}-m <mode> --help{rst}  Show mode-specific options")
    tqdm.write(f"    PathPlunderer.py {yel}--wordlists{rst}        Browse all bundled wordlists")
    tqdm.write(f"    PathPlunderer.py {yel}--version{rst}          Show version (v{VERSION})")
    tqdm.write(f"    PathPlunderer.py {yel}--update{rst}           Safely update modular installation\n")
    tqdm.write(f"{cyn_b}  MODES{rst}")
    for name, (_, color, desc) in MODES.items():
        col_prefix = "" if no_color else (color + Style.BRIGHT)
        tqdm.write(f"    {col_prefix}{name:<12}{rst}  {desc}")
    tqdm.write("")
    tqdm.write(f"{cyn_b}  HIGHLIGHTS & CONTEXT OPTIONS (v{VERSION}){rst}")
    tqdm.write("    --cw quick               Load deduplicated RAFT-medium wordlists (excludes small.txt)")
    tqdm.write("    --crawl-secrets-only     Skip dirbust/probe/bypass/wayback — crawl & find secrets ONLY")
    tqdm.write("    --no-vuln-params         Disable default-ON passive XSS/SQLi/SSRF/LFI/XXE/etc. param audit")
    tqdm.write("    --no-js-versions         Disable default-ON JS library version detection (jQuery/React/Angular/Next.js/etc.)")
    tqdm.write("    --no-probe / --no-secrets  Disable default-ON probing or passive secrets extraction")
    tqdm.write("    --no-browser             Disable default-ON headless Chromium/CDP browser Sources discovery")
    tqdm.write("    --browser-settle SEC     Settle wait after page load for dynamic chunks (default: 1.5s)")
    tqdm.write("    --browser-timeout SEC    Browser launch/navigation timeout (default: 20s)")
    tqdm.write("    --max-browser-resources N  Max browser-collected resources per scan (default: 200)")
    tqdm.write("    --no-sourcemaps          Disable default-ON .map source-map discovery & inspection")
    tqdm.write("    --crawl-path PATH        Additional path context for crawl-discovered endpoints (repeatable)")
    tqdm.write("    --probe-path PATH        Additional path context for probe-discovered endpoints (repeatable)")
    tqdm.write("    --case-sensitive-paths   Treat paths with different casing as distinct")
    tqdm.write("    --debug-recursion        Show detailed recursion inclusion/skip diagnostics\n")
    tqdm.write(f"{cyn_b}  EXAMPLES{rst}")
    examples = [
        ("dir", "-u https://example.com"),
        ("dir", "-u https://example.com/app/ --crawl-path /secure --crawl-path /portal"),
        ("dir", "-u https://example.com --probe-path /admin --probe-path /internal"),
        ("dir", "-u https://example.com --crawl-path /secure --probe-path /admin --case-sensitive-paths"),
        ("dir", "-u https://target.com --cw quick"),
        ("dir", "-u https://target.com --browser-settle 3.0"),
        ("dir", "-u https://target.com --crawl-secrets-only"),
        ("dir", "-u https://target.com -w common.txt --no-browser --no-probe --no-secrets --no-vuln-params --no-sourcemaps"),
        ("dir", "-u https://target.com -w common.txt --param-mine"),
        ("dir", "-u https://target.com -w common.txt --bypass-403 --wayback"),
        ("subdomain", "--domain target.com -w subdomains.txt --resolver 8.8.8.8"),
        ("vhost", "-u https://10.10.10.5 -w names.txt --domain htb.local --append-domain"),
        ("fuzz", "-u 'https://target.com/api/v1/FUZZ' -w endpoints.txt"),
        ("cloud", "-k acmecorp -k acme-inc --disable-azure"),
        ("xmlrpc", "-u https://target.com -U admin -P rockyou.txt -t 20"),
    ]
    for m, rest in examples:
        tqdm.write(f"    {dim}PathPlunderer.py -m {m:<9} {rest}{rst}")
    tqdm.write("")
    tqdm.write(divider("═", no_color=no_color))


def main(argv: Optional[List[str]] = None) -> None:
    """CLI entrypoint for PathPlunderer."""
    raw_args = list(sys.argv[1:] if argv is None else argv)

    if not raw_args or raw_args in (["-h"], ["--help"]):
        _print_root_help(no_color="--nc" in raw_args or "--no-color" in raw_args)
        sys.exit(0)

    if "--version" in raw_args:
        print(f"PathPlunderer v{VERSION}")
        sys.exit(0)

    if "--update" in raw_args:
        ok = _do_self_update()
        sys.exit(0 if ok else 1)

    if ("--wordlists" in raw_args or "--list-wordlists" in raw_args) and "-h" not in raw_args and "--help" not in raw_args:
        print_bundled_wordlists(no_color="--nc" in raw_args or "--no-color" in raw_args)
        sys.exit(0)

    mode: Optional[str] = None
    rest_args: List[str] = []
    i = 0
    while i < len(raw_args):
        tok = raw_args[i]
        if tok in ("-m", "--mode"):
            if i + 1 >= len(raw_args):
                print(Fore.RED + "  [ERROR] -m / --mode requires a mode name." + Style.RESET_ALL)
                sys.exit(2)
            mode = raw_args[i + 1].lower()
            i += 2
        elif tok.startswith("--mode="):
            mode = tok.split("=", 1)[1].lower()
            i += 1
        else:
            rest_args.append(tok)
            i += 1

    if mode is None:
        _print_root_help()
        print(Fore.RED + "\n  [ERROR] -m / --mode is required. Choose: " + ", ".join(MODES.keys()) + Style.RESET_ALL)
        sys.exit(1)

    if mode not in MODES:
        print(Fore.RED + f"  [ERROR] Unknown mode '{mode}'. Valid: {', '.join(MODES.keys())}" + Style.RESET_ALL)
        sys.exit(1)

    builder_fn, _, _ = MODES[mode]
    mode_parser = builder_fn()

    if not rest_args or "--help" in rest_args or "-h" in rest_args:
        print()
        mode_parser.print_help()
        sys.exit(0)

    args = mode_parser.parse_args(rest_args)

    def _resolve_url_file(args_obj: argparse.Namespace, for_wordlist: bool = False) -> None:
        uf = getattr(args_obj, "url_file", None)
        if not uf:
            return
        try:
            with open(normalize_cli_path(uf) or uf, encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
        except FileNotFoundError:
            print(Fore.RED + f"[ERROR] url-file not found: {uf}" + Style.RESET_ALL)
            sys.exit(1)
        if lines:
            if not getattr(args_obj, "url", None):
                args_obj.url = lines[0]
            if for_wordlist and (not getattr(args_obj, "wordfile", None) or args_obj.wordfile == "-"):
                args_obj.wordfile = uf

    def _pick_wordlist_if_requested(
        mode_name: str,
        current_val: Optional[str],
        *,
        label: str = "wordlist",
        allow_if_missing_tty: bool = False,
        allow_empty_default: bool = True,
    ) -> Optional[str]:
        want_choose = bool(getattr(args, "choose_wordlist", None) == "__interactive__" or getattr(args, "choose_wordlist", False) is True) or (current_val == "?")
        if not want_choose and current_val is None and allow_if_missing_tty and sys.stdin.isatty():
            want_choose = True
        if want_choose:
            picked = choose_wordlist_interactive(
                mode_name,
                label=label,
                allow_empty_default=allow_empty_default,
                no_color=getattr(args, "no_color", False),
            )
            if picked is None:
                print(Fore.YELLOW + "  [!] Wordlist selection cancelled." + Style.RESET_ALL)
                sys.exit(0)
            return picked
        return current_val

    try:
        if mode == "dir":
            if getattr(args, "full_recurse", False) and getattr(args, "no_recurse", False):
                mode_parser.error("--recurse and --no-recurse cannot be used together")
            if getattr(args, "bypass_only", False) and getattr(args, "wayback_only", False):
                mode_parser.error("--bypass-only and --wayback-only cannot be used together")
            if getattr(args, "crawl_secrets_only", False):
                if getattr(args, "bypass_only", False):
                    mode_parser.error("--crawl-secrets-only and --bypass-only cannot be used together")
                if getattr(args, "wayback_only", False):
                    mode_parser.error("--crawl-secrets-only and --wayback-only cannot be used together")
                if not getattr(args, "crawl", True):
                    mode_parser.error("--crawl-secrets-only cannot be used with --no-crawl")
                if not getattr(args, "extract_secrets", True):
                    mode_parser.error("--crawl-secrets-only cannot be used with --no-secrets")

            validate_positive_int("--threads", args.threads)
            validate_positive_int("--timeout", args.timeout)
            validate_non_negative_int("--depth", args.depth)
            validate_positive_int("--max-sitemap-depth", args.max_sitemap_depth)
            validate_non_negative_float("--browser-settle", args.browser_settle_time)
            if args.browser_timeout <= 0:
                raise ConfigError(f"--browser-timeout must be > 0 (got {args.browser_timeout})")
            validate_positive_int("--max-browser-resources", args.max_browser_resources)
            validate_non_negative_int("--wordlist-offset", args.wordlist_offset)
            validate_non_negative_float("--delay", args.delay)
            validate_non_negative_float("--rate-limit", args.rate_limit)
            validate_positive_int("--retry-attempts", args.retry_attempts)
            validate_non_negative_int("--resp-limit", args.response_size_limit)
            validate_tls_cert_pair(args.client_cert, args.client_key)
            validate_regex(args.filter_regex)

            if args.thorough:
                args.smart = True
                args.collect_extensions = True
                args.param_mine = True
            if args.smart:
                args.collect_words = True
                args.collect_backups = True

            if args.exts_file:
                ef = Path(normalize_cli_path(args.exts_file) or args.exts_file)
                if not ef.exists():
                    raise FileNotFoundError(f"Extension file not found: {args.exts_file}")
                args.exts = lister(",".join(l.strip() for l in ef.read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("#")))

            _resolve_url_file(args, for_wordlist=False)

            bypass_urls_extra: List[str] = []
            if args.bypass_only:
                all_raw: List[str] = []
                if args.url:
                    all_raw.extend(u.strip() for u in args.url.split(",") if u.strip())
                if args.bypass_urls_raw:
                    all_raw.extend(u.strip() for u in args.bypass_urls_raw.split(",") if u.strip())
                if not all_raw:
                    print(Fore.RED + "[ERROR] --bypass-only needs at least one URL via -u" + Style.RESET_ALL)
                    sys.exit(1)
                args.url = all_raw[0]
                bypass_urls_extra = all_raw[1:]
                if args.wordfile == "-":
                    args.wordfile = os.devnull
            elif not args.url:
                mode_parser.error("-u/--url is required")

            quick_preset = False
            cw_val = getattr(args, "choose_wordlist", None)
            if isinstance(cw_val, str) and cw_val != "__interactive__":
                if cw_val.strip().lower() == "quick":
                    quick_preset = True
                    args.choose_wordlist = None
                else:
                    mode_parser.error(f"Unknown --cw preset '{cw_val}'. Valid preset: quick (or omit for interactive menu)")

            if not (args.bypass_only or args.wayback_only or args.crawl_secrets_only or quick_preset):
                args.wordfile = _pick_wordlist_if_requested(
                    "dir",
                    args.wordfile,
                    allow_if_missing_tty=False,
                    allow_empty_default=True,
                )
            elif args.wordfile is None and not quick_preset:
                args.wordfile = os.devnull

            if args.wordfile and args.wordfile != "-":
                args.wordfile = normalize_cli_path(args.wordfile)

            scanner = PathPlunderer(
                url=args.url,
                wordfile=args.wordfile,
                threads=args.threads,
                exts=args.exts,
                logfile=args.logfile,
                codes=args.codes,
                blacklist_codes=args.blacklist_codes,
                user=args.user,
                password=args.password,
                force=args.force,
                user_agent=args.user_agent,
                random_agent=args.random_agent,
                proxy_url=args.proxy_url,
                replay_proxy=args.replay_proxy,
                insecure=args.insecure,
                timeout=args.timeout,
                follow_redirect=args.follow_redirect,
                cookies=args.cookies,
                headers=args.headers,
                no_canonicalize_headers=args.no_canonicalize_headers,
                methods=args.methods,
                data=args.data,
                data_json=args.data_json,
                data_urlencoded=args.data_urlencoded,
                add_slash=args.add_slash,
                bypass_403=args.bypass_403,
                bypass_only=args.bypass_only,
                bypass_urls=bypass_urls_extra,
                wayback=args.wayback,
                wayback_only=args.wayback_only,
                wayback_all=args.wayback_all,
                wayback_output=args.wayback_output,
                wayback_filter_status=args.wayback_filter_status,
                extract_secrets=args.extract_secrets,
                extract_links=args.extract_links,
                wp_detect=args.wp_detect,
                probe=args.probe,
                list_dir=args.list_dir,
                no_redirect=args.no_redirect,
                param_mine=args.param_mine,
                vuln_params=args.vuln_params,
                detect_js_versions=args.detect_js_versions,
                crawl_secrets_only=args.crawl_secrets_only,
                crawl=args.crawl,
                rate_limit=args.rate_limit,
                delay=args.delay,
                retry=args.retry,
                retry_attempts=args.retry_attempts,
                quiet=args.quiet,
                no_progress=args.no_progress,
                no_error=args.no_error,
                no_color=args.no_color,
                no_status=args.no_status,
                hide_length=args.hide_length,
                output_json=args.output_json,
                verbose=args.verbose,
                no_recursion=args.no_recurse,
                smart_recurse=(not args.no_recurse and not args.full_recurse),
                depth=args.depth,
                filter_size=args.filter_size,
                filter_words=args.filter_words,
                filter_lines=args.filter_lines,
                filter_regex=args.filter_regex,
                filter_status=args.filter_status,
                filter_similar=args.filter_similar,
                exclude_length=args.exclude_length,
                collect_backups=args.collect_backups,
                collect_extensions=args.collect_extensions,
                collect_words=args.collect_words,
                wordlist_offset=args.wordlist_offset,
                client_cert=args.client_cert,
                client_key=args.client_key,
                debug=args.debug,
                auto_throttle=args.auto_throttle,
                burp=args.burp,
                query_params=args.query_params,
                pattern_file=args.pattern_file,
                dont_scan=args.dont_scan,
                response_size_limit=args.response_size_limit,
                crawl_paths=args.crawl_paths,
                probe_paths=args.probe_paths,
                case_sensitive_paths=args.case_sensitive_paths,
                debug_recursion=args.debug_recursion,
                max_crawl_pages=args.max_crawl_pages,
                max_crawl_requests=args.max_crawl_requests,
                max_sitemap_depth=args.max_sitemap_depth,
                enable_sourcemaps=args.enable_sourcemaps,
                browser=args.browser,
                browser_assets=False,
                browser_settle_time=args.browser_settle_time,
                browser_timeout=args.browser_timeout,
                max_browser_resources=args.max_browser_resources,
                quick_wordlist=quick_preset,
                output_jsonl=args.output_jsonl,
                output_csv=args.output_csv,
                save_state_file=args.save_state_file,
                resume_state_file=args.resume_state_file,
            )
            scanner.checkAndRun()

        elif mode == "subdomain":
            _resolve_url_file(args, for_wordlist=True)
            if not args.domain:
                mode_parser.error("--domain is required")
            wordfile = args.wordfile or args.url_file
            wordfile = _pick_wordlist_if_requested(
                "subdomain",
                wordfile,
                allow_if_missing_tty=True,
                allow_empty_default=True,
            )
            if not wordfile:
                mode_parser.error("-w/--wordlist is required")
            if not HAS_DNSPY and (args.resolver or args.check_cname):
                print(Fore.YELLOW + "[WARN] dnspython not installed; --resolver/--check-cname limited. pip install dnspython" + Style.RESET_ALL)
            SubdomainScanner(
                domain=args.domain,
                wordfile=wordfile,
                threads=args.threads,
                resolver=args.resolver,
                protocol=args.protocol,
                check_cname=args.check_cname,
                wildcard=args.wildcard,
                no_fqdn=args.no_fqdn,
                delay=args.delay,
                wordlist_offset=args.wordlist_offset,
                output=args.output,
                quiet=args.quiet,
                no_progress=args.no_progress,
                no_error=args.no_error,
                no_color=args.no_color,
                debug=args.debug,
                pattern_file=args.pattern_file,
                timeout=args.timeout,
            ).run()

        elif mode == "vhost":
            _resolve_url_file(args, for_wordlist=True)
            if not args.url:
                mode_parser.error("-u/--url is required")
            wordfile = args.wordfile or getattr(args, "wordfile_alt", None) or args.url_file
            wordfile = _pick_wordlist_if_requested(
                "vhost",
                wordfile,
                allow_if_missing_tty=True,
                allow_empty_default=True,
            )
            if not wordfile:
                mode_parser.error("-w/--wordlist is required")
            VhostScanner(
                url=args.url,
                wordfile=wordfile,
                threads=args.threads,
                delay=args.delay,
                wordlist_offset=args.wordlist_offset,
                output=args.output,
                append_domain=args.append_domain,
                domain=args.domain,
                exclude_length=args.exclude_length,
                exclude_status=args.exclude_status,
                force=args.force,
                exclude_hostname_length=args.exclude_hostname_length,
                cookies=args.cookies,
                headers=args.headers,
                user=args.user,
                password=args.password,
                follow_redirect=args.follow_redirect,
                method=args.method,
                user_agent=args.user_agent,
                random_agent=args.random_agent,
                proxy_url=args.proxy_url,
                insecure=args.insecure,
                timeout=args.timeout,
                retry=args.retry,
                retry_attempts=args.retry_attempts,
                client_cert=args.client_cert,
                client_key=args.client_key,
                quiet=args.quiet,
                no_progress=args.no_progress,
                no_error=args.no_error,
                no_color=args.no_color,
                debug=args.debug,
                pattern_file=args.pattern_file,
                no_canonicalize_headers=args.no_canonicalize_headers,
            ).run()

        elif mode == "fuzz":
            _resolve_url_file(args, for_wordlist=True)
            if not args.url:
                mode_parser.error("-u/--url is required")
            wordfile = args.wordfile or args.url_file
            wordfile = _pick_wordlist_if_requested(
                "fuzz",
                wordfile,
                allow_if_missing_tty=True,
                allow_empty_default=True,
            )
            if not wordfile:
                mode_parser.error("-w/--wordlist is required")
            body_val = (args.data_urlencoded or args.data_json or args.body or "") or None
            headers_val = args.headers or ""
            if args.data_urlencoded and "content-type" not in headers_val.lower():
                headers_val = (headers_val + ",Content-Type:application/x-www-form-urlencoded").lstrip(",")
            if args.data_json and "content-type" not in headers_val.lower():
                headers_val = (headers_val + ",Content-Type:application/json").lstrip(",")
            method_val = "POST" if (body_val and args.method.upper() == "GET") else args.method

            FuzzScanner(
                url=args.url,
                wordfile=wordfile,
                threads=args.threads,
                delay=args.delay,
                wordlist_offset=args.wordlist_offset,
                output=args.output,
                exclude_status=args.exclude_status,
                exclude_length=args.exclude_length,
                body=body_val,
                cookies=args.cookies,
                headers=headers_val,
                user=args.user,
                password=args.password,
                follow_redirect=args.follow_redirect,
                method=method_val,
                user_agent=args.user_agent,
                random_agent=args.random_agent,
                proxy_url=args.proxy_url,
                insecure=args.insecure,
                timeout=args.timeout,
                retry=args.retry,
                retry_attempts=args.retry_attempts,
                client_cert=args.client_cert,
                client_key=args.client_key,
                quiet=args.quiet,
                no_progress=args.no_progress,
                no_error=args.no_error,
                no_color=args.no_color,
                debug=args.debug,
                pattern_file=args.pattern_file,
                no_canonicalize_headers=args.no_canonicalize_headers,
            ).run()

        elif mode == "cloud":
            if not args.keywords and not args.keyfile:
                mode_parser.error("At least one keyword required: -k KEYWORD  or  -kf FILE")
            if getattr(args, "choose_wordlist", False) or args.mutations == "?":
                args.mutations = _pick_wordlist_if_requested(
                    "cloud",
                    args.mutations or "?",
                    label="mutations file",
                    allow_if_missing_tty=False,
                    allow_empty_default=True,
                )
            CloudScanner(
                keywords=args.keywords,
                keyfile=args.keyfile,
                mutations=args.mutations,
                threads=args.threads,
                nameserver=args.nameserver,
                logfile=args.logfile,
                log_format=args.log_format,
                disable_aws=args.disable_aws,
                disable_gcp=args.disable_gcp,
                disable_azure=args.disable_azure,
                quickscan=args.quickscan,
                max_files=args.max_files,
                show_files=args.show_files,
                proxy_url=args.proxy_url,
                insecure=args.insecure,
                timeout=args.timeout,
                quiet=args.quiet,
                no_progress=args.no_progress,
                no_error=args.no_error,
                no_color=args.no_color,
                debug=args.debug,
            ).run()

        elif mode == "xmlrpc":
            if not args.url:
                mode_parser.error("-u/--url is required")
            if not args.userfile:
                mode_parser.error("-U/--username is required")
            args.passfile = _pick_wordlist_if_requested(
                "xmlrpc",
                args.passfile,
                label="password list",
                allow_if_missing_tty=True,
                allow_empty_default=False,
            )
            if not args.passfile:
                mode_parser.error("-P/--password is required")
            proxy = args.proxy_url
            if args.burp:
                proxy = "http://127.0.0.1:8080"
            XmlRpcScanner(
                url=args.url,
                userfile=args.userfile,
                passfile=args.passfile,
                threads=args.threads,
                delay=args.delay,
                timeout=args.timeout,
                proxy_url=proxy,
                insecure=args.insecure or bool(proxy),
                output=args.output,
                stop_on_first=args.stop_on_first,
                quiet=args.quiet,
                no_progress=args.no_progress,
                no_color=args.no_color,
                debug=args.debug,
            ).run()

    except ConfigError as exc:
        mode_parser.error(str(exc))
    except (FileNotFoundError, ValueError, DependencyError) as exc:
        print(Fore.RED + f"[ERROR] {exc}" + Style.RESET_ALL)
        sys.exit(1)
    except Exception as exc:
        print(Fore.RED + f"[FATAL] {exc}" + Style.RESET_ALL)
        if "--debug" in raw_args:
            raise
        sys.exit(1)
