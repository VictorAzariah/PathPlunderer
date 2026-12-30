# Changelog

All notable changes to PathPlunderer are documented in this file.

## [4.4.0] - 2026-12-30

### Enhancements
- **Automatic `robots.txt` & Comprehensive `*sitemap*` Crawling**:
  - Automatically checks `robots.txt` and common `*sitemap*` paths (`sitemap.xml`, `sitemap_index.xml`, `sitemap-index.xml`, `sitemapindex.xml`, `sitemaps.xml`, `sitemap1.xml`, `sitemap.xml.gz`, `sitemap_index.xml.gz`, `sitemap-index.xml.gz`, `sitemap.txt`, `sitemap.html`, `sitemap`, `wp-sitemap.xml`, `post-sitemap.xml`, `page-sitemap.xml`, `news-sitemap.xml`, `sitemap/sitemap.xml`) across deduplicated origin base URL, originally supplied target URL, and post-redirect target base-directory URL when crawling is enabled, tagging findings `CRAWL | ROBOTS` / `CRAWL | SITEMAP`.
  - Added `target_base_dir_url()` and `expand_discovery_url()` (with backwards-compatible `expand_robots_url()` wrapper) so relative/root-relative paths from **both** `robots.txt` and sitemaps (e.g. `/page`) resolve against origin root, originally supplied target URL, and base-directory URL without discarding subpaths or double-prefixing.
  - Added explicit `max_sitemap_depth` (`--max-sitemap-depth`, default `5`) and capped gzip decompression (`zlib.error` safe) for recursive `<sitemapindex>` chains, plus support for namespaced XML & CDATA, RSS/Atom `<link>`, plain-text sitemaps, JSON sitemaps, HTML sitemaps, HTTP `Link: ...; rel="sitemap"`, and HTML `<link rel="sitemap">`.
- **Consistent Default & Custom HTTP Status-Code Filtering**:
  - Default display codes are `200-399,401,403,500-599` (all 2xx, all 3xx, 401, 403, all 5xx) with compact range formatting in CLI help and startup header.
  - Custom `-s/--status-codes` filters now apply consistently to emitted findings in `dir` brute-forcing, `RecursiveCrawler` (while still internally following redirects and parsing `robots.txt`/sitemaps), and `ProbeRunner`.
- **Secrets & Probe Enabled by Default**:
  - Both probing and passive secrets detection are ON by default in `dir` mode, controlled via `--no-probe` and `--no-secrets` (removed legacy `--probe` / `--secrets` opt-in flags; updated `--thorough`).
- **Curated Categorized `KNOWN_PATHS` & All-Directory Probing**:
  - Reorganized probe entries into `KNOWN_PATHS_BY_CATEGORY` (`env_and_config`, `deployment_and_framework`, `source_control`, `backups_and_archives`, `api_and_schema`, `debug_and_diagnostics`, `app_metadata`), removed noisy/redundant entries (`/__webpack_hmr`, `/WebResource.axd`, `/_next/static`, `/static/`, `/license.txt`, `/phpMyAdmin`, `/static/js/main.js`, `/assets/js/app.js`, `/dist/bundle.js`, `/.dockerignore`, `/phpmyadmin`, `/pma`, `/manager`), and added high-signal config/exposure entries (`/.env.dev`, `/.env.development`, `/.env.staging`, `/env.js`, `/appsettings.Development.json`, `/service-account.json`, `/.netrc`, `/.hg/hgrc`, `/site.zip`, `/www.zip`, `/db.sqlite3`, `/config.json.bak`, `/web.config.bak`, `/index.php.bak`, `/tsconfig.json`, `/.well-known/assetlinks.json`, `/manifest.json`, etc.).
  - Probes across all discovered/scanned/scheduled non-listing directories (with `DEFAULT_MAX_PROBE_DIRS = 100` cap, keeping `--crawl-path` isolated) and includes explicit `dir:` and `file:` tags in output notes.
- **`--cw quick` Wordlist Preset Update**:
  - Removed `small.txt` from `dir` mode's quick/recommended selection and added `--cw quick` preset loading a deduplicated combination of `raft-medium-directories.txt`, `raft-medium-files.txt`, and `raft-medium-words.txt` (preserving `--cw` with no argument as the interactive selector).
- **Major Secrets Detection Engine (`pathplunderer/core/secrets.py`)**:
  - Passive-only enriched findings with `type`, `value`, `redacted_value`, `url`, `source_file`, 1-based `line`, `detection_method`, `confidence`, and `classification` (redacted previews in console/diagnostic logs).
  - Context-aware classification for Google API keys (`Google Gemini API Key`, `Google Maps API Key`, `Firebase Web API Key (Client Config)`, `Google API Key`), Google OAuth client secrets (`GOCSPX-...`), Firebase client configuration objects (`public_config`, `info` — distinguished from `Firebase Credential` / `Firebase Server Key`), encryption keys, encryption secrets, application secrets, salt values, private keys, and certificates.
  - Reduced password and email false positives using context-aware assignment checks, placeholder/code-reference/prose filtering, Shannon entropy & character-class confidence scoring, and asset/CSS/placeholder-domain email filters.
  - Added hardcoded AES key & IV correlation engine supporting obfuscated/minified CryptoJS (`n().enc.Utf8.parse(...)`, `n().AES.encrypt(..., { iv, mode: CBC, padding: Pkcs7 })`, `Base64.stringify`), inline literals, Node.js `createCipheriv`/`createDecipheriv`, Java `SecretKeySpec`/`IvParameterSpec`, Python `AES.new`, PHP `openssl_encrypt`/`openssl_decrypt`, and `AES/CBC/PKCS7Padding` context without flagging arbitrary 16/24/32-char strings.
  - Added safe single-pass standard & URL-safe Base64 decoding inspection (`atob`, `Base64.parse`, `Buffer.from(..., "base64")`, `b64decode`, and bounded standalone literals) that preserves `encoded_value` and prevents recursive decoding loops.
  - Replaced global secret deduplication with location-aware `(source_file, line, normalized_value)` deduplication across `run_secrets_pass`, `run_secrets_crawl`, `ProbeRunner`, and summary reporting so identical secrets on different lines or in different files are retained while exact same-file/same-line duplicates are suppressed.
  - Fixed `run_secrets_crawl` scope leak to enforce `same_origin_only=True` by default and expanded scanned asset extensions.
- **JavaScript, TypeScript, CSS, Source-Map & Optional Browser Resource Discovery (`asset_discovery.py`)**:
  - Expanded crawler asset extraction to `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.jsx`, `.map`, `.json`, and `.css`, covering `<script>`, `<link>`, inline scripts, CSS `@import`/`url(...)`, static ES `import`/`export`, CommonJS `require`, and dynamic `import()`.
  - Added automatic Source Map v3 & indexed source-map discovery/parsing (`//# sourceMappingURL=...`, `SourceMap`/`X-SourceMap` headers, inline `data:application/json;...;base64,...` maps; disable via `--no-sourcemaps`), feeding `sourcesContent` into the existing secrets detection engine with original source file paths and line numbers, and recording `sources` paths without blindly probing unserved `.ts` files.
  - Added opt-in `--browser-assets` resource enumeration using Playwright (when installed) or an isolated headless Chromium/Chrome/Edge instance via loopback CDP (strictly same-origin, zero new required dependencies).

### Headless Browser Sources Discovery Enhancement (v4.4.0 — version unchanged)
- **Default-ON Headless Browser Sources Discovery (`pathplunderer/modes/dir/browser_sources.py`)**:
  - Automatically launches headless Chromium/Chrome/Edge (via optional Playwright + CDP session when installed, or built-in zero-dependency multiplexed RFC 6455 loopback CDP client) and collects loaded resources and parsed scripts using `Page.getResourceTree`, `Network.responseReceived`, `Network.getResponseBody`, `Page.getResourceContent`, `Debugger.scriptParsed`, `Debugger.getScriptSource`, and `Target.setAutoAttach` (supporting child iframes, Web Workers, and Service Workers).
  - Enforces same-origin scope, launch/navigation/resource timeouts, configurable settling time (`--browser-settle`), resource count/size limits (`--max-browser-resources`), bounded concurrency, explicit lifecycle states (`discovered`, `downloaded`, `parsed`, `analyzed`), deterministic cleanup, and honest error messages when Playwright/Chromium is unavailable.
  - Recovers source maps discovered via CDP metadata, HTTP headers, `//# sourceMappingURL=...`, and inline data URIs, extracting `sources` and `sourcesContent` (with safe same-origin HTTP fallback when `sourcesContent` is absent) and preserving full `from_source_map` / `original_source_path` / `file_extension` provenance.
  - Automatically feeds all retrieved browser resources and recovered source-map files into the existing passive secrets engine (no extra enable flag; disable browser phase via `--no-browser`).
  - Added dynamic `[Browser Discovery]` and `[Secrets Detection]` summary blocks (and `browser_discovery` / `secrets_summary` metadata in `--json` export).
  - Added `--no-browser`, `--browser-settle`, `--browser-timeout`, and `--max-browser-resources` CLI flags (keeping `--browser-assets` as a compatibility alias).
  - Added optional `browser` extra (`playwright>=1.40`) in `setup.py` without modifying mandatory `requirements.txt`.
  - Added `tests/test_browser_sources.py` with unit tests and real headless Chromium/Edge CDP end-to-end validation.

### Testing
- Added `tests/test_v44_enhancements.py` covering Google/Gemini/Maps & Firebase classification, password false-positive reduction, obfuscated CryptoJS AES key/IV correlation, Base64 inspection, location-aware duplicate handling, `--cw quick`, `robots.txt`/sitemap multi-base resolution & recursion depth cap, status-code consistency across crawl/probe, categorized `KNOWN_PATHS`, JS/TS/CSS/source-map `sourcesContent` inspection, and graceful `--browser-assets` handling.

## [4.3.1] - 2026-12-18

### Enhancements & Packaging
- **Version Bump (`4.3.1`)**: Bumped release version to `4.3.1` across metadata, CLI, banners, exports, and packaging so `v4.3` installations upgrade cleanly via `--update`, and unified runtime version strings to import `VERSION` dynamically.
- **Cross-Platform Bundled `Wordlists/` Packaging (`setup.py` + `config.py`)**: Added `BuildPyWithWordlists` so all 73 `Wordlists/` files install directly inside `pathplunderer/Wordlists/` in `site-packages`, added `sysconfig` / `/usr/local/share` / `site.getuserbase()` lookup + bare filename resolution (`-w common.txt`, `-w big.txt`, `-w small.txt`) from any directory on Linux, Windows, and macOS, and fixed non-TTY omitted `-w` fallback in `dir` mode.
- **`loxs`-Inspired CLI Wordlist Chooser & `Tab` Suggestions (`wordlist_picker.py`)**: Added `prompt_toolkit>=3.0` dependency (`requirements.txt` & `setup.py`) and `create_wordlist_completer` so pressing `Tab` on `-w ?`, `--cw`/`--choose-wordlist`, `[p]`, or omitted `-w` interactively suggests all 73 bundled wordlists (recommended first, with word counts) + local filesystem paths; added `--wordlists` / `--list-wordlists` browser with `BrokenPipeError` guard.
- **Linux PEP 668 `--update` Support (`version.py`)**: `_update_pip_installation()` now automatically passes `--break-system-packages` on Linux (with older-`pip` and `--user` permission fallbacks).
- **Interactive `Ctrl+C` Scan Control (`interrupt.py`)**: Added clean pause/prompt flow (`[s]kip current dir/phase`, `[q]uit completely`, `[c]ontinue`, plus double-`Ctrl+C` instant abort) and preserved prefetched `301`/`302` redirect directory responses & unrequested child links across skipped ancestor crawls.

### Testing
- Expanded automated test suite to 72 offline `pytest` tests (`tests/test_interrupt_control.py`, `tests/test_wordlist_picker_and_install.py`, and updated `--update`/version checks).

## [4.3] - 2026-12-09

### Architecture & Packaging
- Split the monolithic `PathPlunderer.py` into a maintainable modular Python package (`pathplunderer/`):
  - `pathplunderer/cli.py`, `config.py`, `constants.py`, `exceptions.py`, `output.py`, `version.py`
  - `pathplunderer/core/` (`url_utils.py`, `deduplication.py`, `rate_limiter.py`, `http_client.py`, `response_analyzer.py`, `validators.py`)
  - `pathplunderer/modes/` (`dir/` subpackage + `subdomain.py`, `vhost.py`, `fuzz.py`, `cloud.py`, `xmlrpc.py`)
- Preserved `PathPlunderer.py` at the project root as a backwards-compatible CLI launcher and symbol facade.
- Added `setup.py`, `pyproject.toml`, `MANIFEST.in`, and `pathplunderer/__main__.py` so PathPlunderer can be installed cleanly on Linux and Windows as the `pathplunderer` CLI command (`pip install .`, `pip install -e .`, `python setup.py install`, `python -m pathplunderer`) with `Wordlists/` bundled inside the installed package via `BuildPyWithWordlists` and resolved via `sysconfig`/`pkg_dir` across all platforms from any working directory.
- Added a `coffinxp/loxs`-inspired interactive CLI wordlist selector (`pathplunderer/wordlist_picker.py`, triggered via `-w ?`, `--cw`/`--choose-wordlist`, or omitted `-w` in interactive `subdomain`/`vhost`/`fuzz`/`xmlrpc` runs) with `prompt_toolkit` `Tab`-key dropdown suggestions showing all 73 bundled wordlists (recommended first, with word counts) + filesystem paths, plus `--wordlists` / `--list-wordlists` browser and bare wordlist filename resolution (`-w big.txt`, `-w common.txt`) from any directory.
- Updated `--update` (`_do_self_update`) to check remote version before downloading archives, refuse legacy single-file overwrites, support clean `git pull --ff-only` checkouts, rollback-protected archive updates for `PathPlunderer.py` checkouts, and `pip` upgrades for `setup.py`-installed environments (automatically passing `--break-system-packages` on Linux PEP 668 distros with fallback for older `pip`).
- Improved graceful handling when optional dependencies (`colorama`, `tqdm`, `dnspython`, `requests`) are absent.

### Directory Mode Enhancements
- **Independent Multi-Path Contexts**: Added repeatable `--crawl-path PATH` and `--probe-path PATH` options while preserving original source-page and target path contexts without flattening nested paths.
- **Case-Insensitive Smart Recursion Deduplication**: Canonicalized directory recursion keys (case-insensitive by default, normalizing trailing slashes, redundant slashes, dot segments, default ports, and percent-encodings) and added `--case-sensitive-paths` override.
- **Improved Directory Discovery & Unified Recursion Queue**: Added unified evaluation of trailing-slash responses, redirect `Location` headers (fixing root-relative double-path resolution), child links, parent directory relationships, `robots.txt` directives, and XML sitemaps. Added `--debug-recursion` diagnostic logging.
- **Directory Listing Detection Without Uncontrolled Crawling**: Separated listing detection, HTML entry parsing, and crawling so visible files and subdirectories are recorded passively without issuing per-item HTTP requests unless `--list-dir` is enabled.
- **Live Queue-Based Recursive Crawler**: Replaced the 2-pass batch crawler with a controlled concurrent queue that schedules newly discovered nested endpoints immediately, preserves query strings and source-page metadata, prevents cycles and redirect loops, enforces depth/page/request/response-size safety caps, and handles HTTP `429`/`503` `Retry-After` backoff.
- **Soft-404, Wildcard & Adaptive Request Management**: Added multi-probe wildcard/soft-404/catch-all redirect calibration and `Retry-After` + timeout backoff with gradual recovery.
- **Interactive Ctrl+C Scan Control**: Pressing `Ctrl+C` during `dir` mode pauses active worker threads and prompts whether to `[s]` skip the current directory/phase and move to the next queued directory, `[q]` stop the scan completely (saving checkpoints/outputs/summary), or `[c]` continue scanning cleanly; pressing `Ctrl+C` twice aborts immediately.
- **Exports & Checkpoints**: Added `--jsonl`, `--csv`, `--save-state`, `--resume`, and wired `--no-status`, `--resp-limit`, `--replay-proxy`, and `--no-error`.

### Bug Fixes Across Modes
- **dir**: Fixed `urljoin` double-path corruption on root-relative redirect `Location` headers; fixed `extract_links` flattening relative URLs to domain root, stripping query strings, and prefix-matching origins; fixed `generate_bypass_paths` loop/else indentation bug; preserved prefetched `301`/`302` redirect directory responses and unrequested child links across skipped ancestor crawls.
- **subdomain**: Wired `--protocol udp|tcp` into `dnspython` resolution, added IPv6/IP resolver validation, suppressed duplicate wordlist entries, and honored `--no-color` / `--no-error`.
- **vhost**: Fixed `--url-file2` destination collision with `--url-file`, switched to thread-local `requests.Session`, and wired `--force` for baseline failures.
- **fuzz**: Enabled `FUZZ` substitution in headers (`-H`) and cookies (`-c`), preserved path slashes during URL path fuzzing (fixing `Wordlists/api-endpoints.txt` patterns), and switched to thread-local sessions.
- **cloud**: Removed duplicate shadowed `CloudScanner` definition, fixed case-sensitive `Wordlists/` lookup on POSIX systems, stripped `#` comments in `-M` mutation files, wired `-ns/--nameserver` into Azure DNS checks, and used proper CSV escaping.
- **xmlrpc**: Added XML entity escaping and `<string>` wrapping, explicit UTF-8 payload encoding, `POST` method preservation across `301`/`302` redirects, password trailing/leading whitespace preservation, summary `[WARN]` diagnostics for `403`/`405`/`429`/disabled faults/connection errors, switched to thread-local sessions, and honored `--no-color`.
- **CLI & Help**: Fixed ANSI escape-sequence width miscalculation in `PPHelpFormatter` so all six mode help menus align uniformly, and completed missing `fuzz` help descriptions.

### Testing
- Added a comprehensive `pytest` suite (`tests/`) covering URL utilities, smart recursion, recursive crawling, crawl/probe path contexts, directory listings, interactive `Ctrl+C` skip/stop/continue controls, CLI compatibility matrix and local-fixture validation across all six modes, reliability edge cases, missing optional dependencies, and safe self-update behavior (including Linux `--break-system-packages` fallback).

## [4.2] - Previous Release
- Single-file PathPlunderer with `dir`, `subdomain`, `vhost`, `fuzz`, `cloud`, and `xmlrpc` modes, smart recursion, 403 bypass, parameter mining, deep secrets crawl, WordPress detection, and Wayback integration.
