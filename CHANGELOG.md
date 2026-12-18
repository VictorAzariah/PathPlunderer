# Changelog

All notable changes to PathPlunderer are documented in this file.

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
