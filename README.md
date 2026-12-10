<div align="center">

```

 ██▓███   ▄▄▄     ▄▄▄█████▓ ██░ ██  ██▓███   ██▓     █    ██  ███▄    █ ▓█████▄ ▓█████  ██▀███  ▓█████  ██▀███  
▓██░  ██▒▒████▄   ▓  ██▒ ▓▒▓██░ ██▒▓██░  ██▒▓██▒     ██  ▓██▒ ██ ▀█   █ ▒██▀ ██▌▓█   ▀ ▓██ ▒ ██▒▓█   ▀ ▓██ ▒ ██▒
▓██░ ██▓▒▒██  ▀█▄ ▒ ▓██░ ▒░▒██▀▀██░▓██░ ██▓▒▒██░    ▓██  ▒██░▓██  ▀█ ██▒░██   █▌▒███   ▓██ ░▄█ ▒▒███   ▓██ ░▄█ ▒
▒██▄█▓▒ ▒░██▄▄▄▄██░ ▓██▓ ░ ░▓█ ░██ ▒██▄█▓▒ ▒▒██░    ▓▓█  ░██░▓██▒  ▐▌██▒░▓█▄   ▌▒▓█  ▄ ▒██▀▀█▄  ▒▓█  ▄ ▒██▀▀█▄  
▒██▒ ░  ░ ▓█   ▓██▒ ▒██▒ ░ ░▓█▒░██▓▒██▒ ░  ░░██████▒▒▒█████▓ ▒██░   ▓██░░▒████▓ ░▒████▒░██▓ ▒██▒░▒████▒░██▓ ▒██▒
▒▓▒░ ░  ░ ▒▒   ▓▒█░ ▒ ░░    ▒ ░░▒░▒▒▓▒░ ░  ░░ ▒░▓  ░░▒▓▒ ▒ ▒ ░ ▒░   ▒ ▒  ▒▒▓  ▒ ░░ ▒░ ░░ ▒▓ ░▒▓░░░ ▒░ ░░ ▒▓ ░▒▓░
░▒ ░       ▒   ▒▒ ░   ░     ▒ ░▒░ ░░▒ ░     ░ ░ ▒  ░░░▒░ ░ ░ ░ ░░   ░ ▒░ ░ ▒  ▒  ░ ░  ░  ░▒ ░ ▒░ ░ ░  ░  ░▒ ░ ▒░
░░         ░   ▒    ░       ░  ░░ ░░░         ░ ░    ░░░ ░ ░    ░   ░ ░  ░ ░  ░    ░     ░░   ░    ░     ░░   ░ 
               ░  ░         ░  ░  ░             ░  ░   ░              ░    ░       ░  ░   ░        ░  ░   ░     
                                                                         ░                                              
```

**🔍 Web Recon & Attack Surface Discovery**

`dir` · `subdomain` · `vhost` · `fuzz` · `cloud` · `xmlrpc`

[![Python](https://img.shields.io/badge/python-3.8%2B-00BFFF?style=plastic&logo=python&logoColor=white)](https://python.org)
[![Version](https://img.shields.io/badge/version-4.3-FF1493?style=plastic&logo=github&logoColor=white)](https://github.com/VictorAzariah/PathPlunderer/releases)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-00C853?style=plastic&logo=linux&logoColor=white)]()

*Inspired by [gobuster](https://github.com/OJ/gobuster) · [feroxbuster](https://github.com/epi052/feroxbuster) · [cloud_enum](https://github.com/initstring/cloud_enum) · [lazys3](https://github.com/nahamsec/lazys3) · [SecLists](https://github.com/danielmiessler/SecLists)*

</div>

---

> 💡 *"If something is truly perfect, then that's it — there is nothing left. There is no room for imagination. No place left for that person to gain additional knowledge or improvement. That's the kind of creatures we are. We take joy in trying to exceed our grasp and trying to reach for something that, in the end, we have to admit, may in fact be unreachable!"*
>
> ~ **Kurotsuchi Mayuri** *(Bleach)*

---

## 🧰 Overview

PathPlunderer is a modular Python web recon tool built for authorized security testing. It combines directory brute-forcing, live recursive crawling, multi-context crawl/probe checking, 403 bypass, parameter mining, subdomain enumeration, virtual host discovery, parameter/header/body fuzzing, multi-cloud bucket enumeration, and WordPress XML-RPC checking — all in one unified CLI with clean, aligned output.

```bash
python PathPlunderer.py -m dir -u https://target.com -x php --probe --secrets --bypass-403 --wayback --wayback-filter-status 200,301
```

<p align="center">
  <img src="demo.gif" alt="PathPlunderer Demo" width="750"/>
</p>

---

## ⚡ Install & Update

PathPlunderer supports **two ways** to run on both Linux and Windows:

### Option 1 — Run Directly (`PathPlunderer.py`)

```bash
git clone https://github.com/VictorAzariah/PathPlunderer
cd PathPlunderer
pip install -r requirements.txt
python PathPlunderer.py -m dir -u https://target.com
```

### Option 2 — Install via `setup.py` / `pip` (Global `pathplunderer` Command)

```bash
git clone https://github.com/VictorAzariah/PathPlunderer
cd PathPlunderer
pip install .
# Or editable development install:
pip install -e .
# Legacy setup.py install (requires setuptools):
python setup.py install

# Run from any directory on Linux or Windows:
pathplunderer -m dir -u https://target.com
# Or as a Python module:
python -m pathplunderer -m dir -u https://target.com
```

> **Dependencies:** `colorama` · `requests` · `tqdm` · `dnspython` · `urllib3` (optional dependencies like `dnspython`, `colorama`, and `tqdm` degrade gracefully when absent)

> **Keep it updated:**
> - Direct checkout / folder: `python PathPlunderer.py --update`
> - Installed package (`setup.py` / `pip`): `python -m pathplunderer --update` (or `pathplunderer --update` on Linux/macOS)
>
> `--update` checks the remote version first, refuses legacy single-file overwrites that would corrupt the modular layout, uses `git pull --ff-only` in clean git clones, updates files with rollback protection in ZIP checkouts, and upgrades via `pip` for package installs.

---

## 📦 Modular Architecture (v4.3)

```text
PathPlunderer/
├── PathPlunderer.py            # Backwards-compatible CLI launcher & facade
├── setup.py                    # Cross-platform package installer (`pathplunderer` CLI)
├── pyproject.toml              # PEP 517 build configuration
├── MANIFEST.in                 # Source/wheel package data manifest
├── pathplunderer/
│   ├── __main__.py             # `python -m pathplunderer` entrypoint
│   ├── version.py              # Version metadata (v4.3) & dual-mode self-update
│   ├── cli.py                  # Per-mode CLI parsers, help screens & dispatcher
│   ├── config.py               # Wordlist, pattern & Wordlists/ resolution
│   ├── constants.py            # Defaults, patterns, signatures & probe/bypass lists
│   ├── output.py               # Banner, ANSI-aware help formatter, ScanResult & exports
│   ├── exceptions.py           # Typed configuration, dependency & connection errors
│   ├── core/
│   │   ├── url_utils.py        # Canonical URL normalization, resolution & context expansion
│   │   ├── deduplication.py    # Thread-safe endpoint, parse, report & redirect loop registry
│   │   ├── rate_limiter.py     # Global rate limiting, 429/503 Retry-After & timeout backoff
│   │   ├── http_client.py      # Thread-local sessions & bounded response reads
│   │   ├── response_analyzer.py# Multi-probe soft-404/wildcard calibration & secrets
│   │   └── validators.py       # Cross-mode input & option validation
│   └── modes/
│       ├── dir/                # scanner, recursion, crawler, probe, directory_listing, filtering, smart_skip, endpoint_discovery, interrupt
│       ├── subdomain.py        # DNS subdomain enumeration
│       ├── vhost.py            # Virtual host discovery
│       ├── fuzz.py             # URL/body/header/cookie fuzzer
│       ├── cloud.py            # AWS S3, GCP & Azure enumeration
│       └── xmlrpc.py           # WordPress XML-RPC checker (UTF-8, XML-escaped, POST-redirect safe)
├── Wordlists/
├── tests/                      # Automated pytest suite
├── requirements.txt
├── README.md
├── CHANGELOG.md
└── LICENSE
```

---

## 🗺️ Modes

```text
python PathPlunderer.py -m <mode> [options]
python PathPlunderer.py -m <mode> --help
```

| Mode | 💡 What it does |
|------|----------------|
| 🗂️ `dir` | Directory & file brute-force — recursive crawl, multi-context crawl/probe, 403 Bypass, Param Miner, Wayback, Secrets, WP detection |
| 🌐 `subdomain` | DNS subdomain enumeration (`udp`/`tcp` + CNAME + wildcard check) |
| 🖥️ `vhost` | Virtual host discovery via `Host:` header manipulation |
| 🎯 `fuzz` | URL path/query, body (`raw`/`urlencoded`/`json`), header & cookie fuzzer — replaces `FUZZ` keyword anywhere |
| ☁️ `cloud` | Multi-cloud bucket enum — AWS S3 · GCP Storage · Azure Blob & DNS |
| 🔑 `xmlrpc` | WordPress XML-RPC credential validation via `xmlrpc.php` |

---

## 🧠 What's New in v4.3 (Directory Discovery & Crawling)

### 🧭 Multi-Path Contexts (`--crawl-path` & `--probe-path`)

By default, PathPlunderer resolves discovered endpoints in their **original source-page URL context** (for crawling) and **target/scanned directory context** (for probing) without flattening paths to the domain root. You can also specify repeatable alternative path contexts independently for crawl-derived and probe-derived endpoints:

- `--crawl-path PATH`: Additional path context for endpoints discovered through crawling. Can be specified multiple times.
- `--probe-path PATH`: Additional path context for endpoints discovered through probing. Can be specified multiple times (also auto-enables probing).

```bash
# Default source-page context only
python PathPlunderer.py -m dir -u https://example.com

# Check crawl-discovered endpoints at original path + /secure and /portal
python PathPlunderer.py -m dir -u https://example.com/app/ \
    --crawl-path /secure \
    --crawl-path /portal

# Check probe-discovered endpoints at target context + /admin and /internal
python PathPlunderer.py -m dir -u https://example.com \
    --probe-path /admin \
    --probe-path /internal

# Combine independent crawl & probe contexts with case-sensitive path matching
python PathPlunderer.py -m dir -u https://example.com \
    --crawl-path /secure \
    --probe-path /admin \
    --case-sensitive-paths
```

### 🔁 Case-Insensitive Smart Recursion & `--case-sensitive-paths`

Smart recursion canonicalizes directory URLs (normalizing casing, trailing slashes, dot segments `.` / `..`, redundant slashes `//`, default ports, and percent-encodings) so `/Admin/`, `/admin/`, and `/ADMIN/` schedule **only one** recursive scan by default while preserving the original display URL.

- Pass `--case-sensitive-paths` when targeting servers with case-sensitive routing where case variants should be scanned independently.
- Pass `--debug-recursion` to print detailed logs showing why each directory candidate was queued or skipped and which signal (`wordlist`, `redirect`, `crawl`, `parent_path`, `dir_listing`) discovered it.

### 🕷️ Live Queue-Based Recursive Crawler

The crawler now operates as a controlled concurrent queue (`--depth`, `--max-crawl-pages`, `--max-crawl-requests`, redirect-loop protection, same-origin scope, bounded response size `--resp-limit`, and `429`/`503` `Retry-After` adaptive pacing). Newly discovered nested links (`A -> B -> C -> D`) are queued and processed immediately, with full deduplication and source-page/depth metadata.

### 📂 Directory Listing Detection Without Uncontrolled Crawling

Open directory indexes (`Index of /`, `Directory listing for /`, Apache/Nginx/Python/IIS autoindex pages) are detected, reported, and parsed locally to record visible file and directory entries **without** recursively spidering or issuing per-file HTTP requests by default. Use `--list-dir` when you explicitly want PathPlunderer to `HEAD`-check each listed item.

### 💾 Export, Output & Checkpoints

- `--jsonl FILE` — Export discovered endpoints as JSON Lines
- `--csv FILE` — Export discovered endpoints as CSV
- `--save-state FILE` / `--resume FILE` — Save and resume directory/crawl checkpoint state
- `--no-status` — Omit HTTP status code column in output (with ANSI-aligned help menus across all 6 modes)

### 🛑 Interactive Ctrl+C Control (Skip Dir vs Stop Completely)

Pressing `Ctrl+C` during `dir` mode pauses worker threads cleanly and prompts you for full control:

- `[s]` **Skip this directory** (or current post-dir phase) — stops scanning the current directory immediately and advances to the next queued directory
- `[q]` **Stop scan completely** — saves any checkpoint (`--save-state`), writes report exports (`-o`/`--json`/`--jsonl`/`--csv`), prints the summary, and exits cleanly
- `[c]` **Continue** — resumes scanning the current directory from where it paused
- Pressing `Ctrl+C` a second time at the prompt aborts the entire scan immediately.

---

## 🔁 Smart Recursion *(default — no flag needed)*

| ⛔ Skipped (static assets) | ✅ Recursed into |
|---------------------------|----------------|
| `/images/` `/img/` `/css/` `/fonts/` | `/api/` `/admin/` `/js/` |
| `/icons/` `/sprites/` `/thumbnails/` | `/v1/` `/v2/` `/uploads/` |
| `/videos/` `/audio/` `/gfx/` | `/config/` `/backup/` `/docs/` |

```bash
# Smart recurse — default, no flag needed
python PathPlunderer.py -m dir -u https://target.com -w Wordlists/big.txt

# Full recurse — go into every discovered directory
python PathPlunderer.py -m dir -u https://target.com -w Wordlists/big.txt --recurse

# Flat scan — no recursion at all
python PathPlunderer.py -m dir -u https://target.com -w Wordlists/big.txt --no-recurse
```

---

## 🧪 Automated Testing

Run the local-fixture `pytest` suite (no live external targets):

```bash
python -m pytest tests
```

---

## ⚠️ Legal

For **authorized security testing only**. Ensure you have explicit written permission before scanning any system. The author is not responsible for misuse.

---

<div align="center">
<i>PathPlunderer v4.3 · by Victor Azariah</i><br/>
<i>Inspired by gobuster · feroxbuster · cloud_enum · lazys3 · SecLists</i>
</div>
