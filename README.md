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
[![Version](https://img.shields.io/badge/version-4.4.0-FF1493?style=plastic&logo=github&logoColor=white)](https://github.com/VictorAzariah/PathPlunderer/releases)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-00C853?style=plastic&logo=linux&logoColor=white)]()

*Inspired by [gobuster](https://github.com/OJ/gobuster) · [feroxbuster](https://github.com/epi052/feroxbuster) · [loxs](https://github.com/coffinxp/loxs) · [cloud_enum](https://github.com/initstring/cloud_enum) · [lazys3](https://github.com/nahamsec/lazys3) · [SecLists](https://github.com/danielmiessler/SecLists)*

</div>

---

> 💡 *"If something is truly perfect, then that's it — there is nothing left. There is no room for imagination. No place left for that person to gain additional knowledge or improvement. That's the kind of creatures we are. We take joy in trying to exceed our grasp and trying to reach for something that, in the end, we have to admit, may in fact be unreachable!"*
>
> ~ **Kurotsuchi Mayuri** *(Bleach)*

---

## 🧰 Overview

PathPlunderer is a modular Python web reconnaissance suite built for authorized security testing. It combines smart recursive directory brute-forcing, live queue-based endpoint crawling, independent crawl/probe path contexts, interactive `Ctrl+C` scan control, open directory listing parsing, 403 bypasses, hidden parameter mining, leaked secret detection, Wayback Machine enrichment, subdomain enumeration, virtual host discovery, parameter/header/body fuzzing, multi-cloud bucket enumeration, and WordPress XML-RPC credential checks in one unified CLI.

```bash
python PathPlunderer.py -m dir -u https://target.com -x php --bypass-403 --wayback --wayback-filter-status 200,301
```

<p align="center">
  <img src="demo.gif" alt="PathPlunderer Demo" width="750"/>
</p>

---

## 🏆 Why PathPlunderer Is Better Than Traditional Dirbusting Tools

Most directory brute-forcers force an awkward trade-off: tools like **Gobuster** stay completely flat (`dir` only, no recursion or crawling), **Dirsearch** or **Feroxbuster** require chaining separate tools for parameter mining, 403 bypassing, secrets extraction, Wayback URLs, subdomains, vhosts, and cloud buckets — and pressing `Ctrl+C` aborts everything or wastes thousands of requests spidering static `/images/` folders and open `Index of /` listings.

**PathPlunderer v4.4.0** fixes these pain points directly in the scanner engine:

### 1. Intelligence Over Blind Brute-Force
- **Smart Static-Asset Skip Recursion (ON by default)**: Automatically recurses into high-value paths (`/admin/`, `/api/`, `/v1/`, `/uploads/`, `/config/`, `/backup/`) while skipping static noise (`/images/`, `/css/`, `/fonts/`, `/static/`, `/vendor/`, `/locale/`), eliminating wasted traffic unless `--recurse` is explicitly requested.
- **Case-Insensitive Directory Deduplication**: `/Admin/`, `/admin/`, and `/ADMIN/` schedule **one** canonical recursive scan by default while preserving display casing — preventing redundant multi-hour loops on case-insensitive servers (override anytime with `--case-sensitive-paths` and inspect decisions with `--debug-recursion`).
- **Safe Open Directory Listing Handling**: Automatically detects Apache/Nginx/IIS/Python directory indexes (`Index of /`, `Directory listing for /`), parses visible files and directories locally **without** issuing an HTTP request per file or recursively crawling the index tree, and still gives you opt-in `--list-dir` `HEAD` verification when you want live status/sizes.

### 2. Full Interactive Control (`Ctrl+C` Skip-Dir vs Stop)
- **Skip One Slow Directory Without Losing the Scan**: Pressing `Ctrl+C` during `dir` mode cleanly pauses worker threads, clears the progress bar, shows the current directory and queued directories remaining, and lets you choose:
  - `[s]` **Skip this directory / phase** and immediately move to the next queued directory
  - `[q]` **Stop scan completely** (still writes `-o` / `--json` / `--jsonl` / `--csv` reports, saves `--save-state` checkpoint, and prints the summary)
  - `[c]` **Continue scanning** right where it paused without dropping wordlist entries
  - Double `Ctrl+C` aborts immediately with zero hung threads.

### 3. Deeper Endpoint Discovery Without Context Flattening
- **Live Queue-Based Recursive Crawler**: Discovers endpoints across HTML (`href`, `src`, `action`, `iframe`, `script`, `link`, `srcset`, `meta refresh`), JavaScript/TypeScript/CSS assets (`.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.jsx`, `.map`, `.json`, `.css`, ES static/dynamic `import()`, CommonJS `require`, CSS `@import`/`url()`), **Source Map v3 & indexed `.map` files** (`//# sourceMappingURL=...`, `SourceMap` headers, inline `data:application/json;...;base64,...` maps — disable via `--no-sourcemaps`), automatic `robots.txt` checking, and `*sitemap*` discovery (XML/namespaced/CDATA, recursive `sitemapindex` capped by `--max-sitemap-depth`, gzipped `.xml.gz` / `sitemap_index.xml.gz`, plain-text, JSON, HTML sitemaps, `Link:` headers, and `<link rel="sitemap">`). Relative paths from both `robots.txt` and sitemaps (e.g. `/page`) are checked against the origin root, originally supplied target URL, and target base-directory URL without double-prefixing.
- **Automatic Headless Browser Sources Discovery (ON by default, disable via `--no-browser`)**: Automatically launches headless Chromium/Chrome/Edge (via optional Playwright + CDP session, or the built-in zero-dependency RFC 6455 loopback CDP client) to inspect loaded resources and parsed JavaScript without opening a browser or DevTools manually:
  - Uses **`Page.getResourceTree`**, **`Network.responseReceived`**, **`Network.getResponseBody`**, **`Page.getResourceContent`**, **`Debugger.scriptParsed`**, **`Debugger.getScriptSource`**, and **`Target.setAutoAttach`** (capturing child iframes, Web Workers, and Service Workers where supported).
  - Tracks separate lifecycle states per resource (`discovered`, `downloaded`, `parsed`, `analyzed`) and captures dynamically imported / lazy chunks during a configurable settling period (`--browser-settle`, default `1.5s`; `--browser-timeout`, default `20s`; `--max-browser-resources`, default `200`).
  - Recovers source maps referenced via `Debugger.scriptParsed.sourceMapURL`, `SourceMap`/`X-SourceMap` headers, `//# sourceMappingURL=...`, and inline `data:application/json;...;base64,...` maps — extracting `sources` and `sourcesContent` (e.g. `.ts`, `.tsx`, `.js`, `.jsx`) with safe same-origin HTTP fallback when `sourcesContent` is absent.
  - Extracts same-origin API endpoints and application file paths from browser scripts and recovered source maps (`fetch`, `axios`, `$.ajax`, template-literal API prefixes, route literals, asset imports, and file paths), checks/crawls them automatically, and enforces global canonical deduplication so no file or endpoint repeats across dirbusting, crawling, browser discovery, probing, or Wayback results.
  - Feeds every retrieved browser resource and recovered source-map file automatically into the existing passive secrets engine (preserving `target_url`, `resource_url`, `original_source_path`, `file_extension`, `line`, `detection_method`, `confidence`, and `from_source_map` provenance).
  - Strictly read-only/non-destructive (no form submissions or state-changing clicks) and scoped to same-origin by default. If neither Playwright nor a local Chromium/Chrome/Edge binary is installed, reports an explicit actionable error rather than silently claiming success. *(Automated CDP inspection — does not open an interactive DevTools Sources panel UI.)*
- **Independent Multi-Path Contexts (`--crawl-path` & `--probe-path`)**: Preserves original source-page / target path context (never flattening everything to `/`) while letting you test additional base prefixes (e.g., `/secure`, `/portal`, `/admin`) independently across crawl and probe results.
- **Multi-Probe Soft-404 & Wildcard Calibration**: Probes random file, trailing-slash directory, and extension targets before scanning, catching custom 404 templates, catch-all redirects, and dynamic error pages without hiding real endpoints.
- **Adaptive Rate Control**: Understands `429`/`503` `Retry-After` headers and consecutive timeouts, scaling down and recovering gradually rather than flooding a struggling target.

### 4. Built-In Post-Discovery Recon Suite & 6 Modes in One Tool
Instead of piping output between five unrelated scripts, PathPlunderer executes the full recon chain automatically when requested:
- **Probe (ON by default, disable via `--no-probe`)**: Checks a curated, categorized sensitive-file collection (`env_and_config`, `deployment_and_framework`, `source_control`, `backups_and_archives`, `api_and_schema`, `debug_and_diagnostics`, `app_metadata`) across all discovered non-listing directories (capped safely at 100 directories) plus asset-derived paths, labeling `dir:` and `file:` in results.
- **`--bypass-403` / `--bypass-only`**: Runs 100+ path, encoding, method, IIS/Tomcat/Spring Boot, and CDN header bypass variations automatically on `403` hits.
- **Live Simultaneous Crawl-Time Analysis**: As each response, asset, source map, `sourcesContent` file, probe hit, or browser Sources resource arrives, PathPlunderer immediately runs **endpoint/asset discovery, secrets detection, passive vulnerable-parameter detection, and JS library version detection** concurrently in real time (zero duplicate re-analysis; prints `[SECRET]`, `[VULN-PARAM]`, and `[JS-VERSION]` live while crawling).
- **Default-ON JS Library & Framework Version Detection (disable ONLY via `--no-js-versions`)**: Automatically detects versions of **jQuery, jQuery UI, jQuery Migrate, Angular, AngularJS, React, React DOM, Next.js, Nuxt.js, Vue.js, Bootstrap, Lodash, Moment.js, Axios, Popper.js, D3.js, Chart.js, Handlebars, DOMPurify, CryptoJS, Socket.IO, Three.js, HTMX, Alpine.js, Svelte, DataTables, TinyMCE, CKEditor, and more** from filenames, CDN URLs, banners, runtime properties, HTML `ng-version`/`<meta name="generator">`, `package.json`, and source-map `node_modules/<pkg>@<ver>` paths — always reporting the **exact file and line number** (exported in JSON as `js_versions` / `js_versions_summary`).
- **Default-ON Passive Vulnerable-Parameter Audit (disable ONLY via `--no-vuln-params`)**: Automatically analyzes crawled pages, HTML `<form>` & `htmx` attributes, JS/TS `fetch`/`Request`/`axios`/`HttpClient`/`ky`/`jQuery`/`XHR`/`URLSearchParams`/`GraphQL` calls (brace-balanced, comment-masked, ES6 shorthand & nested JSON aware), OpenAPI/Swagger specs (with `$ref`, `allOf`/`oneOf`/`anyOf` & exact line numbers), **headless browser Sources**, and **recovered source-map `sourcesContent`** (even with `--no-secrets`) across all HTTP methods (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, etc.) — flagging candidate parameters for **`XSS`, `SQLi`, `SSRF`, `LFI/Path Traversal`, `Open Redirect`, `IDOR/BOLA`, `CMDi`, `SSTI`, `XXE`, and `Auth/Privilege`** with exact `source_file:line` provenance and zero exploit payloads or extra HTTP requests.
- **`--crawl-secrets-only`**: Skips wordlist dirbusting, sensitive-file probing, 403 bypass, param-mine, and Wayback — runs only recursive crawling (`robots.txt`, `*sitemap*`, HTML/JS/TS/CSS/imports, source maps), headless browser Sources discovery (unless `--no-browser`), passive secrets detection, and default-ON passive vulnerable-parameter detection (unless `--no-vuln-params`).
- **`--param-mine` (OFF by default)**: Collects **all** parameters across **all** HTTP methods (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, `HEADER`) from crawled files, **browser Sources**, and source maps — explicitly reporting **method, file, and line** — and then runs safe active differential probing (`GET`, `POST` form, `POST` JSON, `HEADER`) with cache-busters and reflection detection.
- **Enhanced Passive Secrets Engine (ON by default, disable via `--no-secrets`)**: Scans responses, linked `.js`/`.mjs`/`.cjs`/`.ts`/`.tsx`/`.jsx`/`.map`/`.json`/`.css`/`.env`/`.yaml`/config assets (strictly same-origin by default), and source-map `sourcesContent` with zero external key-validation calls:
  - Context-classified **Google API / Maps / Gemini / OAuth** keys and **Firebase** client configuration (`public_config`, `info`) vs. credentials (`Firebase Credential`, `Firebase Server Key`).
  - **Hardcoded AES Key & IV correlation** for CryptoJS (including obfuscated/minified `n().enc.Utf8.parse(...)` & `n().AES.encrypt(..., { iv, mode: CBC, padding: Pkcs7 })`), Node `createCipheriv`/`createDecipheriv`, Java `SecretKeySpec`/`IvParameterSpec`, Python `AES.new`, and PHP `openssl_encrypt`/`openssl_decrypt` — without flagging arbitrary 16/24/32-char strings.
  - **Low-FP username, password & email detection** using meaningful variable names (`db_user`, `smtp_username`, `spring.datasource.username`, `username` paired with credential context, etc.), placeholder/prose/code-reference/i18n filtering, and Shannon entropy + character-class confidence scoring.
  - **Safe single-pass Base64 inspection**: Detects and decodes `Basic <base64>`, `Authorization: Bearer|Token|ApiKey <base64>`, `atob`, `Base64.parse`, `Buffer.from(..., "base64")`, text/JSON `data:*;base64,...` URIs, quoted `"<base64>"`, and bounded standalone standard/URL-safe Base64 literals — classifying inner secret hits & Basic Auth as `encoded_secret` and other readable Base64 payloads as `encoded_data` while preserving original `encoded_value`, source file, and line number with zero recursive decode loops.
  - **Location-aware deduplication**: Retains the same secret when found on different lines or in different files; suppresses exact duplicates only on the same line in the same file.
  - **Redacted console/log output** showing type, confidence, classification, `source_file:line`, and detection method (full structured metadata kept in JSON reports).
- **Default HTTP Status Codes (`200-399,401,403,500-599`)**: Displays all 2xx, all 3xx, `401`, `403`, and all 5xx responses by default across dirbusting, crawling, and probing; override anytime with `-s/--status-codes`.
- **`--wayback`**: Surfaces archived URLs via the Wayback CDX API with optional live verification.
- **Six Built-In Modes (`dir`, `subdomain`, `vhost`, `fuzz`, `cloud`, `xmlrpc`)** + **73 bundled wordlists** inside `Wordlists/` (`common.txt` loads automatically when `-w` is omitted).

### 5. Bundled Wordlists Everywhere & `loxs`-Style `Tab` CLI Selector (`-w ?` / `--cw` / `--wordlists`)
Unlike tools that force you to memorize SecLists paths on disk every scan:
- **Works From Any Directory On Any OS**: All 73 curated wordlists ship directly inside the installed package (`site-packages/pathplunderer/Wordlists/`) — running `pathplunderer -m dir -u https://target.com` or `-w big.txt` / `-w common.txt` works cleanly from `/tmp`, `~`, or `C:\` on Linux, Windows, and macOS without `"common.txt not found"` errors.
- **Interactive Wordlist Menu, `--cw quick` Preset & `Tab`-Key Suggestions (`prompt_toolkit`)**: Inspired by [`coffinxp/loxs`](https://github.com/coffinxp/loxs), use `-w ?` or `--cw` / `--choose-wordlist` to pick interactively with `Tab` dropdown suggestions showing all 73 bundled wordlists + filesystem paths (`~/`, `/`, `.\`). In `dir` mode, pass **`--cw quick`** to load a deduplicated combined wordlist from the medium RAFT lists (`raft-medium-directories.txt`, `raft-medium-files.txt`, `raft-medium-words.txt` — `small.txt` removed from quick/recommended selection).
- **One-Command Catalog Browser**: Run `pathplunderer --wordlists` anywhere to inspect all 73 bundled lists grouped by category.

### Side-by-Side Comparison

| Capability | PathPlunderer v4.4.0 | Gobuster | Dirsearch | ffuf | Feroxbuster |
|---|---|---|---|---|---|
| **Headless Browser Sources Discovery** (CDP / Playwright, dynamic chunks & workers) | ✅ Default ON (`--no-browser`) | ❌ | ❌ | ❌ | ❌ |
| **Source-Map Discovery & TS/TSX Recovery** (`sourcesContent` + fallback) | ✅ Default ON (`--no-sourcemaps`) | ❌ | ❌ | ❌ | ❌ |
| **Live Recursive Crawling** (`robots.txt`, `*sitemap*`, HTML/JS/TS/CSS/imports) | ✅ Default ON | ❌ | ⚠️ Basic | ❌ | ✅ Link extraction |
| **All-Directory Sensitive-File Probing** (curated `KNOWN_PATHS`) | ✅ Default ON (`--no-probe`) | ❌ | ❌ | ❌ | ❌ |
| **Passive Secrets Scanning** (API/Firebase/AES Key+IV/Base64/usernames/passwords) | ✅ Default ON (`--no-secrets`) | ❌ | ❌ | ❌ | ❌ |
| **Passive Vulnerable-Parameter Audit** (XSS/SQLi/SSRF/LFI/Redirect/IDOR/CMDi/SSTI/XXE/Auth across all HTTP methods + browser Sources & source maps) | ✅ Default ON (`--no-vuln-params`) | ❌ | ❌ | ❌ | ❌ |
| **Live JS Library Version Detection** (jQuery, Angular, Next.js, React, Vue, etc. with exact file:line) | ✅ Default ON (`--no-js-versions`) | ❌ | ❌ | ❌ | ❌ |
| **Soft-404 / Wildcard Filtering & `429`/`503` Backoff** | ✅ Built-in | ⚠️ Basic | ✅ Built-in | ⚠️ Auto-calibrate | ✅ Auto-calibrate |
| **403 Bypass, Param Miner, Wayback & Open Dir Listing** | ✅ Built-in | ❌ | ❌ | ❌ | ❌ |
| **Interactive `Ctrl+C` Control & Smart Static-Skip** | ✅ Skip dir / quit / continue | ❌ Aborts | ⚠️ Pause / quit | ❌ Aborts | ⚠️ Cancel / menu |
| **73 Bundled Wordlists & Interactive Selector** (`--cw quick` preset) | ✅ Built-in | ❌ Manual | ⚠️ Minimal | ❌ Manual | ❌ Manual |
| **Multi-Mode Suite** (`dir`, `subdomain`, `vhost`, `fuzz`, `cloud`, `xmlrpc`) | ✅ All 6 | ⚠️ Subdomain/VHost/S3 | ❌ Dir only | ⚠️ Fuzzer | ❌ Dir only |

---

## ⚡ Installation & Updating

PathPlunderer runs on **Linux, Windows, and macOS** (Python `3.8+`) and supports **two workflows**: running directly from `PathPlunderer.py` or installing globally as `pathplunderer` via `setup.py` / `pip`.

### Option 1 — Run Directly (`PathPlunderer.py`)

Best for portable folder checkouts and quick runs without modifying system packages.

**Linux / macOS:**
```bash
git clone https://github.com/VictorAzariah/PathPlunderer.git
cd PathPlunderer

# Recommended: isolated virtual environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Or system-wide on modern Linux distros (Kali / Debian 12+ / Ubuntu 23.04+ PEP 668):
pip install -r requirements.txt --break-system-packages

python3 PathPlunderer.py --help
```

**Windows (PowerShell / CMD):**
```powershell
git clone https://github.com/VictorAzariah/PathPlunderer.git
cd PathPlunderer
pip install -r requirements.txt
python PathPlunderer.py --help
```

### Option 2 — Install Globally via `setup.py` / `pip` (`pathplunderer` CLI)

Installs the `pathplunderer` console command, modular package, and bundled `Wordlists/` so you can run `pathplunderer` from **any directory**.

**Linux (Kali / Debian / Ubuntu / Arch):**
```bash
git clone https://github.com/VictorAzariah/PathPlunderer.git
cd PathPlunderer

# On Kali / Debian 12+ / Ubuntu 23.04+ (PEP 668 externally-managed environments):
pip install . --break-system-packages

# Or editable install inside a virtualenv / dev environment:
pip install -e . --break-system-packages

# Or isolated via pipx:
pipx install .

# Verify installation from anywhere:
pathplunderer --version
pathplunderer -m dir -u https://target.com
```

**Windows (PowerShell / CMD):**
```powershell
git clone https://github.com/VictorAzariah/PathPlunderer.git
cd PathPlunderer
pip install .
# Or legacy setuptools install:
python setup.py install

# Run from any folder:
pathplunderer --version
pathplunderer -m dir -u https://target.com
# Or as a Python module:
python -m pathplunderer -m dir -u https://target.com
```

> **Dependencies:** `requests` · `colorama` · `tqdm` · `dnspython` · `urllib3` · `prompt_toolkit` (optional UI packages degrade cleanly when absent).
>
> **Headless Browser Sources Discovery Dependencies:** Zero extra Python packages are required when **Chromium / Google Chrome / Microsoft Edge** is already installed locally (uses PathPlunderer's built-in loopback CDP client). Alternatively, install optional **Playwright** support:
> ```bash
> pip install ".[browser]"        # or: pip install playwright
> playwright install chromium
> ```

### Keeping PathPlunderer Updated (`--update`)

| Installation Type | Update Command | How It Updates Safely |
|---|---|---|
| Direct checkout (`git clone`) | `python PathPlunderer.py --update` | Pre-checks remote version; runs `git pull --ff-only` when tree is clean (refuses to overwrite uncommitted edits) |
| Direct ZIP folder (no `.git`) | `python PathPlunderer.py --update` | Downloads full modular release archive with rollback backup; blocks legacy single-file overwrites |
| Installed package (`Linux`) | `pathplunderer --update` *(or `python3 -m pathplunderer --update`)* | Upgrades via `pip` with **`--break-system-packages` included automatically on Linux** (falls back cleanly on older `pip < 23.0.1` or `--user` permission errors) |
| Installed package (`Windows`) | `python -m pathplunderer --update` | Upgrades cleanly via `pip` without Windows `.exe` file-lock conflicts |

---

## 📖 Complete Usage Guides

```text
# Show general help and mode list:
pathplunderer --help                 # or: python PathPlunderer.py --help

# Show mode-specific options and examples:
pathplunderer -m <mode> --help       # dir | subdomain | vhost | fuzz | cloud | xmlrpc
```

### Interactive `Ctrl+C` Control (`dir` Mode)

While running directory busting or post-discovery phases (`Probe`, `Param Mining`, `403 Bypass`, `List-Dir`, `Secrets`, `Wayback`), pressing `Ctrl+C` pauses workers cleanly without progress bar corruption:

```text
  [!] Ctrl+C detected while scanning directory: https://target.com/uploads/ (2 queued dir(s) remaining)
      [s] Skip this directory  (move to next dir / phase)
      [q] Stop scan completely (save results & exit)
      [c] Continue current scan
  Choice [s/q/c]:
```

- Enter **`s`** to abort only `/uploads/` (or the active phase) and jump straight into the next queued directory.
- Enter **`q`** (or press **`Ctrl+C` twice**) to stop the entire scan immediately while preserving `-o`/`--json`/`--jsonl`/`--csv` outputs and `--save-state` checkpoints.
- Enter **`c`** to resume right where it paused without dropping any entries.

### Interactive Wordlist Selector & Cross-Directory Usage (`--cw` / `-w ?` / `--wordlists`)

After installing PathPlunderer via `pip` / `setup.py`, all 73 bundled wordlists are packaged directly inside the installed library so `pathplunderer` works from **any working directory** on **Linux, Windows, and macOS**:

- **Zero-config default:** Running `pathplunderer -m dir -u https://target.com` from any folder automatically resolves installed `common.txt` (even in Git Bash or non-TTY shells).
- **Use bundled names anywhere:** Pass bare names like `-w big.txt`, `-w raft-large-words.txt`, or `-w subdomains-top1million-5000.txt` from any directory.
- **Browse bundled lists:** Run `pathplunderer --wordlists` to view all 73 categorized wordlists with entry counts and file sizes.
- **Interactive chooser (inspired by [`coffinxp/loxs`](https://github.com/coffinxp/loxs)):** Pass `-w ?` or `--cw` / `--choose-wordlist` in any mode (or omit `-w` interactively in `subdomain`, `vhost`, `fuzz`, or `-P` in `xmlrpc`) to pick from mode-recommended lists, expand all 73 lists (`a`), search (`/keyword`), or enter/Tab-complete a custom path (`p`, with `prompt_toolkit` / `readline` Tab completion):

```bash
# List all bundled wordlists from anywhere
pathplunderer --wordlists

# Interactively pick or Tab-complete a wordlist before scanning
pathplunderer -m dir -u https://target.com -w ?
pathplunderer -m subdomain --domain target.com --cw

# Use the curated medium RAFT quick preset in dir mode (excludes small.txt)
pathplunderer -m dir -u https://target.com --cw quick
```

---

### 1. 🗂️ Directory & Crawl Mode (`-m dir`)

#### Output Format
Fixed-width columns displaying HTTP status, method, line/word/byte counts, URL, redirect target, discovery tag, content type, source page, and depth:

```text
  200  GET     65l     877w    5266c  https://target.com/login.php
  301  GET      2l      28w     169c  https://target.com/admin  → https://target.com/admin/
  200  GET     18l     120w    1842c  https://target.com/api/v1/users  [CRAWL | ct:application/json | src:https://target.com/app.js | depth:1]
  200  GET     14l      95w    1024c  https://target.com/robots-page  [CRAWL | ROBOTS | via:robots:base | src:https://target.com/robots.txt | depth:1]
  200  CDP     42l     310w    4820c  https://target.com/assets/chunk.mjs  [BROWSER | DEBUGGER | Script | via:browser_debugger]
  200  GET      4l      12w     198c  https://target.com/api/v2/orders  [CRAWL | BROWSER-API | via:browser_endpoint | src:https://target.com/assets/chunk.mjs | depth:1]
  403  GET      0l       0w       0c  https://target.com/internal/config.json  [PROBE | dir:/internal/ | file:config.json]
```

When headless browser discovery and secrets detection run, PathPlunderer also prints dynamic summary counters (derived from actual findings, with redacted secret previews):

```text
  [Browser Discovery]
  Browser Engine          : Chromium CDP (Headless — ...) (completed)
  Resources Discovered    : ...
  Resources Retrieved     : ...
  JavaScript Sources      : ...
  Source Maps Found       : ...
  Source Maps Parsed      : ...
  Original Sources Found  : ...
  Endpoints Extracted     : ...
  Resources Analyzed      : ...

  [Secrets Detection]
  API Keys                : ...
  Hardcoded Usernames     : ...
  Potential Passwords     : ...
  AES Key/IV Findings     : ...
  Firebase Configurations : ...
  Base64 Findings         : ...

  [Potential Vulnerable Parameters] (passive heuristic — not confirmed vulns)
  Total Candidates        : ...
  XSS / SQLi / SSRF / ... : ...
  HTTP Methods            : DELETE=..., GET=..., PATCH=..., POST=..., PUT=...
```

#### Scan Phases

| # | Phase | Trigger | Description |
|---|---|---|---|
| 1 | Calibration | Always | Auto scheme/redirect detection, latency sizing, multi-probe wildcard & soft-404 calibration |
| 2 | Dir Scan | Always | Concurrent wordlist × extension enumeration (`Wordlists/common.txt` by default) |
| 3 | Rescans | `-g`, `-E`, `--links` | Re-scans discovered paths with harvested words or extensions |
| 4 | Live Crawler | Always (off via `--no-crawl`) | Concurrent queue crawling HTML, JS/TS/CSS assets & imports, source maps (off via `--no-sourcemaps`), `robots.txt`, and `*sitemap*` files |
| 5 | Browser Sources | Always (off via `--no-browser`) | Headless Chromium/Edge CDP (or Playwright) resource tree, parsed JS, dynamic chunks, workers/frames & source-map original source recovery |
| 6 | Probe | Always (off via `--no-probe`) | Probes curated categorized sensitive files across all discovered directories & `--probe-path` contexts, feeding hits back into live crawling & analysis |
| 7 | Listing Check | `--list-dir` | `HEAD`-verifies items inside open directory listings |
| 8 | Param Miner | `--param-mine` (OFF by default) | Collects all params across all HTTP methods (with method, file & line, incl. browser Sources & source maps) + safe active GET/POST/JSON/Header probing |
| 9 | 403 Bypass | `--bypass-403` / `--bypass-only` | Tests 100+ path/encoding/method/header bypass techniques |
| 10 | Secrets | Always (off via `--no-secrets`) | Passive detection: cloud/API keys, Firebase config vs creds, AES key/IV, Base64, passwords/emails, browser & source-map `sourcesContent` (location-aware dedup) |
| 11 | Vuln Params | Always (off via `--no-vuln-params`) | Passive cross-method audit (incl. browser Sources & source maps): XSS, SQLi, SSRF, LFI, Open Redirect, IDOR/BOLA, CMDi, SSTI, XXE & Auth/Privilege (no exploit payloads) |
| 12 | Wayback | `--wayback` / `--wayback-only` | Queries Wayback Machine CDX API for historical endpoints |

#### Essential Examples

```bash
# Quick default scan (smart recursion + live crawl + headless browser Sources + source maps + probe + secrets + vuln-params + common.txt)
pathplunderer -m dir -u https://target.com

# Quick RAFT-medium preset (excludes small.txt, deduplicates entries)
pathplunderer -m dir -u https://target.com --cw quick

# Tune headless browser settling wait, timeout, resource limit, and sitemap-index depth
pathplunderer -m dir -u https://target.com --browser-settle 3.0 --browser-timeout 30 --max-browser-resources 300 --max-sitemap-depth 5

# Crawl and find secrets + passive vuln params (skips dirbust, probe, 403 bypass, param-mine, Wayback)
pathplunderer -m dir -u https://target.com --crawl-secrets-only

# Disable default-ON browser discovery, probe, secrets, vuln-params, or source-map inspection
# (legacy --browser-assets alias is still accepted; last flag wins with --no-browser)
pathplunderer -m dir -u https://target.com --no-browser --no-probe --no-secrets --no-vuln-params --no-js-versions --no-sourcemaps

# Custom status-code filter (overrides default 200-399,401,403,500-599 across dirbust, crawl & probe)
pathplunderer -m dir -u https://target.com -s 200,301,403

# Custom wordlist + extensions + aggressive thread count
pathplunderer -m dir -u https://target.com -w Wordlists/directory-list-2.3-medium.txt -x php,bak,zip,json -t 80

# Thorough recon scan (smart word/backup discovery + extensions + param-mine + 403 bypass; probe & secrets already ON)
pathplunderer -m dir -u https://target.com -x php --thorough --bypass-403 --wp-detect
```

#### Independent Multi-Path Contexts (`--crawl-path` & `--probe-path`)

PathPlunderer keeps endpoints in their **original source-page / target directory context** by default. You can independently check additional path prefixes for crawled or probed endpoints without overwriting the original paths:

```bash
# Check crawled links at the original discovered location + /secure and /portal
pathplunderer -m dir -u https://example.com/app/ \
    --crawl-path /secure \
    --crawl-path /portal

# Check probed sensitive paths across discovered dirs + /admin and /internal
pathplunderer -m dir -u https://example.com \
    --probe-path /admin \
    --probe-path /internal

# Combine both independently with case-sensitive path tracking and recursion debugging
pathplunderer -m dir -u https://example.com/app/ \
    --crawl-path /secure \
    --probe-path /admin \
    --case-sensitive-paths \
    --debug-recursion
```

#### Recursion, Directory Listings & Noise Filtering

```bash
# Smart recursion (default): skips /images/, /css/, /fonts/, /static/, etc. and deduplicates /Admin/ vs /admin/
pathplunderer -m dir -u https://target.com -w Wordlists/big.txt --depth 4

# Full recursion into EVERY directory (including static folders)
pathplunderer -m dir -u https://target.com -w Wordlists/big.txt --recurse

# Flat scan (disable recursion entirely)
pathplunderer -m dir -u https://target.com --no-recurse

# Open directory listings: auto-detected & parsed passively; add --list-dir to HEAD-check every item
pathplunderer -m dir -u https://target.com --list-dir

# Filter out soft-404 / repetitive noise by size, words, lines, regex, or reference URL similarity
pathplunderer -m dir -u https://target.com -S 4242 -W 120 -Xr "Page Not Found"
pathplunderer -m dir -u https://target.com --filter-similar-to https://target.com/does-not-exist
```

#### Post-Discovery Recon, Rate Limiting, Proxy, Exports & Resume

```bash
# Collect ALL params across ALL methods (method + file + line, incl. browser Sources) + safe active probing
pathplunderer -m dir -u https://target.com --param-mine

# 403 Bypass only on specific URLs (skips wordlist scan)
pathplunderer -m dir -u https://target.com/admin --bypass-only --bypass-urls https://target.com/internal

# Wayback CDX historical check (live filter or passive --wayback-all dump)
pathplunderer -m dir -u https://target.com --wayback --wayback-filter-status 200,301,403
pathplunderer -m dir -u https://target.com --wayback-only --wayback-all -o wayback.txt

# Gentle scanning against strict WAFs + Burp Suite proxying & hit replay
pathplunderer -m dir -u https://target.com --rate-limit 25 --delay 0.1 --auto-throttle --burp --replay-proxy http://127.0.0.1:8080

# Export JSON (requires -o; includes secrets_summary + vuln_params_summary + browser_discovery), JSONL, CSV + dedup-safe save/resume state
pathplunderer -m dir -u https://target.com -o scan.txt --json --jsonl endpoints.jsonl --csv endpoints.csv --save-state state.json
pathplunderer -m dir -u https://target.com --resume state.json --save-state state.json
```

---

### 2. 🌐 Subdomain Mode (`-m subdomain`)

Multi-threaded DNS enumeration supporting custom resolvers (`udp`/`tcp`), IPv4/IPv6 nameserver validation, CNAME inspection, and wildcard DNS checking.

```bash
pathplunderer -m subdomain --domain target.com -w Wordlists/subdomains-top1million-5000.txt --resolver 8.8.8.8 --check-cname -t 100 -o subs.txt

# TCP DNS resolution with higher timeout & wildcard override
pathplunderer -m subdomain --domain target.com -w Wordlists/subdomains-top1million-20000.txt --resolver 1.1.1.1:53 --protocol tcp --dns-timeout 3 --wildcard
```

---

### 3. 🖥️ Virtual Host Mode (`-m vhost`)

Brute-forces virtual hosts via `Host:` header injection with baseline calibration and hostname-length noise filtering (`--xh`).

```bash
# Append domain to wordlist words (e.g., dev -> dev.target.htb)
pathplunderer -m vhost -u http://10.10.11.100 -w Wordlists/vhosts.txt --domain target.htb --append-domain --xh

# Filter baseline noise by size and status
pathplunderer -m vhost -u https://10.10.10.5 -w Wordlists/subdomains-top1million-5000.txt --domain target.htb --append-domain --xs 4242 --xl 302
```

---

### 4. 🎯 Fuzzer Mode (`-m fuzz`)

Replaces the `FUZZ` placeholder anywhere in URL paths, query strings, raw/form/JSON bodies, headers (`-H`), or cookies (`-c`).

```bash
# API path fuzzing
pathplunderer -m fuzz -u "https://api.target.com/v1/FUZZ" -w Wordlists/api-endpoints.txt -b 404,400

# URL-encoded POST body fuzzing
pathplunderer -m fuzz -u "https://target.com/login" --data-urlencoded "user=admin&password=FUZZ" -w payloads.txt -b 401

# JSON POST body fuzzing (auto-sets Content-Type: application/json and POST)
pathplunderer -m fuzz -u "https://api.target.com/auth" --data-json '{"user":"admin","token":"FUZZ"}' -w tokens.txt -b 401,403

# Header & Cookie fuzzing
pathplunderer -m fuzz -u "https://target.com/api" -H "X-Api-Version: FUZZ" -c "role=FUZZ" -w Wordlists/fuzz-Bo0oM.txt
```

---

### 5. ☁️ Multi-Cloud Enumeration Mode (`-m cloud`)

Generates keyword mutations and enumerates public/private storage assets across **AWS S3**, **GCP Storage / Firebase / App Engine**, and **Azure Blob + DNS CNAME** (reporting `OPEN`, `PRIVATE`, and `DNS-EXISTS`).

```bash
# Enumerate S3, GCP, and Azure with built-in/Wordlists mutations
pathplunderer -m cloud -k acmecorp -k acme

# Custom mutations file, custom DNS resolver for Azure, CSV output, skipping AWS
pathplunderer -m cloud -kf keywords.txt -M Wordlists/cloud_mutations.txt -ns 8.8.8.8 --disable-aws -l cloud.csv -f csv

# Exact keywords only (no mutations)
pathplunderer -m cloud -k acmecorp --quickscan
```

---

### 6. 🔑 WordPress XML-RPC Mode (`-m xmlrpc`)

Tests credentials against WordPress `xmlrpc.php` via `wp.getUsersBlogs` with proper XML entity escaping, UTF-8 handling, `POST` preservation across `301`/`302` redirects, whitespace-preserving password reads, and diagnostic warnings (`403`, `405`, `429`, XML-RPC disabled). *Use only on authorized targets.*

```bash
# Single username + password list, stopping on first valid credential
pathplunderer -m xmlrpc -u https://target.com -U admin -P passwords.txt --stop-on-first -t 10

# Username file + Burp Suite inspection
pathplunderer -m xmlrpc -u https://target.com -U users.txt -P passwords.txt --burp -t 5 -o wp_creds.txt
```

---

## 📦 Modular Architecture (v4.4.0)

```text
PathPlunderer/
├── PathPlunderer.py            # Backwards-compatible CLI launcher & symbol facade
├── setup.py                    # Cross-platform package installer (`pathplunderer` CLI)
├── pyproject.toml              # PEP 517 build configuration
├── MANIFEST.in                 # Source/wheel package data manifest
├── pathplunderer/
│   ├── __main__.py             # `python -m pathplunderer` entrypoint
│   ├── version.py              # Version metadata (v4.4.0) & dual-mode self-update (with Linux --break-system-packages)
│   ├── cli.py                  # Per-mode CLI parsers, ANSI-aligned help screens & dispatcher
│   ├── config.py               # Wordlist, quick preset, pattern & cross-install Wordlists/ resolution
│   ├── wordlist_picker.py      # Bundled wordlist browser & loxs-inspired CLI selector
│   ├── constants.py            # Defaults, categorized KNOWN_PATHS, sitemap names & signatures
│   ├── output.py               # Banner, ANSI-aware help formatter, ScanResult & JSONL/CSV/JSON exports
│   ├── exceptions.py           # Typed configuration, dependency & connection errors
│   ├── core/
│   │   ├── url_utils.py        # Canonical URL normalization, multi-base robots/sitemap & context expansion
│   │   ├── deduplication.py    # Thread-safe endpoint, parse, report & redirect loop registry
│   │   ├── rate_limiter.py     # Global rate limiting, 429/503 Retry-After & timeout backoff
│   │   ├── http_client.py      # Thread-local sessions, pause/cancel hooks & bounded reads
│   │   ├── response_analyzer.py# Multi-probe soft-404/wildcard calibration & WP detection
│   │   ├── secrets.py          # Enhanced passive secrets, Firebase, AES key/IV, Base64 & location-aware dedup
│   │   └── validators.py       # Cross-mode input & option validation
│   └── modes/
│       ├── dir/                # scanner, recursion, crawler, browser_sources, asset_discovery, probe, directory_listing, filtering, smart_skip, endpoint_discovery, param_audit, js_versions, interrupt
│       ├── subdomain.py        # DNS subdomain enumeration
│       ├── vhost.py            # Virtual host discovery
│       ├── fuzz.py             # URL/body/header/cookie fuzzer
│       ├── cloud.py            # AWS S3, GCP & Azure enumeration
│       └── xmlrpc.py           # WordPress XML-RPC checker (UTF-8, XML-escaped, POST-redirect safe)
├── Wordlists/                  # 73 curated SecLists-based wordlists (`common.txt` auto-loaded)
├── tests/                      # 116 offline pytest tests using local HTTP fixtures & headless CDP
├── requirements.txt
├── README.md
├── CHANGELOG.md
└── LICENSE
```

---

## 📂 Bundled Wordlists

All 73 wordlists live in `Wordlists/` and are bundled when installed via `setup.py` / `pip`. `Wordlists/common.txt` is **auto-loaded** in `dir` mode when `-w` is omitted.

| 📄 File | 🎯 Best For |
|---|---|
| `Wordlists/common.txt` | Fast default scan (auto-loaded) |
| `Wordlists/small.txt` / `Wordlists/big.txt` | Quick or wide dir brute-force |
| `Wordlists/directory-list-2.3-small.txt` / `medium.txt` / `big.txt` | Classic DirBuster directory enumeration |
| `Wordlists/raft-medium-directories.txt` / `files.txt` / `words.txt` | `--cw quick` deduplicated preset (`small.txt` excluded) |
| `Wordlists/raft-large-words.txt` / `raft-large-directories.txt` | Wide RAFT directory & file discovery |
| `Wordlists/subdomains-top1million-5000.txt` / `20000.txt` / `110000.txt` | Subdomain brute-forcing |
| `Wordlists/vhosts.txt` | Virtual host discovery |
| `Wordlists/api-endpoints.txt` / `swagger.txt` / `graphql.txt` | API, OpenAPI & GraphQL fuzzing |
| `Wordlists/fuzz-Bo0oM.txt` | General fuzz payloads |
| `Wordlists/cloud_mutations.txt` | Cloud bucket keyword mutations |
| `Wordlists/wordpress.fuzz.txt` / `wp-plugins.fuzz.txt` / `Drupal.txt` / `SAP-wordlist.txt` | CMS & enterprise stack paths |

---

## 🧪 Automated Testing

Run the complete local-fixture `pytest` suite (zero live external targets hit):

```bash
python -m pytest tests
```

---

## ⚠️ Legal

For **authorized security testing only**. Ensure you have explicit written permission before scanning or testing any system. The author is not responsible for misuse.

---

<div align="center">
<i>PathPlunderer v4.4.0 · by Victor Azariah</i><br/>
<i>Inspired by gobuster · feroxbuster · loxs · cloud_enum · lazys3 · SecLists</i>
</div>
