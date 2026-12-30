"""JavaScript/TypeScript asset extraction, source-map parsing, and optional CDP resource enumeration.

All asset fetching and inspection remain strictly within the configured same-origin
target scope by default. Browser-loaded resource enumeration uses Playwright (if
installed) or a local headless Chromium/Chrome/Edge instance via Chrome DevTools
Protocol (CDP) over loopback WebSocket only when explicitly enabled (`--browser-assets`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ...constants import ASSET_EXTS, DEFAULT_MAX_SOURCEMAP_BYTES
from ...core.url_utils import canonicalize_url, resolve_url, same_origin, url_extension
from ...output import Fore, tqdm

# HTML script/link/preload/modulepreload extraction
_SCRIPT_SRC_RE = re.compile(
    r'<script\b[^>]*\bsrc\s*=\s*(?:"([^"<>]{1,500})"|\'([^\'<>]{1,500})\'|([^\s>]{1,500}))',
    re.IGNORECASE,
)
_INLINE_SCRIPT_RE = re.compile(
    r'<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>',
    re.IGNORECASE | re.DOTALL,
)
_LINK_HREF_RE = re.compile(
    r'<link\b[^>]*\bhref\s*=\s*(?:"([^"<>]{1,500})"|\'([^\'<>]{1,500})\'|([^\s>]{1,500}))',
    re.IGNORECASE,
)
_DATA_MAIN_RE = re.compile(
    r'\bdata-(?:main|src|module|bundle|entry)\s*=\s*(?:"([^"<>]{1,500})"|\'([^\'<>]{1,500})\')',
    re.IGNORECASE,
)

# JavaScript / TypeScript static imports, exports, CommonJS require, and dynamic imports
_JS_STATIC_IMPORT_RE = re.compile(
    r'\b(?:import|export)\s+(?:[^"\';{}()\r\n]{0,200}\bfrom\s+)?["\']([^"\'<>\r\n]{1,400})["\']'
)
_JS_DYNAMIC_IMPORT_RE = re.compile(
    r'(?:\bimport|System\.import|require)\s*\(\s*(?:"([^"\'<>\r\n]{1,400})"|\'([^\'<>\r\n]{1,400})\')'
)
_JS_ASSET_STR_RE = re.compile(
    r'["\']([A-Za-z0-9_./\-]{1,300}\.(?:js|mjs|cjs|jsx|ts|tsx|map|json|css)(?:\?[^"\'\s<>]{0,120})?)["\']'
)

# CSS imports
_CSS_IMPORT_RE = re.compile(
    r'@import\s+(?:url\(\s*)?["\']?([^"\'()\s;]{2,400})["\']?\s*\)?',
    re.IGNORECASE,
)

# Source-map references (//# sourceMappingURL=..., //@ sourceMappingURL=..., /*# sourceMappingURL=... */)
_SOURCEMAP_COMMENT_RE = re.compile(
    r'(?://[#@]|/\*[#@])\s*sourceMappingURL\s*=\s*([^\s*]+)',
    re.IGNORECASE,
)
_INLINE_SM_DATA_RE = re.compile(
    r'^data:application/json(?:;[^,]*)?;base64,(.+)$',
    re.IGNORECASE | re.DOTALL,
)

_BROWSER_BINARY_CANDIDATES_WIN = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
)
_BROWSER_BINARY_NAMES_POSIX = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "msedge",
)


@dataclass
class ParsedSourceMap:
    """Structured result of parsing a Source Map v3 (or indexed source map)."""

    map_url: str
    sources: List[str] = field(default_factory=list)
    sources_content: List[Tuple[str, str]] = field(default_factory=list)
    file: str = ""
    source_root: str = ""


def is_asset_url(url: str) -> bool:
    """Return True if URL path has a JS/TS/MAP/JSON/CSS asset extension."""
    return url_extension(url) in ASSET_EXTS


def is_js_or_css_asset(url: str) -> bool:
    """Return True if URL path is a script or stylesheet that can carry source maps."""
    return url_extension(url) in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css"}


def is_sourcemap_url(url: str) -> bool:
    """Return True if URL path ends in .map."""
    return url_extension(url) == ".map"


def extract_asset_references(
    base_url: str,
    body: str,
    *,
    same_origin_only: bool = True,
    content_type: str = "",
) -> List[Tuple[str, str, str]]:
    """Extract ``(resolved_url, raw_ref, asset_kind)`` tuples from HTML, JS/TS, or CSS.

    ``asset_kind`` is one of ``"script"``, ``"stylesheet"``, ``"import"``,
    ``"dynamic_import"``, ``"css_import"``, ``"asset_ref"``, or ``"sourcemap"``.
    """
    if not body:
        return []

    seen: Set[str] = set()
    refs: List[Tuple[str, str, str]] = []
    ct_low = (content_type or "").lower()
    ext = url_extension(base_url)

    def _add(raw_ref: str, kind: str) -> None:
        cleaned = (raw_ref or "").strip()
        if not cleaned or cleaned.startswith("data:") or cleaned.startswith("blob:"):
            return
        # Skip bare npm package specifiers (no '/', no '.', e.g. import React from 'react')
        if kind in ("import", "dynamic_import"):
            if not cleaned.startswith((".", "/", "http://", "https://", "//")):
                if url_extension(cleaned) not in ASSET_EXTS:
                    return
        resolved = resolve_url(base_url, cleaned)
        if not resolved:
            return
        if same_origin_only and not same_origin(resolved, base_url):
            return
        # Avoid blindly fetching relative bare '.ts' module imports without extension?
        # Keep only explicit asset extensions or URLs returned by script/link tags
        r_ext = url_extension(resolved)
        if kind in ("import", "dynamic_import") and not r_ext:
            # Common ES module path without extension: skip guessing unless path is explicitly .js/.mjs/.ts etc.
            return
        key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
        if key not in seen:
            seen.add(key)
            refs.append((resolved, cleaned, kind))

    is_html = "html" in ct_low or ext in (".html", ".htm", ".xhtml", ".shtml", ".php", ".asp", ".aspx", ".jsp", "")
    is_css = "css" in ct_low or ext == ".css"
    is_js = "javascript" in ct_low or ext in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")

    if is_html:
        for m in _SCRIPT_SRC_RE.finditer(body):
            _add(m.group(1) or m.group(2) or m.group(3) or "", "script")
        for m in _LINK_HREF_RE.finditer(body):
            _add(m.group(1) or m.group(2) or m.group(3) or "", "stylesheet")
        for m in _DATA_MAIN_RE.finditer(body):
            _add(m.group(1) or m.group(2) or "", "script")
        # Scan inline <script> blocks for static/dynamic imports and asset strings
        for sm in _INLINE_SCRIPT_RE.finditer(body):
            script_code = sm.group(1) or ""
            for im in _JS_STATIC_IMPORT_RE.finditer(script_code):
                _add(im.group(1), "import")
            for dm in _JS_DYNAMIC_IMPORT_RE.finditer(script_code):
                _add(dm.group(1) or dm.group(2) or "", "dynamic_import")
            for am in _JS_ASSET_STR_RE.finditer(script_code):
                _add(am.group(1), "asset_ref")

    if is_css:
        for m in _CSS_IMPORT_RE.finditer(body):
            _add(m.group(1), "css_import")

    if is_js:
        for im in _JS_STATIC_IMPORT_RE.finditer(body):
            _add(im.group(1), "import")
        for dm in _JS_DYNAMIC_IMPORT_RE.finditer(body):
            _add(dm.group(1) or dm.group(2) or "", "dynamic_import")
        for am in _JS_ASSET_STR_RE.finditer(body):
            _add(am.group(1), "asset_ref")

    return refs


def extract_sourcemap_refs(
    asset_url: str,
    body: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    same_origin_only: bool = True,
) -> Tuple[List[str], List[str]]:
    """Return ``(external_map_urls, inline_data_uris)`` discovered from headers and source comments."""
    external_urls: List[str] = []
    inline_uris: List[str] = []
    seen_ext: Set[str] = set()
    seen_inline: Set[str] = set()

    raw_candidates: List[str] = []
    if headers:
        for hdr_name in ("SourceMap", "X-SourceMap", "sourcemap", "x-sourcemap"):
            val = headers.get(hdr_name)
            if val:
                raw_candidates.append(val.strip())

    if body and "sourceMappingURL" in body:
        for m in _SOURCEMAP_COMMENT_RE.finditer(body):
            val = m.group(1).strip().strip("\"'")
            if val:
                raw_candidates.append(val)

    for raw in raw_candidates:
        if raw.lower().startswith("data:application/json"):
            if raw not in seen_inline:
                seen_inline.add(raw)
                inline_uris.append(raw)
            continue
        resolved = resolve_url(asset_url, raw)
        if not resolved:
            continue
        if same_origin_only and not same_origin(resolved, asset_url):
            continue
        key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
        if key not in seen_ext:
            seen_ext.add(key)
            external_urls.append(resolved)

    return external_urls, inline_uris


def decode_inline_sourcemap(
    data_uri: str,
    *,
    max_bytes: int = DEFAULT_MAX_SOURCEMAP_BYTES,
) -> Optional[str]:
    """Safely decode an inline base64 JSON source map data URI with size capping."""
    m = _INLINE_SM_DATA_RE.match((data_uri or "").strip())
    if not m:
        return None
    b64_payload = m.group(1).strip()
    if len(b64_payload) > int(max_bytes * 1.4):
        return None
    try:
        raw = base64.b64decode(b64_payload, validate=False)
    except Exception:
        return None
    if len(raw) > max_bytes:
        return None
    try:
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


def _normalize_source_path(source_root: str, src_path: str) -> str:
    cleaned = (src_path or "").strip()
    if not cleaned:
        return "unknown"
    if source_root:
        root = source_root.rstrip("/")
        if not cleaned.startswith((root, "webpack://", "http://", "https://", "/")):
            cleaned = f"{root}/{cleaned.lstrip('/')}"
    return cleaned


def parse_sourcemap_json(
    map_url: str,
    raw_text: str,
    *,
    max_bytes: int = DEFAULT_MAX_SOURCEMAP_BYTES,
) -> Optional[ParsedSourceMap]:
    """Parse Source Map v3 or indexed source map JSON safely; returns None if invalid/oversized."""
    if not raw_text or len(raw_text.encode("utf-8", errors="ignore")) > max_bytes:
        return None
    try:
        payload = json.loads(raw_text)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("version") != 3 and "sources" not in payload and "sections" not in payload:
        return None

    parsed = ParsedSourceMap(
        map_url=map_url,
        file=str(payload.get("file") or ""),
        source_root=str(payload.get("sourceRoot") or ""),
    )
    seen_sources: Set[str] = set()

    def _consume_map_obj(obj: Dict[str, Any]) -> None:
        s_root = str(obj.get("sourceRoot") or parsed.source_root or "")
        raw_sources = obj.get("sources")
        raw_contents = obj.get("sourcesContent")
        if not isinstance(raw_sources, list):
            return
        for idx, item in enumerate(raw_sources):
            if not isinstance(item, str):
                continue
            norm_path = _normalize_source_path(s_root, item)
            if norm_path not in seen_sources:
                seen_sources.add(norm_path)
                parsed.sources.append(norm_path)
            if isinstance(raw_contents, list) and idx < len(raw_contents):
                content = raw_contents[idx]
                if isinstance(content, str) and content:
                    parsed.sources_content.append((norm_path, content))

    _consume_map_obj(payload)
    sections = payload.get("sections")
    if isinstance(sections, list):
        for sec in sections:
            if isinstance(sec, dict) and isinstance(sec.get("map"), dict):
                _consume_map_obj(sec["map"])

    if not parsed.sources and not parsed.sources_content:
        return None
    return parsed


def _find_chromium_binary() -> Optional[str]:
    """Locate a locally installed Chrome, Chromium, or Microsoft Edge executable."""
    for name in _BROWSER_BINARY_NAMES_POSIX:
        found = shutil.which(name)
        if found:
            return found
    if os.name == "nt":
        for win_path in _BROWSER_BINARY_CANDIDATES_WIN:
            if Path(win_path).is_file():
                return win_path
        for exe in ("msedge.exe", "chrome.exe"):
            found = shutil.which(exe)
            if found:
                return found
    else:
        mac_paths = (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        )
        for mp in mac_paths:
            if Path(mp).is_file():
                return mp
    return None


def _cdp_ws_send(sock: socket.socket, payload: Dict[str, Any]) -> None:
    """Send a masked RFC 6455 text frame to a localhost CDP WebSocket endpoint."""
    data = json.dumps(payload).encode("utf-8")
    mask = os.urandom(4)
    header = bytearray([0x81])
    length = len(data)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.sendall(bytes(header) + masked)


def _cdp_ws_recv(sock: socket.socket) -> Optional[str]:
    """Read one RFC 6455 text frame from a localhost CDP WebSocket endpoint."""
    def _read_exact(n: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    hdr = _read_exact(2)
    if not hdr:
        return None
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    length = hdr[1] & 0x7F
    if length == 126:
        ext = _read_exact(2)
        if not ext:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _read_exact(8)
        if not ext:
            return None
        length = struct.unpack("!Q", ext)[0]
    if length > 8 * 1024 * 1024:
        return None
    mask = _read_exact(4) if masked else b""
    body = _read_exact(length)
    if body is None:
        return None
    if masked and mask:
        body = bytes(b ^ mask[i % 4] for i, b in enumerate(body))
    if opcode == 0x8:  # close
        return None
    if opcode != 0x1:
        return ""
    return body.decode("utf-8", errors="replace")


def _enumerate_via_cdp(
    target_url: str,
    *,
    timeout: float = 15.0,
    same_origin_only: bool = True,
) -> Tuple[List[str], Optional[str]]:
    """Launch isolated headless Chromium/Edge and collect loaded resource URLs via CDP."""
    browser = _find_chromium_binary()
    if not browser:
        return [], "No local Chromium/Chrome/Edge binary or Playwright installation found."

    tmp_profile = tempfile.mkdtemp(prefix="pp_cdp_")
    proc: Optional[subprocess.Popen[bytes]] = None
    sock: Optional[socket.socket] = None
    try:
        proc = subprocess.Popen(
            [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-extensions",
                "--disable-sync",
                "--remote-debugging-address=127.0.0.1",
                "--remote-debugging-port=0",
                f"--user-data-dir={tmp_profile}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        port_file = Path(tmp_profile) / "DevToolsActivePort"
        deadline = time.monotonic() + min(timeout, 10.0)
        port: Optional[int] = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            if port_file.is_file():
                lines = port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                if lines and lines[0].strip().isdigit():
                    port = int(lines[0].strip())
                    break
            time.sleep(0.1)
        if not port:
            return [], "Headless browser did not expose a local CDP debugging port."

        # Open a target list via loopback HTTP
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as resp:
            targets = json.loads(resp.read().decode("utf-8", errors="replace"))
        ws_url = next(
            (t.get("webSocketDebuggerUrl") for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")),
            "",
        )
        if not ws_url:
            return [], "No CDP page target available."

        parsed_ws = urlparse(ws_url)
        ws_host = parsed_ws.hostname or "127.0.0.1"
        if ws_host not in ("127.0.0.1", "localhost", "::1"):
            return [], "Refusing non-loopback CDP WebSocket endpoint."
        ws_port = parsed_ws.port or port
        ws_path = parsed_ws.path or "/"

        sock = socket.create_connection((ws_host, ws_port), timeout=5)
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {ws_path} HTTP/1.1\r\n"
            f"Host: {ws_host}:{ws_port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(handshake.encode("ascii"))
        resp_hdr = b""
        while b"\r\n\r\n" not in resp_hdr and len(resp_hdr) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                break
            resp_hdr += chunk
        if b"101 " not in resp_hdr.split(b"\r\n", 1)[0]:
            return [], "CDP WebSocket upgrade failed."

        sock.settimeout(1.0)
        _cdp_ws_send(sock, {"id": 1, "method": "Network.enable"})
        _cdp_ws_send(sock, {"id": 2, "method": "Page.enable"})
        _cdp_ws_send(sock, {"id": 3, "method": "Page.navigate", "params": {"url": target_url}})

        collected: Set[str] = set()
        load_seen = False
        nav_deadline = time.monotonic() + timeout
        idle_until: Optional[float] = None
        while time.monotonic() < nav_deadline:
            if idle_until is not None and time.monotonic() >= idle_until:
                break
            try:
                msg_raw = _cdp_ws_recv(sock)
            except socket.timeout:
                continue
            if msg_raw is None:
                break
            if not msg_raw:
                continue
            try:
                msg = json.loads(msg_raw)
            except ValueError:
                continue
            method = msg.get("method")
            if method == "Network.responseReceived":
                res_url = ((msg.get("params") or {}).get("response") or {}).get("url") or ""
                if res_url.startswith(("http://", "https://")):
                    if not same_origin_only or same_origin(res_url, target_url):
                        collected.add(res_url)
            elif method == "Page.loadEventFired":
                load_seen = True
                idle_until = time.monotonic() + 1.5

        if not load_seen and not collected:
            return [], "CDP navigation timed out before collecting resources."
        return sorted(collected), None
    except Exception as exc:
        return [], f"CDP browser resource enumeration failed: {exc}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        shutil.rmtree(tmp_profile, ignore_errors=True)


def _enumerate_via_playwright(
    target_url: str,
    *,
    timeout: float = 15.0,
    same_origin_only: bool = True,
) -> Tuple[Optional[List[str]], Optional[str]]:
    """Use Playwright if installed to enumerate browser-loaded resource URLs."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except ImportError:
        return None, None

    collected: Set[str] = set()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(ignore_https_errors=False)
            page = context.new_page()

            def _on_resp(resp: Any) -> None:
                try:
                    u = resp.url
                    if u.startswith(("http://", "https://")) and (not same_origin_only or same_origin(u, target_url)):
                        collected.add(u)
                except Exception:
                    pass

            page.on("response", _on_resp)
            page.goto(target_url, wait_until="networkidle", timeout=int(timeout * 1000))
            browser.close()
        return sorted(collected), None
    except Exception as exc:
        return [], f"Playwright browser resource enumeration failed: {exc}"


def enumerate_browser_resources(
    target_url: str,
    *,
    timeout: float = 15.0,
    same_origin_only: bool = True,
    no_color: bool = False,
) -> List[str]:
    """Enumerate runtime-loaded resources via Playwright (if installed) or local headless CDP.

    Note: Performs resource enumeration only — does not inspect an interactive
    user DevTools Sources panel UI. Filters strictly to same-origin when
    ``same_origin_only=True``.
    """
    pw_res, pw_err = _enumerate_via_playwright(
        target_url, timeout=timeout, same_origin_only=same_origin_only
    )
    if pw_res is not None and not pw_err:
        return pw_res
    if pw_err:
        yel = "" if no_color else Fore.YELLOW
        rst = "" if no_color else Fore.RESET
        tqdm.write(f"{yel}  [BROWSER-ASSETS] {pw_err} — falling back to CDP/static discovery.{rst}")

    cdp_res, cdp_err = _enumerate_via_cdp(
        target_url, timeout=timeout, same_origin_only=same_origin_only
    )
    if cdp_err:
        yel = "" if no_color else Fore.YELLOW
        rst = "" if no_color else Fore.RESET
        tqdm.write(f"{yel}  [BROWSER-ASSETS] {cdp_err} — continuing with static asset & source-map discovery.{rst}")
        return []
    return cdp_res
