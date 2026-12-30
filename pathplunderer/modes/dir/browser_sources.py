"""Headless browser Sources discovery via Playwright and Chrome DevTools Protocol (CDP).

Programmatically mirrors browser DevTools -> Sources inspection without opening
a visible browser or DevTools UI:
- Launches headless Chromium/Chrome/Edge (via Playwright if installed, or a
  zero-dependency stdlib RFC 6455 loopback CDP client).
- Collects resources and parsed JS/worker/frame sources via:
  ``Page.getResourceTree``, ``Network.responseReceived``,
  ``Network.getResponseBody``, ``Debugger.scriptParsed``,
  ``Debugger.getScriptSource``, and ``Target.setAutoAttach``.
- Recovers external/inline source maps, ``sources``, and ``sourcesContent``
  (plus safe same-origin HTTP fallback for missing ``sourcesContent``).
- Enforces same-origin scoping, timeouts, concurrency, resource-size caps,
  lifecycle status tracking, and deterministic browser cleanup.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from ...constants import (
    DEFAULT_BROWSER_CONCURRENCY,
    DEFAULT_BROWSER_LAUNCH_TIMEOUT,
    DEFAULT_BROWSER_NAV_TIMEOUT,
    DEFAULT_BROWSER_RESOURCE_TIMEOUT,
    DEFAULT_BROWSER_SETTLE_TIME,
    DEFAULT_MAX_BROWSER_RESOURCES,
    DEFAULT_MAX_BROWSER_RESOURCE_BYTES,
    DEFAULT_MAX_SOURCEMAP_BYTES,
)
from ...core.url_utils import canonicalize_url, resolve_url, same_origin, url_extension
from ...output import Fore, tqdm
from .asset_discovery import (
    _find_chromium_binary,
    decode_inline_sourcemap,
    extract_asset_references,
    extract_sourcemap_refs,
    is_sourcemap_url,
    parse_sourcemap_json,
)
from .endpoint_discovery import extract_link_references

# Additional API / template-literal / file-path extractors for browser JS/TS/JSON sources
_JS_TEMPLATE_PATH_RE = re.compile(
    r'`((?:https?://[^`\s${}]+|/[a-zA-Z0-9_\-./]+)(?:\$\{[^}]+\}[a-zA-Z0-9_\-./]*)*)`'
)
_JS_API_LITERAL_RE = re.compile(
    r'["\']((?:https?://[^\s"\'<>\\]+)?/(?:api|rest|graphql|gql|oauth|auth|admin|internal|v[1-9]\d*|webhooks?|uploads?|downloads?|exports?|files?|config|settings|health|metrics|status|swagger|openapi|ws)(?:/[a-zA-Z0-9_\-./?=&%:]*)?)["\']',
    re.IGNORECASE,
)
_JS_FILE_LITERAL_RE = re.compile(
    r'["\']((?:\.\.?/)?[a-zA-Z0-9_\-./]{1,220}\.(?:php|asp|aspx|jsp|do|action|json|jsonc|xml|yaml|yml|env|config|ini|cfg|conf|properties|sql|bak|old|zip|tar|gz|pdf|csv|xlsx|docx|txt|log|md|graphql|gql|html|htm|js|mjs|cjs|jsx|map|css)(?:\?[^"\'\s<>]{0,120})?)["\']',
    re.IGNORECASE,
)
_MIME_LIKE_PREFIXES = (
    "/json", "/html", "/xml", "/plain", "/javascript", "/css", "/png", "/jpeg",
    "/jpg", "/gif", "/svg", "/webp", "/pdf", "/zip", "/form-data", "/octet-stream",
    "/x-www-form-urlencoded", "/event-stream",
)
_MIME_EXACT_RE = re.compile(
    r'^(?:application|text|image|audio|video|font|multipart)/[a-z0-9.+-]+$',
    re.IGNORECASE,
)

# Extensions considered relevant text-based application assets
BROWSER_ASSET_EXTS: frozenset[str] = frozenset({
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".map", ".json", ".jsonc", ".json5", ".css",
    ".html", ".htm", ".xhtml", ".xml", ".txt",
    ".env", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties",
    ".graphql", ".gql",
})

_TEXT_MIME_TOKENS: Tuple[str, ...] = (
    "javascript", "ecmascript", "json", "css", "html", "xml",
    "text/plain", "text/", "source-map", "graphql",
)
_BINARY_MIME_TOKENS: Tuple[str, ...] = (
    "image/", "font/", "audio/", "video/", "application/octet-stream",
    "application/pdf", "application/zip", "application/wasm",
)
_BINARY_EXTS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".webm", ".ogg", ".wav", ".avi", ".mov",
    ".pdf", ".zip", ".rar", ".7z", ".wasm", ".gz",
})

_RE_PORT_FROM_STDERR = re.compile(r"ws://127\.0\.0\.1:(\d+)/")


@dataclass
class BrowserDiscoveryConfig:
    """Bounds, timeouts, and scoping options for headless browser Sources discovery."""

    launch_timeout: float = DEFAULT_BROWSER_LAUNCH_TIMEOUT
    nav_timeout: float = DEFAULT_BROWSER_NAV_TIMEOUT
    resource_timeout: float = DEFAULT_BROWSER_RESOURCE_TIMEOUT
    settle_time: float = DEFAULT_BROWSER_SETTLE_TIME
    max_resources: int = DEFAULT_MAX_BROWSER_RESOURCES
    max_resource_bytes: int = DEFAULT_MAX_BROWSER_RESOURCE_BYTES
    max_sourcemap_bytes: int = DEFAULT_MAX_SOURCEMAP_BYTES
    max_concurrency: int = DEFAULT_BROWSER_CONCURRENCY
    same_origin_only: bool = True
    respect_tls_insecure: bool = False
    extra_headers: Optional[Dict[str, str]] = None
    no_color: bool = False
    enable_sourcemaps: bool = True
    proxy_url: str = ""
    stop_event: Optional[threading.Event] = None
    cancel_event: Optional[threading.Event] = None


@dataclass
class BrowserResource:
    """Tracks one discovered browser resource or recovered source-map file with distinct lifecycle states."""

    url: str
    resource_type: str = "Other"
    mime_type: str = ""
    origin_source: str = "network"
    frame_id: str = ""
    script_id: str = ""
    session_id: str = ""
    request_id: str = ""
    status_code: int = 0
    extension: str = ""
    source_map_url: str = ""
    original_source_path: str = ""
    parent_map_url: str = ""
    from_source_map: bool = False
    discovered: bool = True
    downloaded: bool = False
    parsed: bool = False
    analyzed: bool = False
    size_bytes: int = 0
    body: str = ""
    error: str = ""


@dataclass
class BrowserDiscoveryReport:
    """Structured outcome and accurate counters from headless browser Sources discovery."""

    target_url: str
    engine: str = "unavailable"
    status: str = "skipped"
    error: str = ""
    resources: List[BrowserResource] = field(default_factory=list)
    recovered_sources: List[BrowserResource] = field(default_factory=list)
    original_sources: List[str] = field(default_factory=list)
    discovered_endpoints: List[str] = field(default_factory=list)
    discovered_endpoint_sources: Dict[str, str] = field(default_factory=dict)
    source_maps_found: int = 0
    source_maps_parsed: int = 0
    source_map_urls: List[str] = field(default_factory=list)
    worker_targets_count: int = 0
    frames_count: int = 0
    cdp_scripts_enumerated: int = 0
    cdp_scripts_retrieved: int = 0
    cleanup_ok: bool = True

    @property
    def resources_discovered(self) -> int:
        return sum(1 for r in self.resources if r.discovered)

    @property
    def resources_retrieved(self) -> int:
        return sum(1 for r in self.resources if r.downloaded)

    @property
    def js_sources(self) -> int:
        return sum(
            1
            for r in self.resources
            if (
                r.extension in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
                or r.resource_type in ("Script", "Worker", "ServiceWorker")
                or "javascript" in (r.mime_type or "").lower()
            )
        )

    @property
    def original_sources_found(self) -> int:
        return len(self.original_sources)

    @property
    def resources_analyzed(self) -> int:
        return sum(1 for r in self.resources if r.analyzed) + sum(
            1 for r in self.recovered_sources if r.analyzed
        )

    def all_analyzable_resources(self) -> List[BrowserResource]:
        """Return every downloaded resource and recovered source-map entry carrying text body."""
        items: List[BrowserResource] = []
        for r in self.resources:
            if r.downloaded and r.body:
                items.append(r)
        for sr in self.recovered_sources:
            if sr.downloaded and sr.body:
                items.append(sr)
        return items


def _is_relevant_resource(url: str, mime_type: str = "", resource_type: str = "") -> bool:
    ext = url_extension(url)
    mt = (mime_type or "").lower()
    rt = (resource_type or "").lower()

    if ext in _BINARY_EXTS:
        return False
    if any(tok in mt for tok in _BINARY_MIME_TOKENS):
        return False
    if ext in BROWSER_ASSET_EXTS:
        return True
    if rt in ("script", "stylesheet", "document", "xhr", "fetch", "worker", "serviceworker", "manifest"):
        return True
    if any(tok in mt for tok in _TEXT_MIME_TOKENS):
        return True
    return False


def _is_aborted(cfg: BrowserDiscoveryConfig) -> bool:
    return (cfg.stop_event is not None and cfg.stop_event.is_set()) or (
        cfg.cancel_event is not None and cfg.cancel_event.is_set()
    )


def _in_scope(url: str, target_url: str, same_origin_only: bool) -> bool:
    if not url or not url.startswith(("http://", "https://")):
        return False
    if not same_origin_only:
        return True
    return same_origin(url, target_url)


def _check_size_ok(text_or_bytes: str | bytes, max_bytes: int) -> Tuple[bool, int]:
    if isinstance(text_or_bytes, bytes):
        sz = len(text_or_bytes)
    else:
        sz = len(text_or_bytes.encode("utf-8", errors="ignore"))
    return (sz <= max_bytes, sz)


def _iter_frame_tree_resources(node: Dict[str, Any]) -> Tuple[int, List[Tuple[str, str, str, str]]]:
    """Recursively extract (frame_count, [(frame_id, url, type, mimeType), ...]) from Page.getResourceTree."""
    frames = 0
    items: List[Tuple[str, str, str, str]] = []

    def _walk(frame_tree: Dict[str, Any]) -> None:
        nonlocal frames
        if not isinstance(frame_tree, dict):
            return
        frame = frame_tree.get("frame") or {}
        fid = str(frame.get("id") or "")
        furl = str(frame.get("url") or "")
        if fid or furl:
            frames += 1
        if furl:
            items.append((fid, furl, "Document", str(frame.get("mimeType") or "text/html")))
        for res in frame_tree.get("resources") or []:
            if isinstance(res, dict) and res.get("url"):
                items.append((
                    fid,
                    str(res.get("url") or ""),
                    str(res.get("type") or "Other"),
                    str(res.get("mimeType") or ""),
                ))
        for child in frame_tree.get("childFrames") or []:
            _walk(child)

    _walk(node)
    return frames, items


def _resolve_sourcemap_source_url(map_url: str, raw_src: str, source_root: str = "") -> Optional[str]:
    """Resolve a non-embedded source-map entry to an HTTP(S) URL if downloadable (skip virtual schemes)."""
    cleaned = (raw_src or "").strip()
    if not cleaned:
        return None
    low = cleaned.lower()
    # Skip virtual bundler schemes that are never directly served over HTTP
    if low.startswith(("webpack://", "vite://", "rollup://", "ng://", "node:", "file:", "data:", "blob:", "about:")):
        return None
    if source_root:
        sr = source_root.strip()
        if sr.lower().startswith(("webpack://", "node:", "file:")):
            return None
        if not cleaned.startswith(("http://", "https://", "//", "/")):
            cleaned = f"{sr.rstrip('/')}/{cleaned.lstrip('/')}"
    return resolve_url(map_url, cleaned)


def _format_install_hint() -> str:
    return (
        "No headless Chromium/Chrome/Edge binary or Playwright installation is available.\n"
        "  Install Playwright (optional):\n"
        "    pip install playwright\n"
        "    playwright install chromium\n"
        "  Or install Chromium / Google Chrome / Microsoft Edge locally and ensure it is on PATH.\n"
        "  To skip headless browser discovery explicitly, pass --no-browser."
    )


class _CdpWsClient:
    """Thread-safe multiplexed RFC 6455 loopback WebSocket client for Chrome DevTools Protocol."""

    _MAX_WS_FRAME_BYTES = 32 * 1024 * 1024

    def __init__(
        self,
        ws_url: str,
        *,
        on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
        timeout: float = 10.0,
    ) -> None:
        parsed = urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Refusing non-loopback CDP WebSocket host: {host}")
        port = parsed.port or 9222
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(0.5)
        self._send_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._next_id = 1
        self._pending: Dict[int, Tuple[threading.Event, Dict[str, Any]]] = {}
        self._closed = threading.Event()
        self._on_event = on_event
        self.events: List[Dict[str, Any]] = []
        self._events_lock = threading.Lock()

        # Perform RFC 6455 HTTP/1.1 Upgrade handshake
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(handshake.encode("ascii"))
        resp_hdr = b""
        deadline = time.monotonic() + timeout
        while b"\r\n\r\n" not in resp_hdr and len(resp_hdr) < 16384:
            if time.monotonic() >= deadline:
                self._sock.close()
                raise TimeoutError("Timed out during CDP WebSocket handshake.")
            chunk = self._sock.recv(1024)
            if not chunk:
                break
            resp_hdr += chunk
        if b"101 " not in resp_hdr.split(b"\r\n", 1)[0]:
            self._sock.close()
            raise ConnectionError("CDP WebSocket upgrade rejected.")

        # Preserve any frame bytes sent immediately after HTTP 101 headers
        self._leftover = bytearray(resp_hdr.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in resp_hdr else bytearray()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _recv_exact(self, n: int) -> Optional[bytes]:
        buf = bytearray()
        if self._leftover:
            take = min(n, len(self._leftover))
            buf.extend(self._leftover[:take])
            del self._leftover[:take]
        while len(buf) < n and not self._closed.is_set():
            try:
                chunk = self._sock.recv(max(1, n - len(buf)))
            except socket.timeout:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf) if len(buf) == n else None

    def _send_frame(self, opcode: int, data: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x80 | opcode])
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
        with self._send_lock:
            self._sock.sendall(bytes(header) + masked)

    def _read_one_message(self) -> Optional[str]:
        frag_buf = bytearray()
        in_frag = False
        while not self._closed.is_set():
            hdr = self._recv_exact(2)
            if not hdr:
                return None
            fin = bool(hdr[0] & 0x80)
            opcode = hdr[0] & 0x0F
            masked = bool(hdr[1] & 0x80)
            length = hdr[1] & 0x7F
            if length == 126:
                ext = self._recv_exact(2)
                if not ext:
                    return None
                length = struct.unpack("!H", ext)[0]
            elif length == 127:
                ext = self._recv_exact(8)
                if not ext:
                    return None
                length = struct.unpack("!Q", ext)[0]
            if length > self._MAX_WS_FRAME_BYTES:
                return None
            mask = self._recv_exact(4) if masked else b""
            if masked and mask is None:
                return None
            payload = self._recv_exact(length) if length > 0 else b""
            if payload is None:
                return None
            if masked and mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

            if opcode == 0x8:  # Close
                return None
            if opcode == 0x9:  # Ping -> Pong
                try:
                    self._send_frame(0xA, payload)
                except OSError:
                    return None
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x1:  # Text
                if fin:
                    return payload.decode("utf-8", errors="replace")
                frag_buf = bytearray(payload)
                in_frag = True
            elif opcode == 0x0 and in_frag:  # Continuation
                frag_buf.extend(payload)
                if len(frag_buf) > self._MAX_WS_FRAME_BYTES:
                    return None
                if fin:
                    in_frag = False
                    return frag_buf.decode("utf-8", errors="replace")
        return None

    def _read_loop(self) -> None:
        try:
            while not self._closed.is_set():
                msg_text = self._read_one_message()
                if msg_text is None:
                    break
                try:
                    msg = json.loads(msg_text)
                except ValueError:
                    continue
                if "id" in msg:
                    req_id = msg["id"]
                    with self._pending_lock:
                        slot = self._pending.pop(req_id, None)
                    if slot is not None:
                        ev, holder = slot
                        holder["msg"] = msg
                        ev.set()
                else:
                    with self._events_lock:
                        self.events.append(msg)
                    if self._on_event is not None:
                        try:
                            self._on_event(msg)
                        except Exception:
                            pass
        finally:
            self._closed.set()
            with self._pending_lock:
                for ev, holder in self._pending.values():
                    holder.setdefault("msg", {"error": {"message": "CDP socket closed"}})
                    ev.set()
                self._pending.clear()

    def send(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        session_id: Optional[str] = None,
        timeout: float = 8.0,
    ) -> Dict[str, Any]:
        if self._closed.is_set():
            return {"error": {"message": "CDP socket closed"}}
        ev = threading.Event()
        holder: Dict[str, Any] = {}
        with self._pending_lock:
            req_id = self._next_id
            self._next_id += 1
            self._pending[req_id] = (ev, holder)
        payload: Dict[str, Any] = {"id": req_id, "method": method}
        if params:
            payload["params"] = params
        if session_id:
            payload["sessionId"] = session_id
        try:
            self._send_frame(0x1, json.dumps(payload).encode("utf-8"))
        except OSError as exc:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            return {"error": {"message": str(exc)}}

        if not ev.wait(timeout=max(0.2, timeout)):
            with self._pending_lock:
                self._pending.pop(req_id, None)
            return {"error": {"message": f"CDP command timed out: {method}"}}
        return holder.get("msg", {})

    def close(self) -> None:
        self._closed.set()
        try:
            self._sock.close()
        except Exception:
            pass
        if self._reader.is_alive():
            self._reader.join(timeout=1.5)


class _CdpCollectorState:
    """Shared collector aggregating Network, Page, Debugger, and child-target events."""

    def __init__(self, target_url: str, config: BrowserDiscoveryConfig) -> None:
        self.target_url = target_url
        self.config = config
        self.lock = threading.Lock()
        self.resources_by_key: Dict[str, BrowserResource] = {}
        self.network_reqs: List[Tuple[str, str, str]] = []  # (session_id, request_id, url)
        self.parsed_scripts: List[Tuple[str, str, str, str]] = []  # (session_id, script_id, url, source_map_url)
        self.child_sessions: Dict[str, str] = {}  # session_id -> target_type
        self.inflight_reqs: Set[Tuple[str, str]] = set()
        self.load_fired = threading.Event()
        self.last_network_activity = time.monotonic()
        self.source_map_candidates: List[Tuple[str, str]] = []  # (parent_url, raw_map_ref_or_data_uri)
        self.seen_sm_cands: Set[Tuple[str, str]] = set()

    def _res_key(self, url: str) -> str:
        return canonicalize_url(url, case_sensitive=True, trailing_slash="preserve", keep_query=True)

    def _add_or_update(
        self,
        url: str,
        *,
        resource_type: str = "Other",
        mime_type: str = "",
        origin_source: str = "network",
        frame_id: str = "",
        script_id: str = "",
        session_id: str = "",
        request_id: str = "",
        status_code: int = 0,
        source_map_url: str = "",
    ) -> Optional[BrowserResource]:
        if not _in_scope(url, self.target_url, self.config.same_origin_only):
            return None
        if not _is_relevant_resource(url, mime_type, resource_type):
            return None
        key = self._res_key(url)
        with self.lock:
            existing = self.resources_by_key.get(key)
            if existing is None:
                if len(self.resources_by_key) >= self.config.max_resources:
                    return None
                res = BrowserResource(
                    url=url,
                    resource_type=resource_type,
                    mime_type=mime_type,
                    origin_source=origin_source,
                    frame_id=frame_id,
                    script_id=script_id,
                    session_id=session_id,
                    request_id=request_id,
                    status_code=status_code,
                    extension=url_extension(url),
                    source_map_url=source_map_url,
                )
                self.resources_by_key[key] = res
                existing = res
            else:
                if mime_type and not existing.mime_type:
                    existing.mime_type = mime_type
                if resource_type != "Other" and existing.resource_type == "Other":
                    existing.resource_type = resource_type
                if status_code and not existing.status_code:
                    existing.status_code = status_code
                if request_id and not existing.request_id:
                    existing.request_id = request_id
                    existing.session_id = session_id or existing.session_id
                if script_id and not existing.script_id:
                    existing.script_id = script_id
                    existing.session_id = session_id or existing.session_id
                if frame_id and not existing.frame_id:
                    existing.frame_id = frame_id
                if source_map_url and not existing.source_map_url:
                    existing.source_map_url = source_map_url
            return existing

    def record_sourcemap_candidate(self, parent_url: str, raw_ref: str) -> None:
        cleaned = (raw_ref or "").strip()
        if not cleaned:
            return
        ck = (parent_url, cleaned)
        with self.lock:
            if ck not in self.seen_sm_cands:
                self.seen_sm_cands.add(ck)
                self.source_map_candidates.append(ck)

    def handle_event(
        self,
        msg: Dict[str, Any],
        *,
        on_attach: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        method = str(msg.get("method") or "")
        params = msg.get("params") or {}
        sess_id = str(msg.get("sessionId") or "")

        if method == "Target.attachedToTarget":
            child_sid = str(params.get("sessionId") or "")
            t_info = params.get("targetInfo") or {}
            t_type = str(t_info.get("type") or "other")
            t_url = str(t_info.get("url") or "")
            if child_sid and t_type in ("iframe", "page", "worker", "shared_worker", "service_worker"):
                with self.lock:
                    self.child_sessions[child_sid] = t_type
                if t_url and _in_scope(t_url, self.target_url, self.config.same_origin_only):
                    r_type = (
                        "ServiceWorker" if t_type == "service_worker"
                        else "Worker" if "worker" in t_type
                        else "Document"
                    )
                    self._add_or_update(
                        t_url,
                        resource_type=r_type,
                        origin_source=t_type if "worker" in t_type else "frame",
                        session_id=child_sid,
                    )
                if on_attach is not None:
                    on_attach(child_sid, t_type)
            return

        if method == "Network.requestWillBeSent":
            req = params.get("request") or {}
            req_url = str(req.get("url") or "")
            req_id = str(params.get("requestId") or "")
            if req_id and _in_scope(req_url, self.target_url, self.config.same_origin_only):
                with self.lock:
                    self.inflight_reqs.add((sess_id, req_id))
                    self.last_network_activity = time.monotonic()
            return

        if method == "Network.responseReceived":
            resp = params.get("response") or {}
            resp_url = str(resp.get("url") or "")
            req_id = str(params.get("requestId") or "")
            mime_type = str(resp.get("mimeType") or "")
            res_type = str(params.get("type") or "Other")
            status_code = int(resp.get("status") or 0)
            frame_id = str(params.get("frameId") or "")
            headers = resp.get("headers") or {}
            sm_hdr = ""
            if isinstance(headers, dict):
                for hk, hv in headers.items():
                    if hk.lower() in ("sourcemap", "x-sourcemap") and hv:
                        sm_hdr = str(hv).strip()
                        break

            with self.lock:
                self.last_network_activity = time.monotonic()

            if _in_scope(resp_url, self.target_url, self.config.same_origin_only):
                rec = self._add_or_update(
                    resp_url,
                    resource_type=res_type,
                    mime_type=mime_type,
                    origin_source="worker" if "worker" in self.child_sessions.get(sess_id, "") else "network",
                    frame_id=frame_id,
                    session_id=sess_id,
                    request_id=req_id,
                    status_code=status_code,
                    source_map_url=sm_hdr,
                )
                if rec is not None and req_id:
                    with self.lock:
                        self.network_reqs.append((sess_id, req_id, resp_url))
                if sm_hdr:
                    self.record_sourcemap_candidate(resp_url, sm_hdr)
            return

        if method in ("Network.loadingFinished", "Network.loadingFailed"):
            req_id = str(params.get("requestId") or "")
            with self.lock:
                self.inflight_reqs.discard((sess_id, req_id))
                self.last_network_activity = time.monotonic()
            return

        if method == "Debugger.scriptParsed":
            script_url = str(params.get("url") or "")
            script_id = str(params.get("scriptId") or "")
            sm_url = str(params.get("sourceMapURL") or "").strip()
            exec_url = script_url or ""
            if _in_scope(exec_url, self.target_url, self.config.same_origin_only) and script_id:
                with self.lock:
                    self.parsed_scripts.append((sess_id, script_id, exec_url, sm_url))
                origin_src = (
                    "service_worker" if self.child_sessions.get(sess_id) == "service_worker"
                    else "worker" if "worker" in self.child_sessions.get(sess_id, "")
                    else "debugger"
                )
                self._add_or_update(
                    exec_url,
                    resource_type="Script",
                    mime_type="application/javascript",
                    origin_source=origin_src,
                    script_id=script_id,
                    session_id=sess_id,
                    source_map_url=sm_url,
                )
                if sm_url:
                    self.record_sourcemap_candidate(exec_url, sm_url)
            return

        if method == "Page.loadEventFired":
            self.load_fired.set()
            with self.lock:
                self.last_network_activity = time.monotonic()


def _retrieve_bodies_via_cdp(
    send_fn: Callable[..., Dict[str, Any]],
    state: _CdpCollectorState,
    report: BrowserDiscoveryReport,
    config: BrowserDiscoveryConfig,
) -> None:
    """Call Page.getResourceTree, Network.getResponseBody, Page.getResourceContent, and Debugger.getScriptSource."""
    # 1. Page.getResourceTree (captures frames + cached/iframe resources)
    tree_resp = send_fn("Page.getResourceTree", timeout=config.resource_timeout)
    frame_tree = ((tree_resp.get("result") or {}).get("frameTree")) if isinstance(tree_resp, dict) else None
    if isinstance(frame_tree, dict):
        frame_cnt, tree_items = _iter_frame_tree_resources(frame_tree)
        report.frames_count = frame_cnt
        for fid, rurl, rtype, rmime in tree_items:
            state._add_or_update(
                rurl,
                resource_type=rtype,
                mime_type=rmime,
                origin_source="resource_tree",
                frame_id=fid,
            )

    # 2. Network.getResponseBody for captured same-origin responses
    with state.lock:
        net_snapshot = list(state.network_reqs)
    seen_req_urls: Set[str] = set()
    for sess_id, req_id, resp_url in net_snapshot:
        if _is_aborted(config):
            break
        key = state._res_key(resp_url)
        if key in seen_req_urls:
            continue
        res = state.resources_by_key.get(key)
        if res is None or res.downloaded:
            continue
        seen_req_urls.add(key)

        body_resp = send_fn(
            "Network.getResponseBody",
            {"requestId": req_id},
            session_id=sess_id or None,
            timeout=config.resource_timeout,
        )
        result = body_resp.get("result") if isinstance(body_resp, dict) else None
        if isinstance(result, dict) and "body" in result:
            raw_body = result.get("body") or ""
            is_b64 = bool(result.get("base64Encoded"))
            if is_b64:
                try:
                    raw_bytes = base64.b64decode(raw_body)
                except Exception:
                    res.error = "Failed to decode base64 response body"
                    continue
                ok, sz = _check_size_ok(raw_bytes, config.max_resource_bytes)
                res.size_bytes = sz
                if not ok:
                    res.error = f"Resource exceeds max_resource_bytes ({sz} > {config.max_resource_bytes})"
                    continue
                text = raw_bytes.decode("utf-8", errors="replace")
            else:
                ok, sz = _check_size_ok(raw_body, config.max_resource_bytes)
                res.size_bytes = sz
                if not ok:
                    res.error = f"Resource exceeds max_resource_bytes ({sz} > {config.max_resource_bytes})"
                    continue
                text = str(raw_body)

            res.body = text
            res.downloaded = True
            res.parsed = True
        else:
            err_msg = ((body_resp.get("error") or {}).get("message")) if isinstance(body_resp, dict) else ""
            if err_msg and not res.error:
                res.error = str(err_msg)[:160]

    # 3. Debugger.getScriptSource for enumerated scripts (captures dynamic/parsed JS & worker scripts)
    with state.lock:
        script_snapshot = list(state.parsed_scripts)
    report.cdp_scripts_enumerated = len(script_snapshot)
    retrieved_scripts: Set[str] = set()
    for sess_id, script_id, script_url, sm_url in script_snapshot:
        if _is_aborted(config):
            break
        key = state._res_key(script_url)
        res = state.resources_by_key.get(key)
        if res is None:
            continue
        if res.downloaded and res.body and (res.extension in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"} or "javascript" in res.mime_type.lower()):
            if key not in retrieved_scripts:
                retrieved_scripts.add(key)
                report.cdp_scripts_retrieved += 1
            if sm_url:
                state.record_sourcemap_candidate(script_url, sm_url)
            continue

        src_resp = send_fn(
            "Debugger.getScriptSource",
            {"scriptId": script_id},
            session_id=sess_id or None,
            timeout=config.resource_timeout,
        )
        src_result = src_resp.get("result") if isinstance(src_resp, dict) else None
        if isinstance(src_result, dict) and "scriptSource" in src_result:
            src_text = str(src_result.get("scriptSource") or "")
            ok, sz = _check_size_ok(src_text, config.max_resource_bytes)
            res.size_bytes = sz
            if not ok:
                res.error = f"Script exceeds max_resource_bytes ({sz} > {config.max_resource_bytes})"
                continue
            if src_text:
                res.body = src_text
                res.downloaded = True
                res.parsed = True
                res.error = ""
                if key not in retrieved_scripts:
                    retrieved_scripts.add(key)
                    report.cdp_scripts_retrieved += 1
        elif isinstance(src_resp, dict) and src_resp.get("error") and not res.error:
            res.error = str((src_resp["error"] or {}).get("message") or "")[:160]

    # 4. Page.getResourceContent fallback for any resource-tree item still missing its body
    for res in list(state.resources_by_key.values()):
        if _is_aborted(config):
            break
        if res.downloaded or not res.frame_id:
            continue
        if res.error and "max_resource_bytes" in res.error:
            continue
        rc_resp = send_fn(
            "Page.getResourceContent",
            {"frameId": res.frame_id, "url": res.url},
            timeout=config.resource_timeout,
        )
        rc_result = rc_resp.get("result") if isinstance(rc_resp, dict) else None
        if isinstance(rc_result, dict) and "content" in rc_result:
            content = rc_result.get("content") or ""
            if rc_result.get("base64Encoded"):
                try:
                    raw_b = base64.b64decode(content)
                except Exception:
                    continue
                ok, sz = _check_size_ok(raw_b, config.max_resource_bytes)
                res.size_bytes = sz
                if not ok:
                    res.error = f"Resource exceeds max_resource_bytes ({sz} > {config.max_resource_bytes})"
                    continue
                content = raw_b.decode("utf-8", errors="replace")
            else:
                ok, sz = _check_size_ok(content, config.max_resource_bytes)
                res.size_bytes = sz
                if not ok:
                    res.error = f"Resource exceeds max_resource_bytes ({sz} > {config.max_resource_bytes})"
                    continue
            if content:
                res.body = str(content)
                res.downloaded = True
                res.parsed = True
                res.error = ""


def _http_fetch_text(
    url: str,
    *,
    timeout: float,
    max_bytes: int,
    insecure: bool = False,
    headers: Optional[Dict[str, str]] = None,
    proxy_url: str = "",
) -> Tuple[Optional[str], int, str]:
    """Safely fetch text content over HTTP(S) with timeout and strict byte cap."""
    try:
        import requests

        proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None
        with requests.get(
            url,
            timeout=timeout,
            verify=not insecure,
            headers=headers or {},
            proxies=proxies,
            allow_redirects=True,
            stream=True,
        ) as resp:
            status = resp.status_code
            if status != 200:
                return None, status, f"HTTP {status}"
            chunks: List[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    return None, status, f"exceeds max bytes ({total} > {max_bytes})"
                chunks.append(chunk)
            raw = b"".join(chunks)
            ct = (resp.headers.get("Content-Type") or "").lower()
            # Guard against SPA HTML fallback pretending to be a .map / .ts / .js file
            ext = url_extension(url)
            if ext in (".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx", ".map") and "text/html" in ct:
                return None, status, "HTML fallback returned instead of source file"
            return raw.decode("utf-8", errors="replace"), status, ""
    except Exception as exc:
        return None, 0, str(exc)[:160]


def _extract_api_and_file_urls(
    source_url: str,
    body: str,
    *,
    scope_url: str,
    same_origin_only: bool = True,
    content_type: str = "",
    skip_relative_ts: bool = False,
) -> List[str]:
    """Extract same-origin API endpoints, links, assets, and file paths from browser/source-map text."""
    if not body:
        return []
    out: List[str] = []
    seen: Set[str] = set()

    def _add(raw_ref: str, *, is_template: bool = False) -> None:
        cleaned = (raw_ref or "").strip().rstrip(",;)")
        if not cleaned or cleaned in ("/", "//") or cleaned.startswith(("#", "data:", "blob:", "mailto:", "javascript:")):
            return
        if _MIME_EXACT_RE.fullmatch(cleaned):
            return
        if cleaned.lower().startswith(_MIME_LIKE_PREFIXES):
            return
        if is_template and "${" in cleaned:
            cleaned = cleaned.split("${", 1)[0].rstrip("/")
            if not cleaned or cleaned in ("/", "http:", "https:"):
                return
        if any(ch in cleaned for ch in ("<", ">", "{", "}", "\r", "\n", "\t", " ")):
            return
        if skip_relative_ts and url_extension(cleaned) in (".ts", ".tsx") and not cleaned.startswith(("http://", "https://")):
            return

        resolved = resolve_url(source_url, cleaned)
        if not resolved or not _in_scope(resolved, scope_url, same_origin_only):
            return
        # Guard against MIME subtypes parsed as relative paths (e.g. 'application/json')
        r_path = urlparse(resolved).path.lower()
        if _MIME_EXACT_RE.fullmatch(r_path.lstrip("/")):
            return
        if r_path.rstrip("/") in ("", "/"):
            return
        if url_extension(resolved) in _BINARY_EXTS:
            return

        key = canonicalize_url(resolved, case_sensitive=True, trailing_slash="preserve", keep_query=True)
        if key not in seen:
            seen.add(key)
            out.append(resolved)

    # 1. HTML/JS/CSS asset references (scripts, stylesheets, ES imports, dynamic imports, CommonJS require)
    for ep_url, raw_a, _kind in extract_asset_references(
        source_url,
        body,
        same_origin_only=same_origin_only,
        content_type=content_type,
    ):
        if skip_relative_ts and url_extension(ep_url) in (".ts", ".tsx") and raw_a.startswith("."):
            continue
        _add(ep_url)

    # 2. General endpoint/link references (fetch, axios, $.ajax, url:/endpoint:/route:, HTML attrs, CSS url())
    for lnk_url, raw_l in extract_link_references(
        source_url,
        body,
        same_origin_only=same_origin_only,
        content_type=content_type,
    ):
        if skip_relative_ts and url_extension(lnk_url) in (".ts", ".tsx") and raw_l.startswith("."):
            continue
        _add(lnk_url)

    # 3. Template-literal API paths (e.g. `/api/v1/users/${id}`)
    for tm in _JS_TEMPLATE_PATH_RE.finditer(body):
        _add(tm.group(1), is_template=True)

    # 4. Explicit API/route path literals
    for am in _JS_API_LITERAL_RE.finditer(body):
        _add(am.group(1))

    # 5. Relative & absolute application file path literals (skip pure relative .ts imports in source maps)
    for fm in _JS_FILE_LITERAL_RE.finditer(body):
        _add(fm.group(1))

    return out


def _post_process_resources_and_sourcemaps(
    state: _CdpCollectorState,
    report: BrowserDiscoveryReport,
    config: BrowserDiscoveryConfig,
) -> None:
    """Discover & parse source maps, recover original TS/JS sources, and extract API & file endpoints."""
    resources = list(state.resources_by_key.values())
    report.resources = resources
    report.worker_targets_count = sum(1 for t in state.child_sessions.values() if "worker" in t)

    seen_endpoints: Set[str] = set()
    for res in resources:
        if _in_scope(res.url, report.target_url, config.same_origin_only):
            seen_endpoints.add(state._res_key(res.url))

    def _record_endpoint(ep_url: str, source_ref: str) -> None:
        ek = state._res_key(ep_url)
        if ek not in seen_endpoints:
            seen_endpoints.add(ek)
            report.discovered_endpoints.append(ep_url)
            report.discovered_endpoint_sources[ep_url] = source_ref

    # Extract API endpoints, files, and source-map references from every downloaded body
    for res in resources:
        if not res.downloaded or not res.body:
            continue
        if config.enable_sourcemaps:
            ext_maps, inline_maps = extract_sourcemap_refs(
                res.url,
                res.body,
                same_origin_only=config.same_origin_only,
            )
            for em in ext_maps:
                state.record_sourcemap_candidate(res.url, em)
            for im in inline_maps:
                state.record_sourcemap_candidate(res.url, im)
            if res.source_map_url:
                state.record_sourcemap_candidate(res.url, res.source_map_url)

        for ep_url in _extract_api_and_file_urls(
            res.url,
            res.body,
            scope_url=report.target_url,
            same_origin_only=config.same_origin_only,
            content_type=res.mime_type,
        ):
            _record_endpoint(ep_url, res.url)

    if not config.enable_sourcemaps:
        return

    # Collect any .map resource URLs already captured directly by CDP
    for res in resources:
        if is_sourcemap_url(res.url):
            state.record_sourcemap_candidate(res.url, res.url)

    seen_map_ids: Set[str] = set()
    seen_orig_paths: Set[str] = set()
    http_fetch_queue: List[Tuple[str, str, str]] = []  # (map_url, orig_path, candidate_url)

    with state.lock:
        sm_cands = list(state.source_map_candidates)

    for parent_url, raw_ref in sm_cands:
        if _is_aborted(config):
            break
        raw_text: Optional[str] = None
        map_url = ""
        is_inline = raw_ref.lower().startswith("data:application/json")
        if is_inline:
            map_id = f"{parent_url}#inline-map-{len(seen_map_ids)}"
            if raw_ref in seen_map_ids:
                continue
            seen_map_ids.add(raw_ref)
            map_url = map_id
            report.source_maps_found += 1
            report.source_map_urls.append(map_url)
            raw_text = decode_inline_sourcemap(raw_ref, max_bytes=config.max_sourcemap_bytes)
        else:
            resolved_map = resolve_url(parent_url, raw_ref)
            if not resolved_map or not _in_scope(resolved_map, report.target_url, config.same_origin_only):
                continue
            mk = state._res_key(resolved_map)
            if mk in seen_map_ids:
                continue
            seen_map_ids.add(mk)
            map_url = resolved_map
            report.source_maps_found += 1
            report.source_map_urls.append(map_url)

            existing_map = state.resources_by_key.get(mk)
            if existing_map is not None and existing_map.downloaded and existing_map.body:
                raw_text = existing_map.body
            else:
                fetched_map, status_c, err_s = _http_fetch_text(
                    map_url,
                    timeout=config.resource_timeout,
                    max_bytes=config.max_sourcemap_bytes,
                    insecure=config.respect_tls_insecure,
                    headers=config.extra_headers,
                    proxy_url=config.proxy_url,
                )
                if fetched_map is not None:
                    raw_text = fetched_map
                    if existing_map is not None:
                        existing_map.body = fetched_map
                        existing_map.downloaded = True
                        existing_map.parsed = True
                        existing_map.status_code = status_c
                        existing_map.size_bytes = len(fetched_map.encode("utf-8", errors="ignore"))
                    else:
                        new_map_res = BrowserResource(
                            url=map_url,
                            resource_type="SourceMap",
                            mime_type="application/json",
                            origin_source="source_map",
                            status_code=status_c,
                            extension=".map",
                            downloaded=True,
                            parsed=True,
                            size_bytes=len(fetched_map.encode("utf-8", errors="ignore")),
                            body=fetched_map,
                        )
                        state.resources_by_key[mk] = new_map_res
                        report.resources.append(new_map_res)
                elif existing_map is not None and not existing_map.error:
                    existing_map.error = err_s

        if not raw_text:
            continue

        parsed_map = parse_sourcemap_json(map_url, raw_text, max_bytes=config.max_sourcemap_bytes)
        if parsed_map is None:
            continue
        report.source_maps_parsed += 1

        content_by_path: Dict[str, str] = {}
        for orig_path, orig_body in parsed_map.sources_content:
            content_by_path[orig_path] = orig_body

        for orig_path in parsed_map.sources:
            if orig_path not in seen_orig_paths:
                seen_orig_paths.add(orig_path)
                report.original_sources.append(orig_path)

            if orig_path in content_by_path:
                body_txt = content_by_path[orig_path]
                ok, sz = _check_size_ok(body_txt, config.max_resource_bytes)
                rec_src = BrowserResource(
                    url=f"{map_url} -> {orig_path}",
                    resource_type="SourceMapContent",
                    mime_type="text/plain",
                    origin_source="source_map_content",
                    extension=url_extension(orig_path),
                    original_source_path=orig_path,
                    parent_map_url=map_url,
                    from_source_map=True,
                    discovered=True,
                    downloaded=ok,
                    parsed=ok,
                    size_bytes=sz,
                    body=body_txt if ok else "",
                    error="" if ok else f"Recovered source exceeds max_resource_bytes ({sz} > {config.max_resource_bytes})",
                )
                report.recovered_sources.append(rec_src)
                if ok:
                    for ep_url in _extract_api_and_file_urls(
                        report.target_url,
                        body_txt,
                        scope_url=report.target_url,
                        same_origin_only=config.same_origin_only,
                        content_type="application/javascript",
                        skip_relative_ts=True,
                    ):
                        _record_endpoint(ep_url, f"{map_url} -> {orig_path}")
            else:
                # No sourcesContent: attempt safe same-origin HTTP retrieval if resolvable
                cand_url = _resolve_sourcemap_source_url(map_url, orig_path, parsed_map.source_root)
                if cand_url and _in_scope(cand_url, report.target_url, config.same_origin_only):
                    http_fetch_queue.append((map_url, orig_path, cand_url))

    # Bounded concurrent fallback fetch for sources lacking sourcesContent
    if http_fetch_queue and not _is_aborted(config):
        seen_fetch: Set[str] = set()
        dedup_queue: List[Tuple[str, str, str]] = []
        for map_u, orig_p, cand_u in http_fetch_queue:
            ck = state._res_key(cand_u)
            if ck not in seen_fetch and len(dedup_queue) < config.max_resources:
                seen_fetch.add(ck)
                dedup_queue.append((map_u, orig_p, cand_u))

        def _fetch_missing(item: Tuple[str, str, str]) -> BrowserResource:
            map_u, orig_p, cand_u = item
            txt, sc, err = _http_fetch_text(
                cand_u,
                timeout=config.resource_timeout,
                max_bytes=config.max_resource_bytes,
                insecure=config.respect_tls_insecure,
                headers=config.extra_headers,
                proxy_url=config.proxy_url,
            )
            return BrowserResource(
                url=cand_u,
                resource_type="SourceMapOriginal",
                mime_type="text/plain",
                origin_source="source_map_http",
                status_code=sc,
                extension=url_extension(orig_p or cand_u),
                original_source_path=orig_p,
                parent_map_url=map_u,
                from_source_map=True,
                discovered=True,
                downloaded=txt is not None,
                parsed=txt is not None,
                size_bytes=len(txt.encode("utf-8", errors="ignore")) if txt else 0,
                body=txt or "",
                error=err,
            )

        with ThreadPoolExecutor(max_workers=max(1, config.max_concurrency)) as ex:
            for rec in ex.map(_fetch_missing, dedup_queue):
                report.recovered_sources.append(rec)
                if rec.downloaded and rec.body:
                    for ep_url in _extract_api_and_file_urls(
                        rec.url,
                        rec.body,
                        scope_url=report.target_url,
                        same_origin_only=config.same_origin_only,
                        content_type="application/javascript",
                        skip_relative_ts=True,
                    ):
                        _record_endpoint(ep_url, rec.url)


def _wait_for_settle(state: _CdpCollectorState, config: BrowserDiscoveryConfig) -> None:
    """Wait safely for page load + network quiet + configurable settle window (never infinite)."""
    nav_deadline = time.monotonic() + max(1.0, config.nav_timeout)
    while time.monotonic() < nav_deadline and not _is_aborted(config):
        if state.load_fired.wait(timeout=0.1):
            break

    # Settle window for lazy/dynamic imports and runtime-loaded chunks
    settle_end = time.monotonic() + max(0.2, config.settle_time)
    hard_cap = max(nav_deadline, settle_end + min(config.settle_time * 2, 5.0))
    while time.monotonic() < hard_cap and not _is_aborted(config):
        with state.lock:
            inflight = len(state.inflight_reqs)
            quiet_for = time.monotonic() - state.last_network_activity
        if time.monotonic() >= settle_end and (inflight == 0 or quiet_for >= 0.75):
            break
        time.sleep(0.1)


def _collect_via_native_cdp(
    target_url: str,
    config: BrowserDiscoveryConfig,
) -> BrowserDiscoveryReport:
    """Launch isolated headless Chromium/Chrome/Edge and drive full CDP discovery natively."""
    report = BrowserDiscoveryReport(target_url=target_url)
    browser = _find_chromium_binary()
    if not browser:
        report.engine = "unavailable"
        report.status = "unavailable"
        report.error = _format_install_hint()
        return report

    browser_name = Path(browser).name
    report.engine = f"Chromium CDP (Headless — {browser_name})"
    tmp_profile = tempfile.mkdtemp(prefix="pp_browser_")
    proc: Optional[subprocess.Popen[bytes]] = None
    client: Optional[_CdpWsClient] = None
    stderr_lines: List[str] = []

    try:
        args = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-extensions",
            "--disable-sync",
            "--disable-background-networking",
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0",
            f"--user-data-dir={tmp_profile}",
        ]
        if config.respect_tls_insecure:
            args.append("--ignore-certificate-errors")
        if config.proxy_url:
            args.append(f"--proxy-server={config.proxy_url}")
        args.append("about:blank")

        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        def _drain_stderr() -> None:
            if proc is None or proc.stderr is None:
                return
            try:
                for raw in iter(proc.stderr.readline, b""):
                    if len(stderr_lines) < 40:
                        stderr_lines.append(raw.decode("utf-8", errors="ignore"))
            except Exception:
                pass

        stderr_t = threading.Thread(target=_drain_stderr, daemon=True)
        stderr_t.start()

        port_file = Path(tmp_profile) / "DevToolsActivePort"
        launch_deadline = time.monotonic() + max(2.0, config.launch_timeout)
        port: Optional[int] = None
        while time.monotonic() < launch_deadline and not _is_aborted(config):
            if proc.poll() is not None:
                break
            if port_file.is_file():
                lines = port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                if lines and lines[0].strip().isdigit():
                    port = int(lines[0].strip())
                    break
            for ln in list(stderr_lines):
                m = _RE_PORT_FROM_STDERR.search(ln)
                if m:
                    port = int(m.group(1))
                    break
            if port is not None:
                break
            time.sleep(0.1)

        if not port:
            report.status = "failed"
            report.error = "Headless Chromium did not expose a local CDP debugging port within launch timeout."
            return report

        # Locate page target via loopback HTTP
        ws_url = ""
        list_deadline = time.monotonic() + min(config.launch_timeout, 5.0)
        while time.monotonic() < list_deadline and not ws_url:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=3) as resp:
                    targets = json.loads(resp.read().decode("utf-8", errors="replace"))
                ws_url = next(
                    (
                        t.get("webSocketDebuggerUrl")
                        for t in targets
                        if t.get("type") == "page" and t.get("webSocketDebuggerUrl")
                    ),
                    "",
                )
            except Exception:
                time.sleep(0.1)
        if not ws_url:
            report.status = "failed"
            report.error = "No CDP page target available on headless browser."
            return report

        state = _CdpCollectorState(target_url, config)

        def _attach_child(child_sid: str, target_type: str) -> None:
            def _enable_child() -> None:
                if client is None:
                    return
                client.send("Network.enable", session_id=child_sid, timeout=3.0)
                client.send("Debugger.enable", session_id=child_sid, timeout=3.0)
                client.send("Runtime.enable", session_id=child_sid, timeout=3.0)
                if target_type in ("iframe", "page"):
                    client.send("Page.enable", session_id=child_sid, timeout=3.0)
                client.send("Runtime.runIfWaitingForDebugger", session_id=child_sid, timeout=2.0)

            threading.Thread(target=_enable_child, daemon=True).start()

        client = _CdpWsClient(
            ws_url,
            on_event=lambda msg: state.handle_event(msg, on_attach=_attach_child),
            timeout=min(config.launch_timeout, 10.0),
        )

        client.send("Page.enable", timeout=5.0)
        client.send(
            "Network.enable",
            {
                "maxResourceBufferSize": min(config.max_resource_bytes, 10 * 1024 * 1024),
                "maxTotalBufferSize": min(config.max_resource_bytes * 20, 64 * 1024 * 1024),
            },
            timeout=5.0,
        )
        client.send("Debugger.enable", timeout=5.0)
        client.send(
            "Target.setAutoAttach",
            {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
            timeout=5.0,
        )
        if config.extra_headers:
            client.send("Network.setExtraHTTPHeaders", {"headers": config.extra_headers}, timeout=5.0)

        nav_resp = client.send(
            "Page.navigate",
            {"url": target_url},
            timeout=max(3.0, config.nav_timeout),
        )
        nav_err = ((nav_resp.get("result") or {}).get("errorText")) if isinstance(nav_resp, dict) else ""
        if nav_err:
            report.status = "failed"
            report.error = f"Navigation error: {nav_err}"
            return report

        _wait_for_settle(state, config)
        _retrieve_bodies_via_cdp(client.send, state, report, config)
        _post_process_resources_and_sourcemaps(state, report, config)
        report.status = "completed" if report.resources_retrieved > 0 else "partial"
        return report
    except Exception as exc:
        report.status = "failed"
        report.error = f"CDP browser Sources discovery failed: {exc}"
        return report
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                report.cleanup_ok = False
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    report.cleanup_ok = False
        for _ in range(3):
            shutil.rmtree(tmp_profile, ignore_errors=True)
            if not Path(tmp_profile).exists():
                break
            time.sleep(0.15)


def _collect_via_playwright(
    target_url: str,
    config: BrowserDiscoveryConfig,
) -> Optional[BrowserDiscoveryReport]:
    """Use Playwright + CDP session when Playwright is installed; return None if unavailable."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except ImportError:
        return None

    report = BrowserDiscoveryReport(
        target_url=target_url,
        engine="Playwright Chromium (Headless)",
    )
    state = _CdpCollectorState(target_url, config)

    try:
        with sync_playwright() as p:
            launch_kwargs: Dict[str, Any] = {
                "headless": True,
                "timeout": int(config.launch_timeout * 1000),
            }
            if config.proxy_url:
                launch_kwargs["proxy"] = {"server": config.proxy_url}
            browser = p.chromium.launch(**launch_kwargs)
            try:
                ctx_kwargs: Dict[str, Any] = {
                    "ignore_https_errors": config.respect_tls_insecure,
                }
                if config.extra_headers:
                    ctx_kwargs["extra_http_headers"] = config.extra_headers
                context = browser.new_context(**ctx_kwargs)
                page = context.new_page()
                cdp = context.new_cdp_session(page)

                def _cdp_send(
                    method: str,
                    params: Optional[Dict[str, Any]] = None,
                    *,
                    session_id: Optional[str] = None,
                    timeout: float = 8.0,
                ) -> Dict[str, Any]:
                    del session_id, timeout  # Playwright binds cdp session to the page
                    try:
                        res = cdp.send(method, params or {})
                        return {"result": res}
                    except Exception as exc:
                        return {"error": {"message": str(exc)}}

                def _bind_event(ev_name: str) -> None:
                    cdp.on(
                        ev_name,
                        lambda payload, name=ev_name: state.handle_event(
                            {"method": name, "params": payload or {}}
                        ),
                    )

                for ev_name in (
                    "Network.requestWillBeSent",
                    "Network.responseReceived",
                    "Network.loadingFinished",
                    "Network.loadingFailed",
                    "Debugger.scriptParsed",
                    "Page.loadEventFired",
                    "Target.attachedToTarget",
                ):
                    _bind_event(ev_name)

                cdp.send("Page.enable")
                cdp.send(
                    "Network.enable",
                    {
                        "maxResourceBufferSize": min(config.max_resource_bytes, 10 * 1024 * 1024),
                        "maxTotalBufferSize": min(config.max_resource_bytes * 20, 64 * 1024 * 1024),
                    },
                )
                cdp.send("Debugger.enable")
                try:
                    cdp.send(
                        "Target.setAutoAttach",
                        {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True},
                    )
                except Exception:
                    pass

                # Track Playwright workers & service workers
                page.on(
                    "worker",
                    lambda w: state._add_or_update(
                        getattr(w, "url", "") or "",
                        resource_type="Worker",
                        origin_source="worker",
                    ),
                )
                context.on(
                    "serviceworker",
                    lambda sw: state._add_or_update(
                        getattr(sw, "url", "") or "",
                        resource_type="ServiceWorker",
                        origin_source="service_worker",
                    ),
                )

                page.goto(target_url, wait_until="load", timeout=int(config.nav_timeout * 1000))
                state.load_fired.set()
                page.wait_for_timeout(int(max(0.2, config.settle_time) * 1000))

                _retrieve_bodies_via_cdp(_cdp_send, state, report, config)
                _post_process_resources_and_sourcemaps(state, report, config)
                report.status = "completed" if report.resources_retrieved > 0 else "partial"
                return report
            finally:
                try:
                    browser.close()
                except Exception:
                    report.cleanup_ok = False
    except Exception as exc:
        report.status = "failed"
        report.error = f"Playwright browser Sources discovery failed: {exc}"
        return report


def discover_browser_sources(
    target_url: str,
    config: Optional[BrowserDiscoveryConfig] = None,
) -> BrowserDiscoveryReport:
    """Run headless browser Sources discovery using Playwright (preferred) or native CDP."""
    cfg = config or BrowserDiscoveryConfig()
    if _is_aborted(cfg):
        return BrowserDiscoveryReport(target_url=target_url, status="skipped", error="Aborted before launch.")

    pw_report = _collect_via_playwright(target_url, cfg)
    if pw_report is not None and pw_report.status in ("completed", "partial"):
        return pw_report

    if pw_report is not None and pw_report.status == "failed":
        yel = "" if cfg.no_color else Fore.YELLOW
        rst = "" if cfg.no_color else Fore.RESET
        tqdm.write(f"{yel}  [BROWSER] {pw_report.error} — trying local Chromium/Edge CDP fallback.{rst}")

    cdp_report = _collect_via_native_cdp(target_url, cfg)
    if cdp_report.status == "unavailable" and pw_report is not None and pw_report.error:
        cdp_report.error = f"{pw_report.error}\n  {cdp_report.error}"
    if cdp_report.status in ("unavailable", "failed"):
        red = "" if cfg.no_color else Fore.RED
        rst = "" if cfg.no_color else Fore.RESET
        tqdm.write(f"{red}  [BROWSER] {cdp_report.error}{rst}")
    return cdp_report
