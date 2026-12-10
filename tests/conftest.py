"""Shared local HTTP fixture server and helper utilities for PathPlunderer tests."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest


RouteResponse = Tuple[int, Dict[str, str], bytes]
RouteHandler = Callable[[str, str, Dict[str, str], bytes], RouteResponse]


class LocalTestServer:
    """Thread-safe local HTTP fixture server recording all received requests."""

    def __init__(self, handler_fn: RouteHandler) -> None:
        self.handler_fn = handler_fn
        self.requests: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                hdrs = {k: v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append(
                        {
                            "method": self.command,
                            "path": self.path,
                            "headers": hdrs,
                            "body": body,
                        }
                    )
                status, resp_headers, resp_body = parent.handler_fn(
                    self.command, self.path, hdrs, body
                )
                self.send_response(status)
                has_ct = any(k.lower() == "content-type" for k in resp_headers)
                if not has_ct:
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(resp_body)))
                for hk, hv in resp_headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                if self.command != "HEAD" and resp_body:
                    self.wfile.write(resp_body)

            def do_GET(self) -> None:
                self._handle()

            def do_HEAD(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def do_PUT(self) -> None:
                self._handle()

            def do_OPTIONS(self) -> None:
                self._handle()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def count_requests(self, path_prefix: str = "") -> int:
        with self._lock:
            if not path_prefix:
                return len(self.requests)
            return sum(1 for r in self.requests if r["path"].startswith(path_prefix))

    def request_paths(self) -> List[str]:
        with self._lock:
            return [r["path"] for r in self.requests]

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture
def make_server():
    """Factory fixture yielding LocalTestServer instances and ensuring cleanup."""
    servers: List[LocalTestServer] = []

    def _create(handler_fn: RouteHandler) -> LocalTestServer:
        srv = LocalTestServer(handler_fn)
        servers.append(srv)
        return srv

    yield _create
    for s in servers:
        s.close()
