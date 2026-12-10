"""Tests for recursive crawling (A -> B -> C -> D), safety limits, and 429/503 Retry-After."""

from __future__ import annotations

import threading
from urllib.parse import urlparse

from pathplunderer.modes.dir.scanner import PathPlunderer


def test_recursive_crawler_discovers_nested_chain_and_stops_cycles(make_server, tmp_path):
    external_called = False

    routes = {
        "/": (
            200,
            {"Content-Type": "text/html"},
            b'<html><a href="page_a.html">A</a><a href="https://external.example.org/out">Out</a></html>',
        ),
        "/page_a.html": (
            200,
            {"Content-Type": "text/html"},
            b'<html><a href="sub/page_b.html?tab=1#frag">B</a><a href="/">Home</a></html>',
        ),
        "/sub/page_b.html": (
            200,
            {"Content-Type": "text/html"},
            b'<html><iframe src="../deep/page_c.html"></iframe><a href="page_b.html?tab=2">B2</a></html>',
        ),
        "/deep/page_c.html": (
            200,
            {"Content-Type": "text/html"},
            b'<html><script src="/assets/app.js"></script><a href="page_d.html">D</a><a href="../page_a.html">CycleA</a></html>',
        ),
        "/deep/page_d.html": (
            200,
            {"Content-Type": "text/html"},
            b'<html><p>Leaf D</p></html>',
        ),
        "/assets/app.js": (
            200,
            {"Content-Type": "application/javascript"},
            b'fetch("/api/secret-endpoint");',
        ),
        "/api/secret-endpoint": (200, {"Content-Type": "application/json"}, b'{"ok":true}'),
    }

    def handler(method, path, headers, body):
        if "external.example.org" in headers.get("Host", ""):
            nonlocal external_called
            external_called = True
        base_path = path.split("?", 1)[0]
        return routes.get(base_path, (404, {}, b"not found"))

    srv = make_server(handler)
    wl = tmp_path / "empty.txt"
    wl.write_text("nonexistent\n", encoding="utf-8")

    scanner = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl),
        threads=4,
        depth=6,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    found_paths = {urlparse(r.url).path + ("?" + urlparse(r.url).query if urlparse(r.url).query else "") for r in results}

    assert "/page_a.html" in found_paths
    assert "/sub/page_b.html?tab=1" in found_paths
    assert "/sub/page_b.html?tab=2" in found_paths
    assert "/deep/page_c.html" in found_paths
    assert "/deep/page_d.html" in found_paths
    assert "/api/secret-endpoint" in found_paths
    assert not external_called

    # Verify each page was not repeatedly requested
    assert srv.count_requests("/deep/page_d.html") == 1
    assert srv.count_requests("/page_a.html") == 1

    # Verify source-page metadata preserved
    page_d_res = [r for r in results if r.url.endswith("/deep/page_d.html")]
    assert len(page_d_res) == 1
    assert page_d_res[0].source_page.endswith("/deep/page_c.html")
    assert page_d_res[0].crawl_depth >= 1


def test_recursive_crawler_respects_depth_limit(make_server, tmp_path):
    routes = {
        "/": (200, {}, b'<a href="/a.html">A</a>'),
        "/a.html": (200, {}, b'<a href="/b.html">B</a>'),
        "/b.html": (200, {}, b'<a href="/c.html">C</a>'),
        "/c.html": (200, {}, b'<a href="/d.html">D</a>'),
        "/d.html": (200, {}, b'done'),
    }

    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("unused_xyz\n", encoding="utf-8")

    scanner = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        depth=2,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    urls = {urlparse(r.url).path for r in results}
    assert "/a.html" in urls
    assert "/b.html" in urls
    assert "/c.html" not in urls
    assert "/d.html" not in urls


def test_redirect_loop_and_429_retry_after(make_server, tmp_path):
    rate_calls = 0
    lock = threading.Lock()

    def handler(method, path, headers, body):
        nonlocal rate_calls
        if path == "/":
            return (200, {}, b'<a href="/loop1">L1</a><a href="/throttled">T</a>')
        if path == "/loop1":
            return (302, {"Location": "/loop2"}, b"")
        if path == "/loop2":
            return (302, {"Location": "/loop1"}, b"")
        if path == "/throttled":
            with lock:
                rate_calls += 1
                if rate_calls == 1:
                    return (429, {"Retry-After": "0.05"}, b"slow down")
                return (200, {}, b"recovered-ok")
        return (404, {}, b"")

    srv = make_server(handler)
    wl = tmp_path / "w.txt"
    wl.write_text("none\n", encoding="utf-8")

    scanner = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        depth=4,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    # Redirect loop stopped cleanly after single hop each
    assert srv.count_requests("/loop1") <= 2
    assert srv.count_requests("/loop2") == 1
    # 429 respected Retry-After and recovered
    throttled_hits = [r for r in results if r.url.endswith("/throttled")]
    assert len(throttled_hits) == 1
    assert throttled_hits[0].status == 200
    assert scanner.controller.rate_limit_hits >= 1
