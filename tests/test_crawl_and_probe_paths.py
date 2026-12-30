"""Tests for independent --crawl-path and --probe-path path contexts."""

from __future__ import annotations

from urllib.parse import urlparse

from pathplunderer.modes.dir.scanner import PathPlunderer


def test_crawl_path_and_probe_path_independence(make_server, tmp_path):
    routes = {
        "/app/": (
            200,
            {"Content-Type": "text/html"},
            b'<html><a href="dashboard.html">Dash</a><script src="config.js"></script></html>',
        ),
        "/app/dashboard.html": (200, {}, b"<html>app dash</html>"),
        "/secure/dashboard.html": (200, {}, b"<html>secure dash</html>"),
        "/portal/dashboard.html": (200, {}, b"<html>portal dash</html>"),
        "/app/config.js": (200, {"Content-Type": "application/javascript"}, b"console.log('app');"),
        "/admin/config.js": (200, {"Content-Type": "application/javascript"}, b"console.log('admin');"),
        "/internal/config.js": (200, {"Content-Type": "application/javascript"}, b"console.log('internal');"),
        "/admin/.env": (200, {}, b"DB_PASS=dummy"),
        "/internal/.env": (200, {}, b"DB_PASS=dummy2"),
        # Trap routes that would show up ONLY if crawl/probe leaked into each other
        "/admin/dashboard.html": (200, {}, b"should NOT be crawled unless probed"),
        "/secure/.env": (200, {}, b"should NOT be probed by --crawl-path"),
    }

    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("nonexistent_entry\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=f"{srv.base_url}/app/",
        wordfile=str(wl),
        threads=4,
        quiet=True,
        no_progress=True,
        no_color=True,
        crawl_paths=["/secure", "/portal"],
        probe_paths=["/admin", "/internal"],
    )
    results = scanner.checkAndRun()
    found_paths = {urlparse(r.url).path for r in results}

    # Crawl checked original source context + crawl-paths
    assert "/app/dashboard.html" in found_paths
    assert "/secure/dashboard.html" in found_paths
    assert "/portal/dashboard.html" in found_paths

    # Probe checked original asset context + probe-paths
    assert "/app/config.js" in found_paths
    assert "/admin/config.js" in found_paths
    assert "/internal/config.js" in found_paths
    assert "/admin/.env" in found_paths
    assert "/internal/.env" in found_paths

    # Verify independence between crawl and probe configurations
    assert srv.count_requests("/admin/dashboard.html") == 0
    assert srv.count_requests("/secure/.env") == 0
    assert "/admin/dashboard.html" not in found_paths
    assert "/secure/.env" not in found_paths


def test_probe_runs_in_all_discovered_directories(make_server, tmp_path):
    routes = {
        "/app/": (
            200,
            {"Content-Type": "text/html"},
            b'<html><a href="crawled_dir/page.html">c</a><a href="images/logo.txt">img</a></html>',
        ),
        "/app/crawled_dir/page.html": (200, {}, b"crawled"),
        "/app/images/logo.txt": (200, {}, b"logo"),
        "/app/word_dir": (301, {"Location": "/app/word_dir/"}, b""),
        "/app/word_dir/": (200, {}, b"word-dir"),
        "/robots.txt": (200, {"Content-Type": "text/plain"}, b"Disallow: /robots_dir/info.html\n"),
        "/robots_dir/info.html": (200, {}, b"robots-info"),
        # Sensitive files placed in EVERY directory type
        "/.env": (200, {}, b"ROOT=1"),
        "/app/.env": (200, {}, b"APP=1"),
        "/app/word_dir/.env": (200, {}, b"WORD=1"),
        "/app/crawled_dir/.env": (200, {}, b"CRAWLED=1"),
        "/app/images/.env": (200, {}, b"IMAGES=1"),
        "/robots_dir/.env": (200, {}, b"ROBOTS=1"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("word_dir\n", encoding="utf-8")

    # Probe is ON by default (no probe=True passed!)
    scanner = PathPlunderer(
        browser=False,
        url=f"{srv.base_url}/app/",
        wordfile=str(wl),
        threads=4,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    found_paths = {urlparse(r.url).path for r in results}

    assert "/.env" in found_paths
    assert "/app/.env" in found_paths
    assert "/app/word_dir/.env" in found_paths
    assert "/app/crawled_dir/.env" in found_paths
    assert "/app/images/.env" in found_paths
    assert "/robots_dir/.env" in found_paths
