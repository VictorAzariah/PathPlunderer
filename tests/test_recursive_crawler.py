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
        browser=False,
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
        browser=False,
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
        browser=False,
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


def test_auto_robots_and_sitemap_included_in_crawl_results_with_dual_base(make_server, tmp_path):
    """Unlinked robots.txt and sitemap.xml are checked automatically and robots /page checks both given and base URL."""
    srv_holder: list = []

    def handler(method, path, headers, body):
        base = srv_holder[0].base_url
        routes = {
            "/app/": (200, {"Content-Type": "text/html"}, b"<html><body>home</body></html>"),
            "/robots.txt": (
                200,
                {"Content-Type": "text/plain"},
                (
                    "User-agent: *\n"
                    "Disallow: /page\n"
                    "Disallow: /secret$\n"
                    "Allow: /docs/*\n"
                    "Disallow: /app/prefixed\n"
                    "Sitemap: /extra-sitemap.xml\n"
                    f"Sitemap: {base}/abs-sitemap.xml\n"
                ).encode("utf-8"),
            ),
            "/page": (200, {"Content-Type": "text/html"}, b'<html><a href="/from-base-page">next</a></html>'),
            "/from-base-page": (200, {"Content-Type": "text/html"}, b"base-follow"),
            "/app/page": (200, {"Content-Type": "text/html"}, b'<html><a href="from-app-page">next</a></html>'),
            "/app/from-app-page": (200, {"Content-Type": "text/html"}, b"app-follow"),
            "/app/secret": (200, {"Content-Type": "text/html"}, b"app-secret"),
            "/docs/": (200, {"Content-Type": "text/html"}, b"root-docs"),
            "/app/docs/": (200, {"Content-Type": "text/html"}, b"app-docs"),
            "/app/prefixed": (200, {"Content-Type": "text/html"}, b"app-prefixed"),
            "/sitemap.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<urlset><url><loc>{base}/sm-page?a=1&amp;b=2</loc></url></urlset>".encode("utf-8"),
            ),
            "/sm-page": (200, {"Content-Type": "text/html"}, b"sm-ok"),
            "/sitemap_index.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<sitemapindex><sitemap><loc>{base}/nested-sm.xml</loc></sitemap></sitemapindex>".encode("utf-8"),
            ),
            "/nested-sm.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<urlset><url><loc>{base}/nested-page</loc></url></urlset>".encode("utf-8"),
            ),
            "/nested-page": (200, {"Content-Type": "text/html"}, b"nested-ok"),
            "/extra-sitemap.xml": (
                200,
                {"Content-Type": "application/xml"},
                "<urlset><url><loc>/extra-base</loc></url></urlset>".encode("utf-8"),
            ),
            "/extra-base": (200, {"Content-Type": "text/html"}, b"extra-base-ok"),
            "/app/extra-sitemap.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<urlset><url><loc>{base}/extra-app</loc></url></urlset>".encode("utf-8"),
            ),
            "/extra-app": (200, {"Content-Type": "text/html"}, b"extra-app-ok"),
            "/abs-sitemap.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<urlset><url><loc>{base}/abs-page</loc></url></urlset>".encode("utf-8"),
            ),
            "/abs-page": (200, {"Content-Type": "text/html"}, b"abs-ok"),
        }
        base_p = path.split("?", 1)[0]
        return routes.get(base_p, (404, {}, b"not found"))

    srv = make_server(handler)
    srv_holder.append(srv)
    wl = tmp_path / "empty.txt"
    wl.write_text("nonexistent_word\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=f"{srv.base_url}/app/",
        wordfile=str(wl),
        threads=4,
        depth=2,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    by_path = {
        urlparse(r.url).path + ("?" + urlparse(r.url).query if urlparse(r.url).query else ""): r
        for r in results
    }

    # robots.txt + /page checked from BOTH user-given URL (/app/page) and base URL (/page)
    assert "/robots.txt" in by_path
    assert "ROBOTS" in by_path["/robots.txt"].note
    assert "/page" in by_path
    assert "/app/page" in by_path
    assert by_path["/page"].discovery_source == "robots:base"
    assert by_path["/app/page"].discovery_source == "robots:target"
    assert "ROBOTS" in by_path["/page"].note
    assert "ROBOTS" in by_path["/app/page"].note
    assert "/app/secret" in by_path
    assert srv.count_requests("/secret") >= 1  # checked at base URL too (404)
    assert "/docs/" in by_path
    assert "/app/docs/" in by_path
    assert "/app/prefixed" in by_path
    assert srv.count_requests("/app/app/prefixed") == 0

    # Pages discovered from robots.txt entries are also crawled recursively
    assert "/from-base-page" in by_path
    assert "/app/from-app-page" in by_path

    # sitemap.xml, sitemap_index.xml, relative & absolute Sitemap: directives all included
    assert "/sitemap.xml" in by_path
    assert "/sm-page?a=1&b=2" in by_path
    assert "SITEMAP" in by_path["/sm-page?a=1&b=2"].note
    assert "/nested-sm.xml" in by_path
    assert "/nested-page" in by_path
    assert "/extra-sitemap.xml" in by_path
    assert "/app/extra-sitemap.xml" in by_path
    assert "/extra-base" in by_path
    assert "/extra-app" in by_path
    assert "/abs-sitemap.xml" in by_path
    assert "/abs-page" in by_path
    assert srv.count_requests("/app/abs-sitemap.xml") == 0


def test_robots_in_subpath_and_wordlist_dedup_and_no_crawl(make_server, tmp_path):
    """robots.txt under subpath expands /page to both /app/page and /page; deduped with wordlist; skipped with --no-crawl."""
    routes = {
        "/app/": (200, {"Content-Type": "text/html"}, b"<html>app home</html>"),
        "/app/robots.txt": (200, {"Content-Type": "text/plain"}, b"User-agent: *\nDisallow: /page\n"),
        "/app/page": (200, {"Content-Type": "text/html"}, b"app-page"),
        "/page": (200, {"Content-Type": "text/html"}, b"base-page"),
        "/sitemap.xml": (200, {"Content-Type": "application/xml"}, b"<urlset><url><loc>/sm-hit</loc></url></urlset>"),
        "/sm-hit": (200, {"Content-Type": "text/html"}, b"sm-hit"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("robots.txt\n", encoding="utf-8")

    # 1. With crawl enabled and robots.txt also in wordlist: requested once, both /app/page & /page found
    scanner = PathPlunderer(
        browser=False,
        url=f"{srv.base_url}/app/",
        wordfile=str(wl),
        threads=2,
        depth=1,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    paths = {urlparse(r.url).path for r in results}
    assert "/app/robots.txt" in paths
    assert "/app/page" in paths
    assert "/page" in paths
    assert "/sm-hit" in paths
    assert srv.count_requests("/app/robots.txt") == 1

    # 2. With --no-crawl (and probe disabled to isolate crawl seeding): robots/sitemap crawl seeding does not run
    srv.requests.clear()
    wl2 = tmp_path / "w2.txt"
    wl2.write_text("other\n", encoding="utf-8")
    scanner_nc = PathPlunderer(
        browser=False,
        url=f"{srv.base_url}/app/",
        wordfile=str(wl2),
        threads=2,
        crawl=False,
        probe=False,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    scanner_nc.checkAndRun()
    assert srv.count_requests("/robots.txt") == 0
    assert srv.count_requests("/sitemap.xml") == 0
    assert srv.count_requests("/app/robots.txt") == 0


def test_robots_nested_sitemap_index_works_with_depth_one(make_server, tmp_path):
    """Child sitemaps from robots Sitemap: and <sitemapindex> stay at depth 0 so depth=1 still crawls their URLs."""
    srv_holder: list = []

    def handler(method, path, headers, body):
        base = srv_holder[0].base_url
        routes = {
            "/": (200, {"Content-Type": "text/html"}, b"<html>root</html>"),
            "/robots.txt": (200, {"Content-Type": "text/plain"}, b"Sitemap: /sm-index.xml\n"),
            "/sm-index.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<sitemapindex><sitemap><loc>{base}/sm-leaf.xml</loc></sitemap></sitemapindex>".encode("utf-8"),
            ),
            "/sm-leaf.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<urlset><url><loc>{base}/leaf-page</loc></url></urlset>".encode("utf-8"),
            ),
            "/leaf-page": (200, {"Content-Type": "text/html"}, b"leaf"),
        }
        return routes.get(path, (404, {}, b""))

    srv = make_server(handler)
    srv_holder.append(srv)
    wl = tmp_path / "w.txt"
    wl.write_text("unused\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        depth=1,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    paths = {urlparse(r.url).path for r in results}
    assert "/sm-index.xml" in paths
    assert "/sm-leaf.xml" in paths
    assert "/leaf-page" in paths


def test_detects_all_sitemap_possibilities(make_server, tmp_path):
    """Detects namespaced XML/CDATA, gzip .xml.gz, text, JSON, HTML, Link header, <link rel=sitemap>, and arbitrary *sitemap* URLs."""
    import gzip

    srv_holder: list = []

    def handler(method, path, headers, body):
        base = srv_holder[0].base_url
        gz_payload = gzip.compress(
            f"<urlset><url><loc>{base}/gz-page</loc></url></urlset>".encode("utf-8")
        )
        routes = {
            "/": (
                200,
                {
                    "Content-Type": "text/html",
                    "Link": '</hdr-map.xml>; rel="sitemap"',
                },
                (
                    '<html>'
                    '<link href="/tag-map.xml" rel="sitemap">'
                    '<a href="/custom-sitemap-v2.php">map</a>'
                    '<a href="/index.php?sitemap=api">api-map</a>'
                    '</html>'
                ).encode("utf-8"),
            ),
            "/hdr-map.xml": (
                200,
                {"Content-Type": "application/xml"},
                f'<sm:urlset xmlns:sm="http://www.sitemaps.org/schemas/sitemap/0.9"><sm:url><sm:loc><![CDATA[{base}/hdr-page]]></sm:loc></sm:url></sm:urlset>'.encode("utf-8"),
            ),
            "/hdr-page": (200, {"Content-Type": "text/html"}, b"hdr"),
            "/tag-map.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<urlset><url><loc>{base}/tag-page</loc></url></urlset>".encode("utf-8"),
            ),
            "/tag-page": (200, {"Content-Type": "text/html"}, b"tag"),
            "/sitemap.xml.gz": (200, {"Content-Type": "application/gzip"}, gz_payload),
            "/gz-page": (200, {"Content-Type": "text/html"}, b"gz"),
            "/sitemap.txt": (
                200,
                {"Content-Type": "text/plain"},
                f"# comment\n{base}/txt-page-1\n/txt-page-2\n".encode("utf-8"),
            ),
            "/txt-page-1": (200, {"Content-Type": "text/html"}, b"t1"),
            "/txt-page-2": (200, {"Content-Type": "text/html"}, b"t2"),
            "/sitemap.html": (
                200,
                {"Content-Type": "text/html"},
                b'<html><a href="/html-sm-page">html-sm</a></html>',
            ),
            "/html-sm-page": (200, {"Content-Type": "text/html"}, b"html-sm"),
            "/wp-sitemap.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<urlset><url><loc>{base}/wp-sm-page</loc></url></urlset>".encode("utf-8"),
            ),
            "/wp-sm-page": (200, {"Content-Type": "text/html"}, b"wp"),
            "/custom-sitemap-v2.php": (
                200,
                {"Content-Type": "application/json"},
                f'{{"urls":["{base}/json-sm-page","/json-sm-rel"]}}'.encode("utf-8"),
            ),
            "/json-sm-page": (200, {"Content-Type": "text/html"}, b"j1"),
            "/json-sm-rel": (200, {"Content-Type": "text/html"}, b"j2"),
            "/index.php": (
                200,
                {"Content-Type": "text/plain"},
                b"/query-sm-page\n",
            ),
            "/query-sm-page": (200, {"Content-Type": "text/html"}, b"q"),
        }
        base_p = path.split("?", 1)[0]
        if base_p == "/index.php" and "sitemap=api" not in path:
            return (404, {}, b"")
        return routes.get(base_p, (404, {}, b""))

    srv = make_server(handler)
    srv_holder.append(srv)
    wl = tmp_path / "w.txt"
    wl.write_text("unused\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=4,
        depth=1,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    by_path = {urlparse(r.url).path: r for r in results}

    for expected in (
        "/hdr-page",
        "/tag-page",
        "/gz-page",
        "/txt-page-1",
        "/txt-page-2",
        "/html-sm-page",
        "/wp-sm-page",
        "/json-sm-page",
        "/json-sm-rel",
        "/query-sm-page",
    ):
        assert expected in by_path, f"Missing sitemap-discovered page: {expected}"
        assert "SITEMAP" in by_path[expected].note
