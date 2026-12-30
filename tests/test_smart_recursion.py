"""Tests for smart recursion deduplication, --case-sensitive-paths, and directory candidates."""

from __future__ import annotations

from types import SimpleNamespace

from pathplunderer.modes.dir.recursion import RecursionManager
from pathplunderer.modes.dir.scanner import PathPlunderer


def test_case_insensitive_smart_recursion_deduplicates_mixed_case():
    rm = RecursionManager(
        base_url="https://example.com/",
        max_depth=4,
        smart_recurse=True,
        case_sensitive_paths=False,
        debug_recursion=True,
    )
    rm.seed_root()
    assert rm.pop_next().url == "https://example.com/"

    assert rm.enqueue("https://example.com/Admin/", source="wordlist", reason="trailing_slash") is True
    assert rm.enqueue("https://example.com/admin/", source="crawl", reason="link") is False
    assert rm.enqueue("https://example.com/ADMIN/", source="wordlist", reason="trailing_slash") is False
    assert rm.enqueue("https://example.com/AdMiN", source="crawl", reason="link") is False

    cand = rm.pop_next()
    assert cand is not None
    # Original casing preserved for display/scanning
    assert cand.url == "https://example.com/Admin/"
    assert rm.pop_next() is None
    assert any("already_queued" in evt or "already_scanned" in evt for evt in rm.debug_events)


def test_case_sensitive_paths_allows_distinct_case_variants():
    rm = RecursionManager(
        base_url="https://example.com/",
        max_depth=4,
        smart_recurse=True,
        case_sensitive_paths=True,
        debug_recursion=True,
    )
    rm.seed_root()
    rm.pop_next()

    assert rm.enqueue("https://example.com/Admin/", source="wordlist") is True
    assert rm.enqueue("https://example.com/admin/", source="wordlist") is True
    assert rm.enqueue("https://example.com/ADMIN/", source="wordlist") is True

    queued = []
    while True:
        c = rm.pop_next()
        if c is None:
            break
        queued.append(c.url)
    assert queued == [
        "https://example.com/Admin/",
        "https://example.com/admin/",
        "https://example.com/ADMIN/",
    ]


def test_smart_skip_and_redirect_location_normalization():
    rm = RecursionManager(
        base_url="https://example.com/app/",
        max_depth=4,
        smart_recurse=True,
        case_sensitive_paths=False,
        debug_recursion=True,
    )
    rm.seed_root()
    rm.pop_next()

    # Static dirs skipped
    assert rm.enqueue("https://example.com/app/images/", source="crawl") is False
    assert any("smart_skip:images" in evt for evt in rm.debug_events)

    # Redirect Location '/app/admin/' on '/app/admin' must NOT double path to '/app/admin/app/admin/'
    fake_resp = SimpleNamespace(
        status_code=301,
        url="https://example.com/app/admin",
        headers={"Location": "/app/admin/"},
    )
    added = rm.evaluate_response_for_dirs(
        request_url="https://example.com/app/admin",
        resp=fake_resp,
        source="wordlist",
    )
    assert added == ["https://example.com/app/admin/"]
    assert rm.pop_next().url == "https://example.com/app/admin/"


def test_end_to_end_smart_recursion_mixed_case_and_override(make_server, tmp_path):
    routes = {
        "/": (
            200,
            {},
            b'<html><a href="/Admin/">Admin</a><a href="/admin/">admin</a><a href="/ADMIN/">ADMIN</a><a href="/images/pic.png">pic</a></html>',
        ),
        "/Admin/": (200, {}, b"<html><a href='secret.txt'>secret</a></html>"),
        "/Admin/secret.txt": (200, {}, b"ok-admin"),
        "/admin/": (200, {}, b"<html><a href='lower.txt'>lower</a></html>"),
        "/admin/lower.txt": (200, {}, b"ok-lower"),
        "/ADMIN/": (200, {}, b"<html><a href='upper.txt'>upper</a></html>"),
        "/ADMIN/upper.txt": (200, {}, b"ok-upper"),
        "/images/": (200, {}, b"<html><a href='skipme.txt'>skip</a></html>"),
        "/images/skipme.txt": (200, {}, b"static"),
    }

    def handler(method, path, headers, body):
        return routes.get(path, (404, {}, b"not found"))

    srv = make_server(handler)
    wl = tmp_path / "words.txt"
    wl.write_text("Admin\nadmin\nADMIN\nimages\npanel\n", encoding="utf-8")

    # Default: case-insensitive deduplication -> only one recursive scan for /Admin/ (or /admin/)
    s1 = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        quiet=True,
        no_progress=True,
        no_color=True,
        case_sensitive_paths=False,
        debug_recursion=True,
    )
    res1 = s1.checkAndRun()
    # /images/ must NOT be scanned for panel
    assert srv.count_requests("/images/panel") == 0
    # Only ONE of /Admin/panel, /admin/panel, /ADMIN/panel should have been requested!
    panel_reqs = [p for p in srv.request_paths() if p.lower().endswith("/panel")]
    assert len(panel_reqs) == 2  # /panel at root + 1 inside /Admin/ (or /admin/)
    assert any("/admin/secret.txt" in r.url.lower() for r in res1)

    # Case-sensitive override: scans all three variants independently
    srv.requests.clear()
    s2 = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        quiet=True,
        no_progress=True,
        no_color=True,
        case_sensitive_paths=True,
    )
    res2 = s2.checkAndRun()
    panel_reqs2 = [p for p in srv.request_paths() if p.endswith("/panel")]
    assert "/Admin/panel" in panel_reqs2
    assert "/admin/panel" in panel_reqs2
    assert "/ADMIN/panel" in panel_reqs2
    assert any(r.url.endswith("/Admin/secret.txt") for r in res2)
    assert any(r.url.endswith("/admin/lower.txt") for r in res2)
    assert any(r.url.endswith("/ADMIN/upper.txt") for r in res2)
