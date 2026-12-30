"""Tests for directory listing detection, entry parsing, and --list-dir behavior."""

from __future__ import annotations

from urllib.parse import urlparse

from pathplunderer.modes.dir.directory_listing import is_directory_listing, parse_directory_listing
from pathplunderer.modes.dir.scanner import PathPlunderer


def test_directory_listing_parser_variants():
    apache_html = """
    <html><head><title>Index of /uploads/</title></head>
    <body><h1>Index of /uploads/</h1>
    <table><tr><th><a href="?C=N;O=D">Name</a></th></tr>
    <tr><td><a href="/">Parent Directory</a></td></tr>
    <tr><td><a href="report.pdf">report.pdf</a></td></tr>
    <tr><td><a href="backups/">backups/</a></td></tr>
    </table></body></html>
    """
    assert is_directory_listing(apache_html, status_code=200) is True
    parsed = parse_directory_listing("https://example.com/uploads/", apache_html)
    assert [f.name for f in parsed.files] == ["report.pdf"]
    assert [d.name for d in parsed.directories] == ["backups"]

    python_html = """
    <!DOCTYPE HTML><html><title>Directory listing for /files/</title>
    <body><h1>Directory listing for /files/</h1><hr><ul>
    <li><a href="notes.txt">notes.txt</a></li>
    <li><a href="sub/">sub/</a></li>
    </ul><hr></body></html>
    """
    assert is_directory_listing(python_html, status_code=200) is True
    parsed_py = parse_directory_listing("https://example.com/files/", python_html)
    assert [e.name for e in parsed_py.entries] == ["notes.txt", "sub"]


def test_directory_listing_no_uncontrolled_crawling_by_default(make_server, tmp_path):
    listing_html = b"""
    <html><head><title>Index of /uploads/</title></head>
    <body><h1>Index of /uploads/</h1>
    <a href="../">Parent Directory</a>
    <a href="secret.txt">secret.txt</a>
    <a href="db.sql">db.sql</a>
    <a href="nested/">nested/</a>
    </body></html>
    """
    routes = {
        "/": (200, {}, b'<html><a href="/uploads/">Uploads</a></html>'),
        "/uploads/": (200, {"Content-Type": "text/html"}, listing_html),
        "/uploads/secret.txt": (200, {}, b"secret-content"),
        "/uploads/db.sql": (200, {}, b"SELECT 1;"),
        "/uploads/nested/": (200, {}, b"<html><a href='deep.txt'>deep</a></html>"),
        "/uploads/nested/deep.txt": (200, {}, b"should not crawl"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("uploads\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        quiet=True,
        no_progress=True,
        no_color=True,
        list_dir=False,
    )
    results = scanner.checkAndRun()

    # Listing detected and parsed
    assert len(scanner.directory_listings) == 1
    listing_key = next(iter(scanner.directory_listings.keys()))
    assert listing_key.endswith("/uploads/")
    assert {e.name for e in scanner.directory_listings[listing_key].entries} == {
        "secret.txt",
        "db.sql",
        "nested",
    }

    # Entries recorded in results
    result_paths = {urlparse(r.url).path for r in results}
    assert "/uploads/" in result_paths
    assert "/uploads/secret.txt" in result_paths
    assert "/uploads/db.sql" in result_paths
    assert "/uploads/nested/" in result_paths

    # No per-file HTTP requests or uncontrolled recursion into listed items!
    assert srv.count_requests("/uploads/secret.txt") == 0
    assert srv.count_requests("/uploads/db.sql") == 0
    assert srv.count_requests("/uploads/nested/") == 0
    assert srv.count_requests("/uploads/nested/deep.txt") == 0


def test_list_dir_flag_checks_visible_entries(make_server, tmp_path):
    listing_html = b"""
    <html><head><title>Index of /uploads/</title></head>
    <body><h1>Index of /uploads/</h1>
    <a href="secret.txt">secret.txt</a>
    <a href="nested/">nested/</a>
    </body></html>
    """
    routes = {
        "/": (200, {}, b"<html>home</html>"),
        "/uploads": (301, {"Location": "/uploads/"}, b""),
        "/uploads/": (200, {"Content-Type": "text/html"}, listing_html),
        "/uploads/secret.txt": (200, {}, b"secret-data"),
        "/uploads/nested/": (200, {}, b"nested-ok"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("uploads\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        quiet=True,
        no_progress=True,
        no_color=True,
        list_dir=True,
    )
    results = scanner.checkAndRun()
    assert srv.count_requests("/uploads/secret.txt") == 1
    assert any(r.note == "LIST-DIR" and r.url.endswith("/uploads/secret.txt") for r in results)
