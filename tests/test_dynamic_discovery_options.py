"""End-to-end local-fixture tests for --db, -E, -g, --links, --smart, and --thorough."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List

from pathplunderer.cli import _build_dir_parser
from pathplunderer.modes.dir.scanner import PathPlunderer


def _start_server():
    requested: List[str] = []
    lock = threading.Lock()
    pages: Dict[str, tuple[int, str, str]] = {
        "/": (
            200,
            "text/html",
            "<html><body>"
            '<a href="/report.php">report</a>'
            '<a href="/hiddenword/overview">overview</a>'
            '<a href="/billing_portal/a1b2c3d4e5f60718293a">bp</a>'
            '<a href="/same.php">same</a>'
            '<img src="/logo.png">'
            "</body></html>",
        ),
        "/index.html": (
            200,
            "text/html",
            '<html><body><a href="/secretword/panel">panel</a></body></html>',
        ),
        "/report.php": (200, "text/html", "<html><body>report</body></html>"),
        "/report.php.bak": (
            200,
            "text/plain",
            'db_password = "BackupDummyPassword!2027#"\n',
        ),
        "/admin.php": (200, "text/html", "<html><body>found via -E</body></html>"),
        "/admin.php.old": (200, "text/plain", "old admin backup"),
        "/.report.php.swp": (200, "text/plain", "vim swap backup"),
        "/report.bak.php": (200, "text/plain", "stem bak php"),
        "/report_old.php": (200, "text/plain", "stem old php"),
        "/same.php": (200, "text/plain", "EXACT_SAME_CONTENT"),
        "/same.php.bak": (200, "text/plain", "EXACT_SAME_CONTENT"),
        "/hiddenword": (200, "text/plain", "found via -g / --links from crawl"),
        "/billing": (200, "text/plain", "found via compound sub-token split"),
        "/billing_portal": (200, "text/html", "<html><body>bp</body></html>"),
        "/logo.png": (200, "image/png", "PNG"),
        "/admin": (200, "text/html", "<html><body>admin</body></html>"),
        "/admin.bak": (200, "text/plain", "dir-less admin bak"),
        "/admin.zip": (200, "application/zip", "PK-FAKE-ADMIN-ZIP"),
        "/env.js": (200, "application/javascript", "window.CFG = {};"),
        "/env.js.bak": (200, "text/plain", "backup of probed env.js"),
        "/sub/": (200, "text/html", "<html><body>sub</body></html>"),
        "/sub/.bak": (200, "text/plain", "MUST_NOT_REQUEST"),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_HEAD(self) -> None:
            self.do_GET(head_only=True)

        def do_GET(self, head_only: bool = False) -> None:
            p = self.path.split("?", 1)[0]
            with lock:
                requested.append(p)
            entry = pages.get(p)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            code, ctype, body = entry
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if p == "/":
                self.send_header("X-Powered-By", "PHP/8.2.0")
                self.send_header("Content-Disposition", 'inline; filename="portal_export.jsp"')
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if not head_only:
                self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/", requested


def test_cli_composite_smart_and_thorough_flags():
    p = _build_dir_parser()
    a_db = p.parse_args(["-u", "https://example.test", "--db"])
    a_db2 = p.parse_args(["-u", "https://example.test", "--discover-backup"])
    assert a_db.collect_backups is True and a_db2.collect_backups is True

    a_e = p.parse_args(["-u", "https://example.test", "-E"])
    a_e2 = p.parse_args(["-u", "https://example.test", "--collect-extensions"])
    assert a_e.collect_extensions is True and a_e2.collect_extensions is True

    a_g = p.parse_args(["-u", "https://example.test", "-g"])
    a_g2 = p.parse_args(["-u", "https://example.test", "--collect-words"])
    assert a_g.collect_words is True and a_g2.collect_words is True

    a_l = p.parse_args(["-u", "https://example.test", "--links"])
    assert a_l.extract_links is True

    # Simulate main()'s composite expansion
    a_smart = p.parse_args(["-u", "https://example.test", "--smart"])
    assert a_smart.smart is True
    a_th = p.parse_args(["-u", "https://example.test", "--thorough"])
    assert a_th.thorough is True


def test_db_ext_words_links_work_end_to_end_without_junk_exts(tmp_path: Path):
    srv, base_url, requested = _start_server()
    try:
        wl = tmp_path / "wl.txt"
        wl.write_text("admin\nsub\n", encoding="utf-8")

        scanner = PathPlunderer(
            url=base_url,
            wordfile=str(wl),
            collect_backups=True,
            collect_extensions=True,
            collect_words=True,
            extract_links=True,
            probe=False,
            browser=False,
            no_progress=True,
            no_color=True,
        )
        results = scanner.checkAndRun()
        urls = {r.url for r in results}

        # -E collected .php from crawl and rescanned wordlist -> found /admin.php (and NOT junk .png!)
        assert ".php" in scanner.exts
        assert ".png" not in scanner.exts
        assert any(u.endswith("/admin.php") for u in urls)
        assert not any(r.endswith(".png") and not r.endswith("/logo.png") for r in requested)

        # -g / --links collected hiddenword from crawl and rescanned / -> found /hiddenword
        assert any(u.endswith("/hiddenword") for u in urls)

        # --db checked backups on dirbust AND crawled files, scanned backup body for secrets, and avoided /sub/.bak
        assert any(u.endswith("/admin.bak") and any(r.url == u and r.note == "BACKUP" for r in results) for u in urls)
        assert any(u.endswith("/admin.zip") for u in urls)
        assert any(u.endswith("/report.php.bak") for u in urls)
        assert any(u.endswith("/.report.php.swp") for u in urls)
        assert any(u.endswith("/report.bak.php") for u in urls)
        assert any(u.endswith("/report_old.php") for u in urls)
        assert any(u.endswith("/admin.php.old") for u in urls)
        # Soft-backup FP guard: /same.php.bak echoes /same.php identically and must NOT be reported as BACKUP
        assert not any(r.url.endswith("/same.php.bak") and r.note == "BACKUP" for r in results)
        # Compound sub-token split & hex-hash rejection
        assert any(u.endswith("/billing") for u in urls)
        assert "a1b2c3d4e5f60718293a" not in scanner.discovered_words
        # Tech-stack header & Content-Disposition extension inference (.phtml / .inc / .jsp)
        assert ".phtml" in scanner.exts or ".inc" in scanner.exts
        assert ".jsp" in scanner.exts
        assert "/sub/.bak" not in requested
        assert any(s["type"] == "Hardcoded Password" and "report.php.bak" in s["source_file"] for s in scanner.all_secrets)
    finally:
        srv.shutdown()
        srv.server_close()


def test_probe_hit_backups_are_checked_under_db(tmp_path: Path):
    srv, base_url, _ = _start_server()
    try:
        wl = tmp_path / "wl.txt"
        wl.write_text("dummy\n", encoding="utf-8")
        scanner = PathPlunderer(
            url=base_url,
            wordfile=str(wl),
            collect_backups=True,
            probe=True,
            browser=False,
            no_progress=True,
            no_color=True,
        )
        res = scanner.checkAndRun()
        urls = {r.url for r in res}
        assert any(u.endswith("/env.js") for u in urls)
        assert any(u.endswith("/env.js.bak") for u in urls)
    finally:
        srv.shutdown()
        srv.server_close()


def test_links_alone_enables_word_collection_and_smart_thorough_behavior(tmp_path: Path):
    srv, base_url, _ = _start_server()
    try:
        wl = tmp_path / "wl.txt"
        wl.write_text("admin\n", encoding="utf-8")

        # --links alone should harvest crawl words and find /hiddenword
        s_links = PathPlunderer(
            url=base_url,
            wordfile=str(wl),
            extract_links=True,
            probe=False,
            browser=False,
            no_progress=True,
            no_color=True,
        )
        res = s_links.checkAndRun()
        assert any(r.url.endswith("/hiddenword") for r in res)

        # Simulate --smart (collect_words + collect_backups)
        s_smart = PathPlunderer(
            url=base_url,
            wordfile=str(wl),
            collect_words=True,
            collect_backups=True,
            probe=False,
            browser=False,
            no_progress=True,
            no_color=True,
        )
        res_smart = s_smart.checkAndRun()
        assert any(r.url.endswith("/hiddenword") for r in res_smart)
        assert any(r.url.endswith("/admin.bak") for r in res_smart)
        assert any(r.url.endswith("/report.php.bak") for r in res_smart)
    finally:
        srv.shutdown()
        srv.server_close()
