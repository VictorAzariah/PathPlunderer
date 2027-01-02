"""Tests for live crawl-time analysis (secrets/vuln-params/JS versions) and JS library version detection."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict

from pathplunderer.cli import _build_dir_parser
from pathplunderer.modes.dir.js_versions import (
    detect_js_library_versions,
    detect_js_versions_from_sourcemap_paths,
    summarize_js_versions,
)
from pathplunderer.modes.dir.scanner import PathPlunderer


def test_cli_js_versions_default_on_and_disable_flag():
    parser = _build_dir_parser()
    defaults = parser.parse_args(["-u", "https://example.test"])
    assert defaults.detect_js_versions is True

    off = parser.parse_args(["-u", "https://example.test", "--no-js-versions"])
    assert off.detect_js_versions is False


def test_js_versions_detection_across_libraries_and_false_positive_guards():
    html = (
        '<html><head>'
        '<meta name="generator" content="Next.js 14.2.5">'
        '<script src="https://cdn.example.test/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>'
        '<script src="/vendor/jquery-3.6.0.min.js"></script>'
        '</head><body><app-root ng-version="17.3.1"></app-root></body></html>'
    )
    h_hits = detect_js_library_versions("https://local.test/index.html", html)
    h_pairs = {(h["library"], h["version"], h["detection_method"]) for h in h_hits}
    assert ("Next.js", "14.2.5", "meta_generator") in h_pairs
    assert ("Bootstrap", "5.3.3", "cdn_url") in h_pairs
    assert ("jQuery", "3.6.0", "cdn_url") in h_pairs
    assert ("Angular", "17.3.1", "html_attr") in h_pairs

    react_js = (
        "/** @license React v18.2.0\n"
        " * react.production.min.js\n"
        " */\n"
        'const r = { reconcilerVersion: "18.2.0", createElement: () => null };\n'
    )
    r_hits = detect_js_library_versions("https://local.test/static/react.js", react_js)
    assert any(h["library"] == "React" and h["version"] == "18.2.0" and h["source_file"] == "react.js" for h in r_hits)

    angular_js = "/*! AngularJS v1.8.3 */ angular.version={full:'1.8.3'};"
    a_hits = detect_js_library_versions("https://local.test/vendor/angular.js", angular_js)
    assert any(h["library"] == "AngularJS" and h["version"] == "1.8.3" for h in a_hits)

    next_js = 'window.next = { version: "13.5.6", router: {} };'
    n_hits = detect_js_library_versions("https://local.test/_next/static/runtime.js", next_js)
    assert any(h["library"] == "Next.js" and h["version"] == "13.5.6" for h in n_hits)

    pkg_json = json.dumps({
        "name": "demo-app",
        "version": "1.0.0",
        "dependencies": {
            "vue": "^3.4.21",
            "axios": "1.6.8",
            "lodash": "4.17.21",
        },
    })
    p_hits = detect_js_library_versions("https://local.test/package.json", pkg_json)
    p_pairs = {(h["library"], h["version"]) for h in p_hits}
    assert ("Vue.js", "3.4.21") in p_pairs
    assert ("Axios", "1.6.8") in p_pairs
    assert ("Lodash", "4.17.21") in p_pairs

    sm_hits = detect_js_versions_from_sourcemap_paths(
        "https://local.test/app.js.map",
        [
            "webpack:///node_modules/react-dom@18.3.1/cjs/react-dom.production.min.js",
            "webpack:///node_modules/jquery@3.7.1/dist/jquery.js",
        ],
    )
    sm_pairs = {(h["library"], h["version"], h["from_source_map"]) for h in sm_hits}
    assert ("React DOM", "18.3.1", True) in sm_pairs
    assert ("jQuery", "3.7.1", True) in sm_pairs

    # False-positive guard: generic version JSON & dates must not match JS libraries
    noise = '{"version": "2.3.4", "date": "2025.01.10", "app": "unknown"}'
    assert detect_js_library_versions("https://local.test/info.json", noise) == []

    summary = summarize_js_versions(h_hits + r_hits + sm_hits)
    assert summary["unique_library_versions"] >= 6


def test_live_crawl_time_analysis_runs_simultaneously_and_exports_js_versions(tmp_path: Path, capsys):
    pages: Dict[str, tuple[int, str, str]] = {
        "/": (
            200,
            "text/html",
            '<html><head>'
            '<meta name="generator" content="Next.js 14.1.0">'
            '</head><body>'
            '<app-root ng-version="16.2.8"></app-root>'
            '<script src="/vendor/jquery-3.6.0.min.js"></script>'
            '<script src="/assets/bundle.js"></script>'
            "</body></html>",
        ),
        "/vendor/jquery-3.6.0.min.js": (
            200,
            "application/javascript",
            '/*! jQuery v3.6.0 | (c) OpenJS Foundation */\nvar x = "ok";\n',
        ),
        "/assets/bundle.js": (
            200,
            "application/javascript",
            "/*! React v18.2.0 */\n"
            'const cfg = { db_password: "LiveCrawlDummy!2027#Pass" };\n'
            'fetch("/api/run", { method: "POST", body: JSON.stringify({ cmd: "id" }) });\n'
            "//# sourceMappingURL=bundle.js.map\n",
        ),
        "/assets/bundle.js.map": (
            200,
            "application/json",
            json.dumps({
                "version": 3,
                "sources": ["node_modules/moment@2.29.4/moment.js", "src/auth.ts"],
                "sourcesContent": [
                    "/*! moment.js 2.29.4 */\n",
                    'export const smtp_username = "svc_live_mailer";\n',
                ],
            }),
        ),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_HEAD(self) -> None:
            self.do_GET(head_only=True)

        def do_GET(self, head_only: bool = False) -> None:
            path_only = self.path.split("?", 1)[0]
            entry = pages.get(path_only)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            code, ctype, body = entry
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if not head_only:
                self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}/"
        out_txt = tmp_path / "live.txt"
        scanner = PathPlunderer(
            url=base_url,
            crawl_secrets_only=True,
            browser=False,
            no_progress=True,
            no_color=True,
            logfile=str(out_txt),
            output_json=True,
        )
        scanner.checkAndRun()
        out = capsys.readouterr().out

        # Live emission MUST happen BEFORE the summary divider ("╔══ SUMMARY ══╗")
        summary_idx = out.index("SUMMARY")
        assert out.index("[SECRET]") < summary_idx
        assert out.index("[VULN-PARAM]") < summary_idx
        assert out.index("[JS-VERSION]") < summary_idx

        # Confirm source-map & library versions tell exact files
        assert "[JS Library Versions]" in out
        jv_pairs = {(j["library"], j["version"], j["source_file"]) for j in scanner.js_versions}
        assert ("Next.js", "14.1.0", base_url) in jv_pairs or any(j["library"] == "Next.js" and j["version"] == "14.1.0" for j in scanner.js_versions)
        assert any(j["library"] == "Angular" and j["version"] == "16.2.8" for j in scanner.js_versions)
        assert any(j["library"] == "jQuery" and j["version"] == "3.6.0" and "jquery-3.6.0.min.js" in j["source_file"] for j in scanner.js_versions)
        assert any(j["library"] == "React" and j["version"] == "18.2.0" and j["source_file"] == "bundle.js" for j in scanner.js_versions)
        assert any(j["library"] == "Moment.js" and j["version"] == "2.29.4" and j["from_source_map"] for j in scanner.js_versions)

        # Confirm live secrets did NOT duplicate in PHASE 4
        assert len([s for s in scanner.all_secrets if s["type"] == "Hardcoded Password"]) == 1
        assert len([s for s in scanner.all_secrets if s["type"] == "Hardcoded Username"]) == 1

        payload = json.loads((tmp_path / "live.json").read_text(encoding="utf-8"))
        assert "js_versions" in payload
        assert payload["js_versions_summary"]["unique_library_versions"] >= 5
    finally:
        server.shutdown()
        server.server_close()


def test_probe_discovered_files_are_crawled_and_analyzed_live(tmp_path: Path):
    pages: Dict[str, tuple[int, str, str]] = {
        "/": (200, "text/html", "<html><body>home</body></html>"),
        "/env.js": (
            200,
            "application/javascript",
            'import "/internal/probe-child.js";\n',
        ),
        "/internal/probe-child.js": (
            200,
            "application/javascript",
            "/*! jQuery v3.5.1 */\n"
            'const cfg = { db_password: "ProbeChildDummy!2027#Pass" };\n'
            'fetch("/api/probe-action", { method: "POST", body: JSON.stringify({ redirect_url: "/" }) });\n',
        ),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_HEAD(self) -> None:
            self.do_GET(head_only=True)

        def do_GET(self, head_only: bool = False) -> None:
            path_only = self.path.split("?", 1)[0]
            entry = pages.get(path_only)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            code, ctype, body = entry
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if not head_only:
                self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        wl = tmp_path / "wl.txt"
        wl.write_text("dummy\n", encoding="utf-8")
        scanner = PathPlunderer(
            url=f"http://127.0.0.1:{port}/",
            wordfile=str(wl),
            probe=True,
            crawl=True,
            browser=False,
            no_progress=True,
            no_color=True,
        )
        results = scanner.checkAndRun()
        found_urls = {r.url for r in results}
        assert any(u.endswith("/env.js") for u in found_urls)
        assert any(u.endswith("/internal/probe-child.js") for u in found_urls)
        assert any(s["type"] == "Hardcoded Password" and "probe-child.js" in s["source_file"] for s in scanner.all_secrets)
        assert any(vp["parameter"] == "redirect_url" and vp["source_file"] == "probe-child.js" for vp in scanner.vuln_params_findings)
        assert any(j["library"] == "jQuery" and j["version"] == "3.5.1" and j["source_file"] == "probe-child.js" for j in scanner.js_versions)
    finally:
        server.shutdown()
        server.server_close()
