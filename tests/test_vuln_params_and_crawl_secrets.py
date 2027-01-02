"""Tests for opt-in passive --vuln-params and --crawl-secrets-only mode."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List

import pytest

from pathplunderer.cli import _build_dir_parser, main
from pathplunderer.modes.dir.param_audit import audit_vulnerable_parameters, classify_parameter, summarize_vuln_params
from pathplunderer.modes.dir.scanner import PathPlunderer
from pathplunderer.output import ScanResult


def _start_fixture_server():
    requested_paths: List[str] = []
    lock = threading.Lock()

    pages: Dict[str, tuple[int, str, str]] = {
        "/": (
            200,
            "text/html",
            '<html><body>'
            '<a href="/portal/dashboard.html?user_id=7&redirect_url=/home">Dashboard</a>'
            '<form action="/api/comment" method="POST">'
            '<input type="text" name="comment">'
            '<input type="hidden" name="order_by">'
            '<input type="submit" name="submit" value="Send">'
            '</form>'
            '<script src="/assets/app.js"></script>'
            '</body></html>',
        ),
        "/portal/dashboard.html": (
            200,
            "text/html",
            '<html><body>'
            '<script>const cfg = { db_username: "svc_portal_reader" };</script>'
            '<form action="/api/render" method="PUT">'
            '<input type="text" name="template">'
            '<input type="text" name="csrf_token">'
            '</form>'
            '</body></html>',
        ),
        "/assets/app.js": (
            200,
            "application/javascript",
            'fetch("/api/search", {\n'
            '  headers: { "Content-Type": "application/json" },\n'
            '  method: "POST",\n'
            '  body: JSON.stringify({ query: "abc", webhook_url: "https://example.test" })\n'
            '});\n'
            'axios.delete("/api/files", { params: { filepath: "report.pdf", record_id: 9 } });\n'
            'const apiKey = "AIzaSyD0000000000000000000000000000TEST";\n'
            '//# sourceMappingURL=app.js.map\n',
        ),
        "/assets/app.js.map": (
            200,
            "application/json",
            json.dumps({
                "version": 3,
                "sources": ["src/api/admin.ts"],
                "sourcesContent": [
                    'export async function runDiag(cmd: string) {\n'
                    '  return fetch("/api/diag", { method: "PATCH", body: JSON.stringify({ cmd, is_admin: false }) });\n'
                    '}\n'
                ],
            }),
        ),
        "/robots.txt": (
            200,
            "text/plain",
            "User-agent: *\nDisallow: /secret-notes.txt\n",
        ),
        "/secret-notes.txt": (
            200,
            "text/plain",
            'db_password = "FakeUnitTestPassword!2027#"\n',
        ),
        # Paths that MUST NOT be requested under --crawl-secrets-only
        "/.env": (200, "text/plain", "SHOULD_NOT_BE_PROBED=1\n"),
        "/admin/": (200, "text/html", "<html><body>Dirbusted admin</body></html>"),
        "/commonword": (200, "text/plain", "dirbust-hit"),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_HEAD(self) -> None:
            self.do_GET(head_only=True)

        def do_GET(self, head_only: bool = False) -> None:
            path_only = self.path.split("?", 1)[0]
            with lock:
                requested_paths.append(path_only)
            entry = pages.get(path_only)
            if entry is None:
                self.send_response(404)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                if not head_only:
                    self.wfile.write(b"not found")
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
    return server, f"http://127.0.0.1:{port}/", requested_paths


def test_cli_defaults_and_conflicts_for_new_options():
    parser = _build_dir_parser()
    defaults = parser.parse_args(["-u", "https://example.test"])
    assert defaults.vuln_params is False
    assert defaults.crawl_secrets_only is False

    enabled = parser.parse_args(["-u", "https://example.test", "--vuln-params", "--crawl-secrets-only"])
    assert enabled.vuln_params is True
    assert enabled.crawl_secrets_only is True

    for bad_argv in (
        ["-m", "dir", "-u", "https://example.test", "--crawl-secrets-only", "--no-crawl"],
        ["-m", "dir", "-u", "https://example.test", "--crawl-secrets-only", "--no-secrets"],
        ["-m", "dir", "-u", "https://example.test", "--crawl-secrets-only", "--bypass-only"],
        ["-m", "dir", "-u", "https://example.test", "--crawl-secrets-only", "--wayback-only"],
    ):
        with pytest.raises(SystemExit) as exc:
            main(bad_argv)
        assert exc.value.code == 2


def test_param_audit_classifies_methods_sources_and_openapi():
    base = "https://local.test/"
    html = (
        '<form action="/submit" method="POST">'
        '<input name="comment">'
        '<input name="order_by">'
        '<input name="csrf_token">'
        '<input type="submit" name="submit">'
        '</form>'
    )
    js = (
        'fetch("/api/fetch", {\n'
        '  headers: { "Content-Type": "application/json" },\n'
        '  method: "POST",\n'
        '  body: JSON.stringify({ webhook_url: "x", user_id: 1 })\n'
        '});\n'
        'axios.delete("/api/doc", { params: { filepath: "a.txt", record_id: 2 } });\n'
        'axios({ url: "/api/role", method: "PUT", data: { is_admin: true } });\n'
        '$.post("/api/render", { template: "hello" });\n'
        'const xhr = new XMLHttpRequest();\n'
        'xhr.open("PATCH", "/api/diag");\n'
        'xhr.send(JSON.stringify({ cmd: "whoami" }));\n'
        'const link = "/view?redirect_url=/next&billingAddressId=9";\n'
    )
    openapi = json.dumps({
        "openapi": "3.0.0",
        "paths": {
            "/v1/items": {
                "get": {"parameters": [{"name": "sort_by", "in": "query"}]},
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"properties": {"owner_id": {}, "callback_url": {}}}
                            }
                        }
                    }
                },
            }
        },
    })
    results = [
        ScanResult(url=f"{base}profile?q=test", status=200, size=10, method="GET"),
        ScanResult(
            url=f"{base}api/hidden",
            status=200,
            size=10,
            method="POST",
            note="PARAM-JSON:filter ⚑ reflected",
            source_page=f"{base}api/hidden",
            discovery_source="param_mine",
        ),
    ]
    findings = audit_vulnerable_parameters(
        target_url=base,
        results=results,
        page_bodies=[
            (base, html),
            (f"{base}app.js", js),
            (f"{base}openapi.json", openapi),
        ],
    )
    by_key = {(f["method"], f["endpoint"], f["parameter"]): f for f in findings}

    assert "XSS" in by_key[("POST", f"{base}submit", "comment")]["categories"]
    assert "SQLi" in by_key[("POST", f"{base}submit", "order_by")]["categories"]
    assert ("POST", f"{base}submit", "csrf_token") not in by_key
    assert ("POST", f"{base}submit", "submit") not in by_key

    # Balanced brace extraction must preserve method="POST" even after headers: {...}
    assert "SSRF" in by_key[("POST", f"{base}api/fetch", "webhook_url")]["categories"]
    assert "IDOR/BOLA" in by_key[("POST", f"{base}api/fetch", "user_id")]["categories"]
    assert "LFI/Path Traversal" in by_key[("DELETE", f"{base}api/doc", "filepath")]["categories"]
    assert "IDOR/BOLA" in by_key[("DELETE", f"{base}api/doc", "record_id")]["categories"]
    assert "Auth/Privilege" in by_key[("PUT", f"{base}api/role", "is_admin")]["categories"]
    assert "SSTI" in by_key[("POST", f"{base}api/render", "template")]["categories"]
    assert "CMDi" in by_key[("PATCH", f"{base}api/diag", "cmd")]["categories"]
    assert "Open Redirect" in by_key[("GET", f"{base}view", "redirect_url")]["categories"]
    assert "IDOR/BOLA" in by_key[("GET", f"{base}view", "billingAddressId")]["categories"]
    assert "SQLi" in by_key[("GET", f"{base}v1/items", "sort_by")]["categories"]
    assert "IDOR/BOLA" in by_key[("POST", f"{base}v1/items", "owner_id")]["categories"]
    assert "SSRF" in by_key[("POST", f"{base}v1/items", "callback_url")]["categories"]
    assert "XSS" in by_key[("GET", f"{base}profile", "q")]["categories"]
    assert "SQLi" in by_key[("POST", f"{base}api/hidden", "filter")]["categories"]
    assert all(f["passive"] is True for f in findings)

    cats, conf = classify_parameter("utm_source", method="GET")
    assert cats == []
    assert conf == "low"
    summary = summarize_vuln_params(findings)
    assert summary["total"] == len(findings)
    assert summary["by_method"]["POST"] >= 4
    assert summary["by_method"]["DELETE"] >= 1


def test_crawl_secrets_only_skips_dirbust_and_probe_and_runs_optional_vuln_params(tmp_path: Path, capsys):
    server, base_url, requested = _start_fixture_server()
    try:
        wl_file = tmp_path / "wl.txt"
        wl_file.write_text("commonword\nadmin\n", encoding="utf-8")
        out_txt = tmp_path / "report.txt"

        # 1. Default vuln_params=False + crawl_secrets_only=True
        scanner = PathPlunderer(
            url=base_url,
            wordfile=str(wl_file),
            crawl_secrets_only=True,
            browser=False,
            probe=True,        # must be overridden OFF by crawl_secrets_only
            bypass_403=True,   # must be overridden OFF
            param_mine=True,   # must be overridden OFF
            wayback=True,      # must be overridden OFF
            no_progress=True,
            no_color=True,
            logfile=str(out_txt),
            output_json=True,
        )
        assert scanner.wordlist == []
        assert scanner.probe is False
        assert scanner.bypass_403 is False
        assert scanner.param_mine is False
        assert scanner.wayback is False
        assert scanner.crawl is True
        assert scanner.do_extract_secrets is True
        assert scanner.vuln_params is False

        scanner.checkAndRun()
        assert "/.env" not in requested
        assert "/commonword" not in requested
        assert "/admin/" not in requested
        assert "/assets/app.js" in requested
        assert "/secret-notes.txt" in requested
        assert scanner.vuln_params_findings == []
        secret_types = {s["type"] for s in scanner.all_secrets}
        assert "Hardcoded Password" in secret_types
        assert "Hardcoded Username" in secret_types
        assert any(s.get("from_source_map") for s in scanner.all_secrets) is False  # no secret in admin.ts

        # 2. Now enable opt-in --vuln-params with --crawl-secrets-only
        requested.clear()
        out_txt2 = tmp_path / "report_vp.txt"
        scanner2 = PathPlunderer(
            url=base_url,
            crawl_secrets_only=True,
            vuln_params=True,
            browser=False,
            no_progress=True,
            no_color=True,
            logfile=str(out_txt2),
            output_json=True,
        )
        req_count_before = 0
        scanner2.checkAndRun()
        req_count_before = len(requested)
        assert "/.env" not in requested
        assert "/commonword" not in requested
        assert req_count_before > 0

        out = capsys.readouterr().out
        assert "[Potential Vulnerable Parameters]" in out
        assert "[from source map]" in out

        vp_keys = {(f["method"], f["parameter"]) for f in scanner2.vuln_params_findings}
        assert ("GET", "user_id") in vp_keys
        assert ("GET", "redirect_url") in vp_keys
        assert ("POST", "comment") in vp_keys
        assert ("POST", "query") in vp_keys
        assert ("POST", "webhook_url") in vp_keys
        assert ("PUT", "template") in vp_keys
        assert ("DELETE", "filepath") in vp_keys
        assert ("PATCH", "cmd") in vp_keys
        assert ("PATCH", "is_admin") in vp_keys
        assert any(f.get("from_source_map") and f["parameter"] == "cmd" for f in scanner2.vuln_params_findings)

        payload = json.loads((tmp_path / "report_vp.json").read_text(encoding="utf-8"))
        assert "vuln_params" in payload
        assert payload["vuln_params_summary"]["total"] == len(scanner2.vuln_params_findings)
    finally:
        server.shutdown()
        server.server_close()
