"""Tests for default-ON passive vuln-params (--no-vuln-params), upgraded --param-mine, and --crawl-secrets-only."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List

import pytest

from pathplunderer.cli import _build_dir_parser, main
from pathplunderer.modes.dir.browser_sources import _find_chromium_binary
from pathplunderer.modes.dir.param_audit import (
    audit_vulnerable_parameters,
    classify_parameter,
    extract_all_parameters,
    summarize_vuln_params,
)
from pathplunderer.modes.dir.scanner import PathPlunderer
from pathplunderer.output import ScanResult


def _start_fixture_server():
    requested_paths: List[str] = []
    lock = threading.Lock()

    pages: Dict[str, tuple[int, str, str]] = {
        "/": (
            200,
            "text/html",
            "<html><body>"
            "<p>Don't forget our news!</p>"
            "<!-- <form action='/ghost' method='POST'><input name='comment'></form> -->"
            '<a href="/portal/dashboard.html?user_id=7&redirect_url=/home">Dashboard</a>'
            '<img src="/img/photo.jpg?q=80">'
            '<form action="/api/comment" method="POST">'
            '<input type="text" name="comment">'
            '<input type="hidden" name="order_by">'
            '<input type="hidden" name="__VIEWSTATE" value="abc">'
            '<input type="submit" name="submit" value="Send">'
            "</form>"
            '<script src="/assets/app.js"></script>'
            "</body></html>",
        ),
        "/portal/dashboard.html": (
            200,
            "text/html",
            "<html><body>"
            '<script>const cfg = { db_username: "svc_portal_reader" };</script>'
            '<form action="/api/render" method="PUT">'
            '<input type="text" name="template">'
            '<input type="text" name="csrf_token">'
            "</form>"
            '<button hx-delete="/api/items" hx-vals=\'{"item_id": 5}\'>Del</button>'
            "</body></html>",
        ),
        "/assets/app.js": (
            200,
            "application/javascript",
            '// fetch("/api/commented", { method: "POST", body: JSON.stringify({ cmd: "ignored" }) });\n'
            '/* axios.get("/api/blockcomment", { params: { redirect_url: "/" } }); */\n'
            'fetch("/api/search", {\n'
            '  headers: { "Content-Type": "application/json" },\n'
            '  method: "POST",\n'
            '  body: JSON.stringify({ query: "abc", webhook_url: "https://example.test" }),\n'
            '  next: { revalidate: 60 }\n'
            "});\n"
            'if (typeof axios !== "undefined") axios.delete("/api/files", { params: { filepath: "report.pdf", record_id: 9 } });\n'
            'const apiKey = "AIzaSyD0000000000000000000000000000TEST";\n'
            'setTimeout(() => import("/assets/lazy.js"), 100);\n'
            "//# sourceMappingURL=app.js.map\n",
        ),
        "/assets/lazy.js": (
            200,
            "application/javascript",
            'export function uploadXml(xml_payload) {\n'
            '  return fetch("/api/xml", { method: "POST", body: JSON.stringify({ xml_payload }) });\n'
            "}\n",
        ),
        "/assets/app.js.map": (
            200,
            "application/json",
            json.dumps({
                "version": 3,
                "sources": ["src/api/admin.ts"],
                "sourcesContent": [
                    "export async function runDiag(cmd: string) {\n"
                    '  return fetch("/api/diag", { method: "PATCH", body: JSON.stringify({ cmd, is_admin: false }) });\n'
                    "}\n"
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


def test_cli_defaults_disable_only_flag_and_conflicts():
    parser = _build_dir_parser()
    defaults = parser.parse_args(["-u", "https://example.test"])
    assert defaults.vuln_params is True       # ON by default
    assert defaults.param_mine is False       # OFF by default
    assert defaults.crawl_secrets_only is False

    disabled = parser.parse_args(["-u", "https://example.test", "--no-vuln-params"])
    assert disabled.vuln_params is False

    pm_on = parser.parse_args(["-u", "https://example.test", "--param-mine", "--crawl-secrets-only"])
    assert pm_on.param_mine is True
    assert pm_on.crawl_secrets_only is True

    # Old opt-in --vuln-params flag must not exist (disable-only via --no-vuln-params)
    with pytest.raises(SystemExit) as exc_old:
        main(["-m", "dir", "-u", "https://example.test", "--vuln-params"])
    assert exc_old.value.code == 2

    for bad_argv in (
        ["-m", "dir", "-u", "https://example.test", "--crawl-secrets-only", "--no-crawl"],
        ["-m", "dir", "-u", "https://example.test", "--crawl-secrets-only", "--no-secrets"],
        ["-m", "dir", "-u", "https://example.test", "--crawl-secrets-only", "--bypass-only"],
        ["-m", "dir", "-u", "https://example.test", "--crawl-secrets-only", "--wayback-only"],
    ):
        with pytest.raises(SystemExit) as exc:
            main(bad_argv)
        assert exc.value.code == 2


def test_param_audit_full_coverage_and_false_positive_suppression():
    base = "https://local.test/"
    html = (
        "<html><body>"
        "<p>Don't let apostrophes break JS masking!</p>"
        "<!-- <form action='/ghost' method='POST'><input name='comment'></form> -->"
        '<img src="/static/photo.jpg?q=80">'
        '<img src="/static/avatar.png?s=64">'
        '<script src="/static/app.js?v=123"></script>'
        '<a href=/unquoted?search=hello>Unquoted</a>'
        '<form action="/submit" method="POST">'
        '<input name="comment">'
        '<input name="order_by">'
        '<input name="csrf_token">'
        '<input name="__VIEWSTATE">'
        '<input name="g-recaptcha-response">'
        '<input type="submit" name="submit">'
        "</form>"
        '<div hx-patch="/api/hx" hx-vals=\'{"role": "editor"}\'></div>'
        '<script>fetch("/inline", { method: "POST", body: "redirect_url=/home&from=2025-01-01" });</script>'
        "</body></html>"
    )
    js = (
        '// fetch("/api/commented", { method: "POST", body: JSON.stringify({ cmd: "nope" }) });\n'
        '/* axios.delete("/api/blockcomment", { params: { filepath: "nope" } }); */\n'
        "const h = new Headers(); h.append('X-Test', '1');\n"
        "const fdOld = new FormData(); fdOld.append('leak_from_prev', '1');\n"
        'fetch("/api/first", { method: "POST", body: fdOld });\n'
        "const fdNew = new FormData(); fdNew.append('filename', 'a.txt');\n"
        'fetch("/api/upload", { method: "POST", body: fdNew });\n'
        'fetch("/api/fetch", {\n'
        '  headers: { "Content-Type": "application/json" },\n'
        '  method: "POST",\n'
        '  body: JSON.stringify({ webhook_url: "x", user: { id: 1, role: "admin" } }),\n'
        '  next: { revalidate: 60 }\n'
        "});\n"
        'axios.post("/api/three-arg", { title: "hi" }, { params: { owner_id: 9 } });\n'
        'axios.delete("/api/doc", { params: { filepath: "a.txt", record_id: 2 } });\n'
        'axios({ url: "/api/role", method: "PUT", data: { is_admin: true } });\n'
        'this.http.patch<Resp>("/api/ng", { template: "hello" });\n'
        'ky.put("/api/ky", { json: { saml_response: "x" }, searchParams: { redirect_uri: "/" } });\n'
        '$.post("/api/render", { expr: "1+1" });\n'
        'const xhr = new XMLHttpRequest();\n'
        'xhr.open("PATCH", "/api/diag");\n'
        'xhr.send(JSON.stringify({ cmd: "whoami" }));\n'
        'const u = new URL(location.href); u.searchParams.set("sort_by", "asc");\n'
        'const gql = `mutation Update($user_id: ID!, $is_admin: Boolean) { update(id: $user_id) }`;\n'
        'const link = "/view?redirect_url=/next&billingAddressId=9&from=2025&out=csv";\n'
    )
    openapi = json.dumps(
        {
            "openapi": "3.0.0",
            "paths": {
                "/v1/items": {
                    "get": {"parameters": [{"$ref": "#/components/parameters/SortParam"}]},
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "allOf": [
                                            {"$ref": "#/components/schemas/OwnerSchema"},
                                            {"properties": {"callback_url": {"type": "string"}}},
                                        ]
                                    }
                                }
                            }
                        }
                    },
                }
            },
            "components": {
                "parameters": {"SortParam": {"name": "sort_by", "in": "query"}},
                "schemas": {"OwnerSchema": {"properties": {"owner_id": {"type": "string"}}}},
            },
        },
        indent=2,
    )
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

    # False negatives closed across ALL methods & frameworks
    assert "XSS" in by_key[("POST", f"{base}submit", "comment")]["categories"]
    assert "SQLi" in by_key[("POST", f"{base}submit", "order_by")]["categories"]
    assert "XSS" in by_key[("GET", f"{base}unquoted", "search")]["categories"]
    assert "Auth/Privilege" in by_key[("PATCH", f"{base}api/hx", "role")]["categories"]
    assert "Open Redirect" in by_key[("POST", f"{base}inline", "redirect_url")]["categories"]
    assert "LFI/Path Traversal" in by_key[("POST", f"{base}api/upload", "filename")]["categories"]
    assert "SSRF" in by_key[("POST", f"{base}api/fetch", "webhook_url")]["categories"]
    assert "IDOR/BOLA" in by_key[("POST", f"{base}api/fetch", "user.id")]["categories"]
    assert "Auth/Privilege" in by_key[("POST", f"{base}api/fetch", "user.role")]["categories"]
    assert "XSS" in by_key[("POST", f"{base}api/three-arg", "title")]["categories"]
    assert "IDOR/BOLA" in by_key[("POST", f"{base}api/three-arg", "owner_id")]["categories"]
    assert "LFI/Path Traversal" in by_key[("DELETE", f"{base}api/doc", "filepath")]["categories"]
    assert "IDOR/BOLA" in by_key[("DELETE", f"{base}api/doc", "record_id")]["categories"]
    assert "Auth/Privilege" in by_key[("PUT", f"{base}api/role", "is_admin")]["categories"]
    assert "SSTI" in by_key[("PATCH", f"{base}api/ng", "template")]["categories"]
    assert "XXE" in by_key[("PUT", f"{base}api/ky", "saml_response")]["categories"]
    assert "SSRF" in by_key[("PUT", f"{base}api/ky", "redirect_uri")]["categories"]
    assert "SSTI" in by_key[("POST", f"{base}api/render", "expr")]["categories"]
    assert "CMDi" in by_key[("PATCH", f"{base}api/diag", "cmd")]["categories"]
    assert "SQLi" in by_key[("GET", f"{base}app.js", "sort_by")]["categories"]
    assert "IDOR/BOLA" in by_key[("POST", f"{base}graphql", "user_id")]["categories"]
    assert "Auth/Privilege" in by_key[("POST", f"{base}graphql", "is_admin")]["categories"]
    assert "Open Redirect" in by_key[("GET", f"{base}view", "redirect_url")]["categories"]
    assert "IDOR/BOLA" in by_key[("GET", f"{base}view", "billingAddressId")]["categories"]
    # OpenAPI $ref + allOf + real line numbers (> 1)
    assert "SQLi" in by_key[("GET", f"{base}v1/items", "sort_by")]["categories"]
    assert by_key[("GET", f"{base}v1/items", "sort_by")]["line"] > 1
    assert "IDOR/BOLA" in by_key[("POST", f"{base}v1/items", "owner_id")]["categories"]
    assert "SSRF" in by_key[("POST", f"{base}v1/items", "callback_url")]["categories"]
    assert "XSS" in by_key[("GET", f"{base}profile", "q")]["categories"]
    assert "SQLi" in by_key[("POST", f"{base}api/hidden", "filter")]["categories"]

    # False positives eliminated
    assert ("POST", f"{base}ghost", "comment") not in by_key
    assert ("POST", f"{base}api/commented", "cmd") not in by_key
    assert ("DELETE", f"{base}api/blockcomment", "filepath") not in by_key
    assert ("POST", f"{base}api/upload", "leak_from_prev") not in by_key
    assert ("POST", f"{base}api/fetch", "next") not in by_key
    assert ("GET", f"{base}static/photo.jpg", "q") not in by_key
    assert ("GET", f"{base}static/avatar.png", "s") not in by_key
    assert ("GET", f"{base}static/app.js", "v") not in by_key
    assert ("POST", f"{base}submit", "csrf_token") not in by_key
    assert ("POST", f"{base}submit", "__VIEWSTATE") not in by_key
    assert ("POST", f"{base}submit", "g-recaptcha-response") not in by_key
    assert ("POST", f"{base}submit", "submit") not in by_key
    assert ("POST", f"{base}inline", "from") not in by_key
    assert ("GET", f"{base}view", "from") not in by_key
    assert ("GET", f"{base}view", "out") not in by_key

    cats, conf = classify_parameter("utm_source", method="GET")
    assert cats == []
    assert conf == "low"
    summary = summarize_vuln_params(findings)
    assert summary["total"] == len(findings)
    assert summary["by_category"]["XXE"] >= 1
    assert summary["by_method"]["DELETE"] >= 1
    assert summary["by_method"]["PATCH"] >= 2
    assert summary["by_method"]["PUT"] >= 2


def test_crawl_secrets_only_and_default_vuln_params_and_no_secrets(tmp_path: Path, capsys):
    server, base_url, requested = _start_fixture_server()
    try:
        wl_file = tmp_path / "wl.txt"
        wl_file.write_text("commonword\nadmin\n", encoding="utf-8")
        out_txt = tmp_path / "report.txt"

        # 1. Default vuln_params=True inside --crawl-secrets-only
        scanner = PathPlunderer(
            url=base_url,
            wordfile=str(wl_file),
            crawl_secrets_only=True,
            browser=False,
            probe=True,        # must be overridden OFF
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
        assert scanner.vuln_params is True

        scanner.checkAndRun()
        assert "/.env" not in requested
        assert "/commonword" not in requested
        assert "/admin/" not in requested
        assert "/assets/app.js" in requested
        assert "/secret-notes.txt" in requested
        secret_types = {s["type"] for s in scanner.all_secrets}
        assert "Hardcoded Password" in secret_types
        assert "Hardcoded Username" in secret_types

        out = capsys.readouterr().out
        assert "[Potential Vulnerable Parameters]" in out
        assert "[from source map]" in out
        vp_keys = {(f["method"], f["parameter"]) for f in scanner.vuln_params_findings}
        assert ("GET", "user_id") in vp_keys
        assert ("GET", "redirect_url") in vp_keys
        assert ("POST", "comment") in vp_keys
        assert ("POST", "query") in vp_keys
        assert ("POST", "webhook_url") in vp_keys
        assert ("PUT", "template") in vp_keys
        assert ("DELETE", "filepath") in vp_keys
        assert ("DELETE", "item_id") in vp_keys
        assert ("PATCH", "cmd") in vp_keys
        assert ("PATCH", "is_admin") in vp_keys
        assert not any(f["parameter"] == "q" and f["endpoint"].endswith("photo.jpg") for f in scanner.vuln_params_findings)
        assert any(f.get("from_source_map") and f["parameter"] == "cmd" for f in scanner.vuln_params_findings)

        payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        assert payload["vuln_params_summary"]["total"] == len(scanner.vuln_params_findings)

        # 2. --no-vuln-params disables passive param audit cleanly
        requested.clear()
        scanner_off = PathPlunderer(
            url=base_url,
            crawl_secrets_only=True,
            vuln_params=False,
            browser=False,
            no_progress=True,
            no_color=True,
        )
        scanner_off.checkAndRun()
        assert scanner_off.vuln_params_findings == []

        # 3. --no-secrets still feeds static source-map sourcesContent to vuln_params AND --param-mine
        requested.clear()
        scanner_pm = PathPlunderer(
            url=base_url,
            wordfile=str(wl_file),
            extract_secrets=False,
            probe=False,
            param_mine=True,
            browser=False,
            no_progress=True,
            no_color=True,
        )
        scanner_pm.checkAndRun()
        out_pm = capsys.readouterr().out
        assert any(f.get("from_source_map") and f["parameter"] == "cmd" for f in scanner_pm.vuln_params_findings)
        assert "Collected" in out_pm
        assert "DELETE" in out_pm and "app.js:9" in out_pm
        assert "PATCH" in out_pm and "src/api/admin.ts:2" in out_pm
        # Ensure passive param_mine rows did NOT duplicate into vuln_params_findings
        assert len(scanner_pm.vuln_params_findings) == 13
    finally:
        server.shutdown()
        server.server_close()


def test_browser_sources_feed_vuln_params_and_param_mine_even_with_no_secrets(tmp_path: Path, capsys):
    if _find_chromium_binary() is None:
        pytest.skip("No headless Chromium/Edge binary available")

    server, base_url, _ = _start_fixture_server()
    try:
        wl_file = tmp_path / "wl.txt"
        wl_file.write_text("robots.txt\n", encoding="utf-8")
        scanner = PathPlunderer(
            url=base_url,
            wordfile=str(wl_file),
            crawl=False,            # isolate browser Sources discovery!
            probe=False,
            extract_secrets=False,  # --no-secrets must NOT starve vuln_params or param_mine!
            param_mine=True,
            browser=True,
            browser_settle_time=1.5,
            no_progress=True,
            no_color=True,
        )
        scanner.checkAndRun()
        out = capsys.readouterr().out
        vp_keys = {(f["method"], f["parameter"]) for f in scanner.vuln_params_findings}
        assert ("POST", "xml_payload") in vp_keys     # from dynamic import("/assets/lazy.js") in browser Sources
        assert ("PATCH", "cmd") in vp_keys            # from source-map sourcesContent in browser Sources
        assert any(f.get("from_source_map") and f["parameter"] == "cmd" for f in scanner.vuln_params_findings)
        assert "xml_payload" in out and "lazy.js:2" in out
        assert "src/api/admin.ts:2" in out
    finally:
        server.shutdown()
        server.server_close()
