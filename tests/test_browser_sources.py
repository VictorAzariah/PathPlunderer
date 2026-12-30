"""End-to-end and unit tests for headless browser Sources discovery, CDP, source maps, and secrets."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

import pytest

from pathplunderer.cli import _build_dir_parser
from pathplunderer.core.secrets import summarize_secrets
from pathplunderer.modes.dir.asset_discovery import _find_chromium_binary
from pathplunderer.modes.dir.browser_sources import (
    BrowserDiscoveryConfig,
    BrowserDiscoveryReport,
    BrowserResource,
    _CdpCollectorState,
    _iter_frame_tree_resources,
    _post_process_resources_and_sourcemaps,
    _resolve_sourcemap_source_url,
    _retrieve_bodies_via_cdp,
    discover_browser_sources,
)
from pathplunderer.modes.dir.scanner import PathPlunderer
from pathplunderer.version import VERSION


def _require_browser() -> str:
    binary = _find_chromium_binary()
    if not binary:
        pytest.skip("No local Chromium/Chrome/Edge binary available in this environment")
    return binary


def test_version_unchanged_at_4_4_0():
    assert VERSION == "4.4.0"


def test_cli_browser_defaults_and_disable_flag():
    parser = _build_dir_parser()
    defaults = parser.parse_args(["-u", "https://example.com"])
    assert defaults.browser is True
    assert defaults.extract_secrets is True
    assert defaults.enable_sourcemaps is True

    disabled = parser.parse_args(["-u", "https://example.com", "--no-browser", "--browser-settle", "2.5", "--browser-timeout", "30", "--max-browser-resources", "50"])
    assert disabled.browser is False
    assert disabled.browser_settle_time == 2.5
    assert disabled.browser_timeout == 30.0
    assert disabled.max_browser_resources == 50

    compat = parser.parse_args(["-u", "https://example.com", "--browser-assets"])
    assert compat.browser is True


def test_browser_discovery_unavailable_reports_error_honestly(capsys):
    with patch("pathplunderer.modes.dir.browser_sources._collect_via_playwright", return_value=None), patch(
        "pathplunderer.modes.dir.browser_sources._find_chromium_binary",
        return_value=None,
    ):
        report = discover_browser_sources(
            "http://127.0.0.1:1/",
            BrowserDiscoveryConfig(no_color=True),
        )
    assert report.status == "unavailable"
    assert report.engine == "unavailable"
    assert report.resources_retrieved == 0
    assert "playwright install chromium" in report.error.lower()
    assert "--no-browser" in report.error.lower()
    out = capsys.readouterr().out
    assert "[BROWSER]" in out


def test_cdp_collector_lifecycle_size_limits_and_sourcemap_recovery(make_server):
    # Synthetic test secrets only
    ts_auth_src = (
        'export const authCfg = {\n'
        '  db_password: "SmRecovered!2026#Dummy"\n'
        '};\n'
    )
    http_ts_src = (
        'export const svc = {\n'
        '  endpoint: "/api/v1/profile",\n'
        '  token: "ghp_' + 'B' * 36 + '"\n'
        '};\n'
    )
    srv_holder: list = []

    def handler(method, path, headers, body):
        base = srv_holder[0].base_url
        if path == "/src/http_only.ts":
            return (200, {"Content-Type": "text/plain"}, http_ts_src.encode("utf-8"))
        if path == "/assets/app.js.map":
            sm = {
                "version": 3,
                "file": "app.js",
                "sources": ["src/services/auth.ts", "/src/http_only.ts", "webpack:///./src/virtual.ts"],
                "sourcesContent": [ts_auth_src, None, None],
                "mappings": "",
            }
            return (200, {"Content-Type": "application/json"}, json.dumps(sm).encode("utf-8"))
        return (404, {}, b"not found")

    srv = make_server(handler)
    srv_holder.append(srv)
    base = srv.base_url

    cfg = BrowserDiscoveryConfig(
        max_resource_bytes=200,  # small limit to verify enforcement
        same_origin_only=True,
        no_color=True,
    )
    state = _CdpCollectorState(base, cfg)
    report = BrowserDiscoveryReport(target_url=base, engine="mock-cdp")

    # Simulate CDP events (including cross-origin resource that MUST be ignored)
    state.handle_event({
        "method": "Network.responseReceived",
        "params": {
            "requestId": "r1",
            "type": "Script",
            "frameId": "f1",
            "response": {
                "url": f"{base}/assets/app.js",
                "status": 200,
                "mimeType": "application/javascript",
                "headers": {"SourceMap": "/assets/app.js.map"},
            },
        },
    })
    state.handle_event({
        "method": "Network.responseReceived",
        "params": {
            "requestId": "r_big",
            "type": "Script",
            "frameId": "f1",
            "response": {
                "url": f"{base}/assets/huge.js",
                "status": 200,
                "mimeType": "application/javascript",
                "headers": {},
            },
        },
    })
    state.handle_event({
        "method": "Network.responseReceived",
        "params": {
            "requestId": "r_ext",
            "type": "Script",
            "frameId": "f1",
            "response": {
                "url": "https://third-party.example.org/tracker.js",
                "status": 200,
                "mimeType": "application/javascript",
                "headers": {},
            },
        },
    })
    state.handle_event({
        "method": "Debugger.scriptParsed",
        "params": {
            "scriptId": "s_dyn",
            "url": f"{base}/assets/lazy.mjs",
            "sourceMapURL": "",
        },
    })

    # Verify virtual webpack:// scheme is skipped for HTTP fetch
    assert _resolve_sourcemap_source_url(f"{base}/assets/app.js.map", "webpack:///./src/virtual.ts") is None

    def fake_send(method, params=None, session_id=None, timeout=5.0):
        del session_id, timeout
        if method == "Page.getResourceTree":
            return {
                "result": {
                    "frameTree": {
                        "frame": {"id": "f1", "url": f"{base}/", "mimeType": "text/html"},
                        "resources": [{"url": f"{base}/assets/style.css", "type": "Stylesheet", "mimeType": "text/css"}],
                        "childFrames": [],
                    }
                }
            }
        if method == "Network.getResponseBody":
            rid = (params or {}).get("requestId")
            if rid == "r1":
                return {"result": {"body": "console.log('app');", "base64Encoded": False}}
            if rid == "r_big":
                return {"result": {"body": "X" * 500, "base64Encoded": False}}
        if method == "Debugger.getScriptSource":
            sid = (params or {}).get("scriptId")
            if sid == "s_dyn":
                return {"result": {"scriptSource": "export const chunk = 1;"}}
        if method == "Page.getResourceContent":
            return {"result": {"content": "body{margin:0}", "base64Encoded": False}}
        return {"error": {"message": "not found"}}

    _retrieve_bodies_via_cdp(fake_send, state, report, cfg)
    _post_process_resources_and_sourcemaps(state, report, cfg)

    by_path = {urlparse(r.url).path: r for r in report.resources}
    assert "https://third-party.example.org/tracker.js" not in {r.url for r in report.resources}
    assert by_path["/assets/app.js"].downloaded is True
    assert by_path["/assets/lazy.mjs"].downloaded is True
    assert by_path["/assets/style.css"].downloaded is True
    assert by_path["/assets/huge.js"].discovered is True
    assert by_path["/assets/huge.js"].downloaded is False
    assert "max_resource_bytes" in by_path["/assets/huge.js"].error

    assert report.cdp_scripts_enumerated == 1
    assert report.cdp_scripts_retrieved == 1
    assert report.source_maps_found == 1
    assert report.source_maps_parsed == 1
    assert "src/services/auth.ts" in report.original_sources
    assert "/src/http_only.ts" in report.original_sources

    rec_by_orig = {r.original_source_path: r for r in report.recovered_sources}
    assert rec_by_orig["src/services/auth.ts"].origin_source == "source_map_content"
    assert rec_by_orig["src/services/auth.ts"].downloaded is True
    assert rec_by_orig["/src/http_only.ts"].origin_source == "source_map_http"
    assert rec_by_orig["/src/http_only.ts"].downloaded is True


def test_frame_tree_walks_child_frames_recursively():
    tree = {
        "frame": {"id": "root", "url": "http://127.0.0.1/"},
        "resources": [{"url": "http://127.0.0.1/a.js", "type": "Script", "mimeType": "application/javascript"}],
        "childFrames": [
            {
                "frame": {"id": "iframe1", "url": "http://127.0.0.1/embed"},
                "resources": [{"url": "http://127.0.0.1/embed.js", "type": "Script", "mimeType": "application/javascript"}],
                "childFrames": [],
            }
        ],
    }
    frames, items = _iter_frame_tree_resources(tree)
    assert frames == 2
    urls = {u for _, u, _, _ in items}
    assert urls == {
        "http://127.0.0.1/",
        "http://127.0.0.1/a.js",
        "http://127.0.0.1/embed",
        "http://127.0.0.1/embed.js",
    }


def test_real_headless_browser_sources_discovery_and_secrets_end_to_end(make_server, tmp_path, capsys):
    _require_browser()

    fake_maps_key = "AIzaSy" + "M" * 33
    fake_fb_key = "AIzaSy" + "F" * 33
    fake_b64_secret = base64.b64encode(("ghp_" + "C" * 36).encode("utf-8")).decode("ascii")

    main_js = (
        f'const mapsKey = "https://maps.googleapis.com/maps/api/js?key={fake_maps_key}";\n'
        'setTimeout(() => { import("/assets/dynamic_chunk.mjs"); }, 50);\n'
        '//# sourceMappingURL=main.js.map\n'
    )
    dynamic_chunk_mjs = (
        'let s = n().enc.Utf8.parse("12345678901234567890123456789012"),\n'
        '    a = n().enc.Utf8.parse("1234567890123456");\n'
        'function n() { return { enc: { Utf8: { parse: (x) => x }, Base64: { stringify: (x) => x } }, mode: { CBC: 1 }, pad: { Pkcs7: 1 }, AES: { encrypt: (d) => ({ ciphertext: d }) } }; }\n'
        'export function run(e) {\n'
        '  let t = n().AES.encrypt(e, s, { iv: a, mode: n().mode.CBC, padding: n().pad.Pkcs7 });\n'
        '  return n().enc.Base64.stringify(t.ciphertext);\n'
        '}\n'
        f'export const encTok = atob("{fake_b64_secret}");\n'
    )
    ts_firebase = (
        'export const firebaseConfig = {\n'
        f'  apiKey: "{fake_fb_key}",\n'
        '  authDomain: "local-demo.firebaseapp.com",\n'
        '  projectId: "local-demo",\n'
        '  storageBucket: "local-demo.appspot.com",\n'
        '  messagingSenderId: "123456789012",\n'
        '  appId: "1:123456789012:web:abcdef123456"\n'
        '};\n'
        'export const db_password = "TsSourceMap!2026#Dummy";\n'
    )
    sourcemap_json = json.dumps({
        "version": 3,
        "file": "main.js",
        "sources": ["src/config/firebase.ts", "src/components/Admin.tsx"],
        "sourcesContent": [ts_firebase, "export const Admin = () => null;\n"],
        "mappings": "",
    })
    html_page = (
        '<!doctype html><html><head>'
        '<link rel="stylesheet" href="/assets/app.css">'
        '<script src="/assets/main.js"></script>'
        '</head><body><div id="app">ok</div></body></html>'
    )

    routes = {
        "/": (200, {"Content-Type": "text/html"}, html_page.encode("utf-8")),
        "/assets/app.css": (200, {"Content-Type": "text/css"}, b"body{color:#111}\n"),
        "/assets/main.js": (200, {"Content-Type": "application/javascript"}, main_js.encode("utf-8")),
        "/assets/dynamic_chunk.mjs": (200, {"Content-Type": "application/javascript"}, dynamic_chunk_mjs.encode("utf-8")),
        "/assets/main.js.map": (200, {"Content-Type": "application/json"}, sourcemap_json.encode("utf-8")),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))

    wl = tmp_path / "empty_wl.txt"
    wl.write_text("not_present_entry\n", encoding="utf-8")

    # Run PathPlunderer with DEFAULT browser=True and DEFAULT extract_secrets=True (no extra enable flags!)
    scanner = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl),
        threads=4,
        crawl=False,  # isolate browser Sources discovery as the sole discoverer of dynamic chunk & source map!
        probe=False,
        browser_settle_time=1.0,
        browser_timeout=20.0,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    scanner.checkAndRun()
    out = capsys.readouterr().out

    # 1. Headless browser report checks
    br = scanner.browser_report
    assert br is not None
    assert br.status == "completed", f"Expected completed, got {br.status}: {br.error}"
    assert br.cleanup_ok is True
    assert br.resources_discovered >= 4
    assert br.resources_retrieved >= 4
    assert br.cdp_scripts_enumerated >= 2
    assert br.cdp_scripts_retrieved >= 2
    assert br.source_maps_found >= 1
    assert br.source_maps_parsed >= 1
    assert "src/config/firebase.ts" in br.original_sources
    assert "src/components/Admin.tsx" in br.original_sources

    res_paths = {urlparse(r.url).path for r in br.resources if r.downloaded}
    assert "/assets/main.js" in res_paths
    assert "/assets/dynamic_chunk.mjs" in res_paths
    assert "/assets/app.css" in res_paths
    assert "/assets/main.js.map" in res_paths

    # 2. Automatic secrets detection fed from browser + source-map pipeline
    assert br.resources_analyzed >= 4
    sec_types = {s["type"] for s in scanner.all_secrets}
    assert "Google Maps API Key" in sec_types
    assert "Hardcoded AES Key" in sec_types
    assert "Hardcoded AES IV" in sec_types
    assert "Firebase Client Configuration" in sec_types
    assert "Firebase Web API Key (Client Config)" in sec_types
    assert "Hardcoded Password" in sec_types
    assert any(s.get("classification") == "encoded_secret" for s in scanner.all_secrets)

    # Check source-map provenance & line numbers
    ts_pw = [s for s in scanner.all_secrets if s.get("original_source_path") == "src/config/firebase.ts" and s["type"] == "Hardcoded Password"]
    assert len(ts_pw) == 1
    assert ts_pw[0]["from_source_map"] is True
    assert ts_pw[0]["line"] == 9
    assert ts_pw[0]["file_extension"] == ".ts"

    # Check AES key/IV line numbers inside dynamic chunk
    aes_key = [s for s in scanner.all_secrets if s["type"] == "Hardcoded AES Key"][0]
    aes_iv = [s for s in scanner.all_secrets if s["type"] == "Hardcoded AES IV"][0]
    assert aes_key["line"] == 1
    assert aes_iv["line"] == 2

    # 3. Verify dynamic summary blocks rendered accurately (no hardcoded numbers)
    assert "[Browser Discovery]" in out
    assert "[Secrets Detection]" in out
    counts = summarize_secrets(scanner.all_secrets)
    assert counts["api_keys"] >= 1
    assert counts["aes_findings"] == 2
    assert counts["firebase_configs"] >= 1
    assert counts["base64_findings"] >= 1
    assert counts["passwords"] >= 1


def test_real_headless_browser_no_browser_skips_launch(make_server, tmp_path):
    routes = {
        "/": (200, {"Content-Type": "text/html"}, b"<html><script src='/only_browser.js'></script></html>"),
        "/only_browser.js": (200, {"Content-Type": "application/javascript"}, b"console.log(1);"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "empty.txt"
    wl.write_text("unused\n", encoding="utf-8")

    scanner = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl),
        crawl=False,
        probe=False,
        browser=False,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    scanner.checkAndRun()
    assert scanner.browser_report is None
    assert srv.count_requests("/only_browser.js") == 0


def test_browser_source_extracts_api_endpoints_files_and_dedups_globally(make_server, tmp_path):
    _require_browser()

    main_js = (
        'fetch("/api/v1/users");\n'
        'const tpl = `/api/v2/orders/${orderId}`;\n'
        'const docFile = "/downloads/report.pdf";\n'
        'const dupFromAll = "/shared.json";\n'
        'const skipMime = "application/json";\n'
        '//# sourceMappingURL=main.js.map\n'
    )
    ts_api_src = (
        'export const getProfile = () => fetch("/api/from-ts-source");\n'
        'export const extraCfg = "/config/runtime.json";\n'
    )
    sm_json = json.dumps({
        "version": 3,
        "file": "main.js",
        "sources": ["src/api/client.ts"],
        "sourcesContent": [ts_api_src],
        "mappings": "",
    })
    routes = {
        "/": (200, {"Content-Type": "text/html"}, b'<html><a href="/shared.json">s</a><script src="/assets/main.js"></script></html>'),
        "/assets/main.js": (200, {"Content-Type": "application/javascript"}, main_js.encode("utf-8")),
        "/assets/main.js.map": (200, {"Content-Type": "application/json"}, sm_json.encode("utf-8")),
        "/shared.json": (200, {"Content-Type": "application/json"}, b'{"shared":true}'),
        "/api/v1/users": (200, {"Content-Type": "application/json"}, b'[{"id":1}]'),
        "/api/v2/orders": (200, {"Content-Type": "application/json"}, b'{"orders":[]}'),
        "/api/from-ts-source": (200, {"Content-Type": "application/json"}, b'{"ok":true}'),
        "/downloads/report.pdf": (200, {"Content-Type": "application/pdf"}, b"%PDF-1.4"),
        "/config/runtime.json": (200, {"Content-Type": "application/json"}, b'{"mode":"dev"}'),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))

    # Include /shared.json and /assets/main.js in wordlist so dirbust, crawl, browser, AND endpoint extraction all see them
    wl = tmp_path / "wl.txt"
    wl.write_text("shared.json\nassets/main.js\napi/v1/users\n", encoding="utf-8")

    out_jsonl = tmp_path / "dedup.jsonl"
    scanner = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl),
        threads=4,
        crawl=True,
        probe=True,
        browser=True,
        browser_settle_time=0.8,
        browser_timeout=20.0,
        output_jsonl=str(out_jsonl),
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()

    # Every API endpoint and file from browser JS & source map must be discovered
    result_paths = [urlparse(r.url).path for r in results]
    result_set = set(result_paths)
    for expected in (
        "/shared.json",
        "/assets/main.js",
        "/assets/main.js.map",
        "/api/v1/users",
        "/api/v2/orders",
        "/api/from-ts-source",
        "/downloads/report.pdf",
        "/config/runtime.json",
    ):
        assert expected in result_set, f"Missing expected endpoint/file: {expected} in {sorted(result_set)}"
    assert "/application/json" not in result_set

    # Strict cross-phase deduplication: ZERO repeated canonical URLs across dirbust, crawl, browser, probe, etc.
    norm_keys = [scanner.registry.endpoint_key(r.url) for r in results if "403BYPASS" not in r.note and not r.note.startswith("PARAM")]
    assert len(norm_keys) == len(set(norm_keys)), f"Duplicate URLs found: {[u for u in result_paths if result_paths.count(u) > 1]}"

    # JSONL output matches deduplicated result count exactly
    jsonl_rows = [json.loads(ln) for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(jsonl_rows) == len(results)
    jsonl_keys = [scanner.registry.endpoint_key(row["url"]) for row in jsonl_rows]
    assert len(jsonl_keys) == len(set(jsonl_keys))

    # Browser summary exposes extracted endpoint count
    assert scanner.browser_report is not None
    assert len(scanner.browser_report.discovered_endpoints) >= 4

