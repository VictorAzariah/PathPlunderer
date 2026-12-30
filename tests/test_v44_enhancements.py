"""Tests for PathPlunderer v4.4.0 enhancements (secrets, AES, Base64, dedup, quick wordlists, assets & source maps)."""

from __future__ import annotations

import base64
import json
from urllib.parse import urlparse

from pathplunderer.config import load_quick_wordlist, resolve_quick_wordlists
from pathplunderer.constants import (
    AUTO_SITEMAP_FILENAMES,
    KNOWN_PATHS,
    KNOWN_PATHS_BY_CATEGORY,
    QUICK_WORDLISTS,
)
from pathplunderer.core.secrets import deduplicate_secrets, extract_secrets, redact_secret
from pathplunderer.core.url_utils import expand_discovery_url, target_base_dir_url
from pathplunderer.modes.dir.asset_discovery import (
    decode_inline_sourcemap,
    extract_asset_references,
    extract_sourcemap_refs,
    parse_sourcemap_json,
)
from pathplunderer.modes.dir.scanner import PathPlunderer
from pathplunderer.version import VERSION


def test_version_is_4_4_0():
    assert VERSION == "4.4.0"


def test_quick_wordlists_exclude_small_and_deduplicate():
    assert "small.txt" not in QUICK_WORDLISTS
    paths = resolve_quick_wordlists()
    names = [p.name for p in paths]
    assert "small.txt" not in names
    assert names == [
        "raft-medium-directories.txt",
        "raft-medium-files.txt",
        "raft-medium-words.txt",
    ]
    assert len(names) == len(set(names))

    words, loaded_paths = load_quick_wordlist()
    assert len(loaded_paths) == 3
    assert len(words) > 1000
    assert len(words) == len(set(words))


def test_google_gemini_maps_and_firebase_classification():
    g_maps = "AIzaSy" + "M" * 33
    g_gemini = "AIzaSy" + "G" * 33
    g_fb = "AIzaSy" + "F" * 33
    g_plain = "AIzaSy" + "P" * 33

    sample = (
        f'const mapsUrl = "https://maps.googleapis.com/maps/api/js?key={g_maps}";\n'
        f'const geminiConfig = {{ endpoint: "generativelanguage.googleapis.com", key: "{g_gemini}" }};\n'
        f'const firebaseConfig = {{\n'
        f'  apiKey: "{g_fb}",\n'
        f'  authDomain: "demo-app.firebaseapp.com",\n'
        f'  databaseURL: "https://demo-app.firebaseio.com",\n'
        f'  projectId: "demo-app",\n'
        f'  storageBucket: "demo-app.appspot.com",\n'
        f'  messagingSenderId: "123456789012",\n'
        f'  appId: "1:123456789012:web:abcdef123456"\n'
        f'}};\n'
        f'const otherKey = "{g_plain}";\n'
        f'const FIREBASE_SECRET = "fb_sec_9x8y7z6w5v4u3t2s1r";\n'
    )
    findings = extract_secrets("https://local.test/app.js", sample)
    by_val = {f["value"]: f for f in findings}

    assert by_val[g_maps]["type"] == "Google Maps API Key"
    assert by_val[g_maps]["classification"] == "api_key"

    assert by_val[g_gemini]["type"] == "Google Gemini API Key"
    assert by_val[g_gemini]["classification"] == "api_key"

    assert by_val[g_fb]["type"] == "Firebase Web API Key (Client Config)"
    assert by_val[g_fb]["classification"] == "public_config"
    assert by_val[g_fb]["confidence"] == "info"

    fb_objs = [f for f in findings if f["type"] == "Firebase Client Configuration"]
    assert len(fb_objs) == 1
    assert fb_objs[0]["classification"] == "public_config"
    assert fb_objs[0]["confidence"] == "info"

    fb_creds = [f for f in findings if f["type"] == "Firebase Credential"]
    assert len(fb_creds) == 1
    assert fb_creds[0]["classification"] == "credential"
    assert fb_creds[0]["confidence"] == "high"

    assert by_val[g_plain]["type"] == "Google API Key"


def test_password_false_positive_reduction_and_email_filtering():
    sample = (
        'password: "Enter your password"\n'
        'password = "changeme"\n'
        'password = "your_password"\n'
        'password = "Password must be at least 8 characters"\n'
        'password: process.env.DB_PASSWORD\n'
        'password: userPassword\n'
        'password = "********"\n'
        'db_password = "ProdDb!2026#RealVal"\n'
        'client_secret: "cs_9f8a7b6c5d4e3f2a1b0c"\n'
        'const icon = "logo@2x.png";\n'
        'const fakeMail = "user@example.com";\n'
        'const realMail = "ops-team@corp-internal.io";\n'
    )
    findings = extract_secrets("https://local.test/config.js", sample)
    pw_hits = [f for f in findings if f["type"] == "Hardcoded Password"]
    pw_vals = {f["value"] for f in pw_hits}

    assert any("ProdDb!2026#RealVal" in v for v in pw_vals)
    assert any("cs_9f8a7b6c5d4e3f2a1b0c" in v for v in pw_vals)
    assert not any("Enter your password" in v for v in pw_vals)
    assert not any("changeme" in v for v in pw_vals)
    assert not any("your_password" in v for v in pw_vals)
    assert not any("at least 8 characters" in v for v in pw_vals)
    assert not any("userPassword" in v for v in pw_vals)
    assert not any("****" in v for v in pw_vals)

    email_hits = {f["value"] for f in findings if f["type"] == "Email Address"}
    assert "ops-team@corp-internal.io" in email_hits
    assert "user@example.com" not in email_hits
    assert "logo@2x.png" not in email_hits


def test_username_detection_with_false_positive_reduction():
    sample = (
        'db_username = "svc_billing"\n'
        'spring.datasource.username=pg_admin\n'
        'const auth = { username: "ops_deploy", password: "DeployDummy!2026#Key" };\n'
        'smtp_username = "alerts@corp-internal.io"\n'
        'const form = { username: "Enter your username" };\n'
        'const placeholder = { username: "placeholder" };\n'
        'const uiField = { username: "john.doe" };\n'
        'const codeRef = { username: currentUser };\n'
        'const envRef = { db_user: process.env.DB_USER };\n'
        'const i18nKey = { username: "auth.login.username" };\n'
        'const generic = { username: "randomlabel" };\n'
        'const htmlAttr = \'<input name="username" type="text">\';\n'
    )
    findings = extract_secrets("https://local.test/config.js", sample, source_file="config.js")
    user_hits = [f for f in findings if f["type"] == "Hardcoded Username"]
    vals = {f["value"] for f in user_hits}

    assert "db_username=svc_billing" in vals
    assert "spring.datasource.username=pg_admin" in vals
    assert "username=ops_deploy" in vals
    assert "smtp_username=alerts@corp-internal.io" in vals
    assert all(f["classification"] == "identity" for f in user_hits)
    assert any(f["value"] == "username=ops_deploy" and f["confidence"] in ("high", "medium") for f in user_hits)

    # All false positives must be suppressed
    joined = "\n".join(vals)
    for bad in ("Enter your username", "placeholder", "john.doe", "currentUser", "process.env", "auth.login.username", "randomlabel", "text"):
        assert bad not in joined


def test_hardcoded_aes_key_and_iv_detection_and_no_plain_string_fps():
    obfuscated_js = (
        'let s = n().enc.Utf8.parse("12345678901234567890123456789012"),\n'
        '    a = n().enc.Utf8.parse("1234567890123456");\n'
        '\n'
        'let t = n().AES.encrypt(e, s, {\n'
        '    iv: a,\n'
        '    mode: n().mode.CBC,\n'
        '    padding: n().pad.Pkcs7\n'
        '});\n'
        '\n'
        'return n().enc.Base64.stringify(t.ciphertext);\n'
    )
    findings = extract_secrets("https://local.test/bundle.js", obfuscated_js, source_file="bundle.js")
    keys = [f for f in findings if f["type"] == "Hardcoded AES Key"]
    ivs = [f for f in findings if f["type"] == "Hardcoded AES IV"]

    assert len(keys) == 1
    assert keys[0]["value"] == "12345678901234567890123456789012"
    assert keys[0]["line"] == 1
    assert keys[0]["detection_method"] == "cryptojs_aes"
    assert keys[0]["crypto_context"]["algorithm"] == "AES-256"
    assert keys[0]["crypto_context"]["mode"] == "CBC"
    assert keys[0]["crypto_context"]["padding"] == "Pkcs7"
    assert keys[0]["crypto_context"]["ciphertext_encoding"] == "Base64"
    assert keys[0]["crypto_context"]["paired_with"] == "iv"
    assert keys[0]["crypto_context"]["paired_line"] == 2

    assert len(ivs) == 1
    assert ivs[0]["value"] == "1234567890123456"
    assert ivs[0]["line"] == 2
    assert ivs[0]["crypto_context"]["paired_with"] == "key"
    assert ivs[0]["crypto_context"]["paired_line"] == 1

    # Plain non-crypto 16- and 32-character strings must NOT be flagged as AES keys/IVs
    benign_js = (
        'const heading = "12345678901234567890123456789012";\n'
        'const label = "1234567890123456";\n'
    )
    benign_findings = extract_secrets("https://local.test/ui.js", benign_js)
    assert not any("AES" in f["type"] for f in benign_findings)


def test_base64_inspection_preserves_encoded_evidence_and_handles_urlsafe():
    fake_tok = "ghp_" + "A" * 36
    b64_tok = base64.b64encode(fake_tok.encode("utf-8")).decode("ascii")
    nested_pw = 'db_password="B64Dummy!2026#Pass"'
    b64_pw_urlsafe = base64.urlsafe_b64encode(nested_pw.encode("utf-8")).decode("ascii").rstrip("=")

    sample = (
        f'const a = atob("{b64_tok}");\n'
        f'const b = "{b64_pw_urlsafe}";\n'
        'const harmless = "SGVsbG8sIHdvcmxkISBUaGlzIGlzIGp1c3QgdGV4dC4=";\n'
    )
    findings = extract_secrets("https://local.test/enc.js", sample, source_file="enc.js")
    b64_hits = [f for f in findings if f["classification"] == "encoded_secret"]
    encoded_vals = {f["encoded_value"] for f in b64_hits}

    assert b64_tok in encoded_vals
    assert b64_pw_urlsafe in encoded_vals
    # Original encoded value is preserved as `value`, never silently overwritten
    for f in b64_hits:
        assert f["value"] == f["encoded_value"]
        assert "decoded_preview" in f
    assert not any("SGVsbG8" in (f.get("encoded_value") or "") for f in b64_hits)
    # Generic readable Base64 data is ALSO reported under encoded_data (not encoded_secret)
    b64_data = [f for f in findings if f["classification"] == "encoded_data"]
    assert any("SGVsbG8" in (f.get("encoded_value") or "") for f in b64_data)
    # Redaction masks sensitive values
    assert fake_tok not in redact_secret(fake_tok, "credential")


def test_base64_basic_auth_quoted_data_uri_and_explicit_calls():
    basic_b64 = base64.b64encode(b"svcuser:DemoPass!9").decode("ascii")
    quoted_b64 = base64.b64encode(b"internal-flag=enabled").decode("ascii")
    uri_b64 = base64.b64encode(b'{"env":"staging"}').decode("ascii")
    call_b64 = base64.b64encode(b"custom-value").decode("ascii")

    sample = (
        f'headers["Authorization"] = "Basic {basic_b64}";\n'
        f'const cfg = "{quoted_b64}";\n'
        f'const src = "data:application/json;base64,{uri_b64}";\n'
        f'const val = atob("{call_b64}");\n'
        'const img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB";\n'
        'const plainWord = "applicationName";\n'
    )
    findings = extract_secrets("https://local.test/auth.js", sample, source_file="auth.js")

    basic_hits = [f for f in findings if f["type"] == "Base64 Encoded Basic Auth"]
    assert len(basic_hits) == 1
    assert basic_hits[0]["line"] == 1
    assert basic_hits[0]["encoded_value"] == f"Basic {basic_b64}"
    assert basic_hits[0]["classification"] == "encoded_secret"
    assert basic_hits[0]["confidence"] == "high"
    assert "DemoPass!9" not in basic_hits[0]["decoded_preview"]

    encoded_vals = {f.get("encoded_value") for f in findings if f["type"].startswith("Base64 ")}
    assert quoted_b64 in encoded_vals
    assert uri_b64 in encoded_vals
    assert call_b64 in encoded_vals
    # Media data URI and ordinary identifier must NOT be flagged
    assert not any("iVBORw0KGgo" in (v or "") for v in encoded_vals)
    assert not any(v == "applicationName" for v in encoded_vals)


def test_location_aware_duplicate_secrets_policy():
    raw_items = [
        {"type": "Generic API Key", "value": "KEY123", "source_file": "app.js", "url": "https://t/app.js", "line": 10, "confidence": "medium"},
        {"type": "Generic API Key", "value": "KEY123", "source_file": "app.js", "url": "https://t/app.js", "line": 10, "confidence": "medium"},
        {"type": "Generic API Key", "value": "KEY123", "source_file": "app.js", "url": "https://t/app.js", "line": 25, "confidence": "medium"},
        {"type": "Generic API Key", "value": "KEY123", "source_file": "config.js", "url": "https://t/config.js", "line": 10, "confidence": "medium"},
    ]
    deduped = deduplicate_secrets(raw_items)
    locs = [(d["source_file"], d["line"], d["value"]) for d in deduped]
    assert locs == [
        ("app.js", 10, "KEY123"),
        ("app.js", 25, "KEY123"),
        ("config.js", 10, "KEY123"),
    ]


def test_expand_discovery_url_handles_file_target_base_dir_and_sitemaps():
    assert target_base_dir_url("http://127.0.0.1:8000/app/index.html") == "http://127.0.0.1:8000/app/"
    expanded = expand_discovery_url(
        "/page",
        "http://127.0.0.1:8000/sitemap.xml",
        target_url="http://127.0.0.1:8000/app/index.html",
        given_url="http://127.0.0.1:8000/app/index.html",
    )
    urls = [u for u, _ in expanded]
    assert "http://127.0.0.1:8000/app/page" in urls
    assert "http://127.0.0.1:8000/page" in urls
    assert "http://127.0.0.1:8000/app/index.html/page" not in urls
    assert "sitemap_index.xml.gz" in AUTO_SITEMAP_FILENAMES
    assert "env_and_config" in KNOWN_PATHS_BY_CATEGORY
    assert len(KNOWN_PATHS) == len(set(KNOWN_PATHS))


def test_js_ts_css_assets_and_sourcemap_sources_content(make_server, tmp_path):
    dummy_key = "ghp_" + "9" * 36
    ts_source = f'export const cfg = {{\n  endpoint: "/api/from-ts",\n  token: "{dummy_key}"\n}};\n'
    smap_obj = {
        "version": 3,
        "file": "main.js",
        "sources": ["../src/crypto/client.ts", "../src/missing.tsx"],
        "sourcesContent": [ts_source, None],
        "mappings": "",
    }
    smap_bytes = json.dumps(smap_obj).encode("utf-8")

    # Inline source map test helper
    inline_map = base64.b64encode(json.dumps({
        "version": 3,
        "sources": ["src/inline.ts"],
        "sourcesContent": ['const db_password = "InlineMap!2026#Dummy";\n'],
    }).encode("utf-8")).decode("ascii")
    assert decode_inline_sourcemap(f"data:application/json;charset=utf-8;base64,{inline_map}") is not None

    routes = {
        "/": (
            200,
            {"Content-Type": "text/html"},
            (
                b'<html>'
                b'<link rel="stylesheet" href="/assets/app.css">'
                b'<script type="module" src="/assets/main.mjs"></script>'
                b'</html>'
            ),
        ),
        "/assets/app.css": (
            200,
            {"Content-Type": "text/css"},
            b'@import "/assets/theme.css";\n',
        ),
        "/assets/theme.css": (
            200,
            {"Content-Type": "text/css"},
            b'body { color: #333; }\n',
        ),
        "/assets/main.mjs": (
            200,
            {"Content-Type": "application/javascript"},
            (
                b'import "./chunk.js";\n'
                b'const lazy = () => import("./lazy.cjs");\n'
                b'//# sourceMappingURL=main.mjs.map\n'
            ),
        ),
        "/assets/chunk.js": (
            200,
            {"Content-Type": "application/javascript"},
            f'console.log("chunk");\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{inline_map}\n'.encode("utf-8"),
        ),
        "/assets/lazy.cjs": (
            200,
            {"Content-Type": "application/javascript"},
            b'module.exports = { ok: true };\n',
        ),
        "/assets/main.mjs.map": (
            200,
            {"Content-Type": "application/json"},
            smap_bytes,
        ),
        "/api/from-ts": (
            200,
            {"Content-Type": "application/json"},
            b'{"from_ts": true}',
        ),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("unused\n", encoding="utf-8")

    # Unit sanity on asset extraction helpers
    asset_refs = extract_asset_references(
        f"{srv.base_url}/assets/main.mjs",
        routes["/assets/main.mjs"][2].decode("utf-8"),
    )
    asset_urls = {u for u, _, _ in asset_refs}
    assert f"{srv.base_url}/assets/chunk.js" in asset_urls
    assert f"{srv.base_url}/assets/lazy.cjs" in asset_urls
    ext_m, in_m = extract_sourcemap_refs(f"{srv.base_url}/assets/main.mjs", routes["/assets/main.mjs"][2].decode("utf-8"))
    assert ext_m == [f"{srv.base_url}/assets/main.mjs.map"]
    assert in_m == []
    assert parse_sourcemap_json("x.map", "{malformed") is None

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=4,
        depth=4,
        probe=False,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    paths = {urlparse(r.url).path for r in results}

    assert "/assets/app.css" in paths
    assert "/assets/theme.css" in paths
    assert "/assets/main.mjs" in paths
    assert "/assets/chunk.js" in paths
    assert "/assets/lazy.cjs" in paths
    assert "/assets/main.mjs.map" in paths
    assert "/api/from-ts" in paths
    assert "../src/crypto/client.ts" in scanner.source_map_sources
    # Unserved .ts source path from map must NOT have been requested directly over HTTP
    assert srv.count_requests("/src/missing.tsx") == 0

    # Both external .map and inline data-URI source map fed secrets into scanner.all_secrets with accurate file & line!
    ts_hits = [s for s in scanner.all_secrets if s.get("source_file") == "../src/crypto/client.ts"]
    assert any(s["type"] == "GitHub Token" and s["line"] == 3 for s in ts_hits)
    inline_hits = [s for s in scanner.all_secrets if s.get("source_file") == "src/inline.ts"]
    assert any(s["type"] == "Hardcoded Password" and s["line"] == 1 for s in inline_hits)


def test_custom_status_filter_applies_to_crawl_and_probe(make_server, tmp_path):
    routes = {
        "/": (200, {"Content-Type": "text/html"}, b'<a href="/ok">ok</a><a href="/redir">r</a><a href="/deny">d</a>'),
        "/ok": (200, {}, b"ok"),
        "/redir": (302, {"Location": "/ok"}, b""),
        "/deny": (403, {}, b"denied"),
        "/.env": (403, {}, b"forbidden-env"),
        "/config.json": (200, {}, b"{}"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("unused\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        codes="200",
        threads=4,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    assert results
    assert all(r.status == 200 for r in results)
    paths = {urlparse(r.url).path for r in results}
    assert "/ok" in paths
    assert "/config.json" in paths
    assert "/deny" not in paths
    assert "/.env" not in paths


def test_sitemap_relative_paths_and_depth_cap(make_server, tmp_path):
    srv_holder: list = []

    def handler(method, path, headers, body):
        base = srv_holder[0].base_url
        routes = {
            "/app/": (200, {"Content-Type": "text/html"}, b"<html>home</html>"),
            "/sitemap.xml": (
                200,
                {"Content-Type": "application/xml"},
                b"<urlset><url><loc>/sm-rel</loc></url></urlset>",
            ),
            "/sm-rel": (200, {}, b"root-sm-rel"),
            "/app/sm-rel": (200, {}, b"app-sm-rel"),
            "/sitemap_index.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<sitemapindex><sitemap><loc>{base}/sm_d1.xml</loc></sitemap></sitemapindex>".encode("utf-8"),
            ),
            "/sm_d1.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<sitemapindex><sitemap><loc>{base}/sm_d2.xml</loc></sitemap></sitemapindex>".encode("utf-8"),
            ),
            "/sm_d2.xml": (
                200,
                {"Content-Type": "application/xml"},
                f"<urlset><url><loc>{base}/too-deep-sm-page</loc></url></urlset>".encode("utf-8"),
            ),
            "/too-deep-sm-page": (200, {}, b"deep"),
        }
        return routes.get(path, (404, {}, b""))

    srv = make_server(handler)
    srv_holder.append(srv)
    wl = tmp_path / "w.txt"
    wl.write_text("unused\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=f"{srv.base_url}/app/",
        wordfile=str(wl),
        threads=4,
        depth=2,
        max_sitemap_depth=1,
        probe=False,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    paths = {urlparse(r.url).path for r in results}
    assert "/sm-rel" in paths
    assert "/app/sm-rel" in paths
    assert "/sm_d1.xml" in paths
    # max_sitemap_depth=1 stops recursion into sm_d2.xml (depth 2)
    assert "/sm_d2.xml" not in paths
    assert "/too-deep-sm-page" not in paths
