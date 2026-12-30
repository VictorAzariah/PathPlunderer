"""Option compatibility matrix, CLI validation, and local-fixture regression tests for all 6 modes."""

from __future__ import annotations

import csv
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from pathplunderer.cli import (
    MODES,
    _build_cloud_parser,
    _build_dir_parser,
    _build_fuzz_parser,
    _build_subdomain_parser,
    _build_vhost_parser,
    _build_xmlrpc_parser,
    main as cli_main,
)
from pathplunderer.constants import DEFAULT_STATUS_CODES, KNOWN_PATHS
from pathplunderer.core.response_analyzer import format_status_codes
from pathplunderer.modes.cloud import CloudScanner
from pathplunderer.modes.dir.scanner import PathPlunderer
from pathplunderer.modes.fuzz import FuzzScanner
from pathplunderer.modes.subdomain import SubdomainScanner
from pathplunderer.modes.vhost import VhostScanner
from pathplunderer.modes.xmlrpc import XmlRpcScanner


# ─────────────────────────────────────────────────────────────────────────────
#  OPTION COMPATIBILITY MATRIX (ALL 6 MODES)
# ─────────────────────────────────────────────────────────────────────────────
def test_dir_parser_all_options_and_aliases(tmp_path):
    p = _build_dir_parser()
    dummy_file = tmp_path / "dummy.txt"
    dummy_file.write_text("test\n", encoding="utf-8")

    args = p.parse_args([
        "-u", "https://example.com/app",
        "--url-file", str(dummy_file),
        "-w", str(dummy_file),
        "--wo", "0",
        "-p", str(dummy_file),
        "-x", "php,html",
        "-X", str(dummy_file),
        "-f",
        "-U", "alice",
        "-P", "secret",
        "-m2", "POST",
        "-H", "X-Test:1",
        "--nch",
        "-c", "sid=1",
        "-d", "raw=1",
        "--data-json", '{"a":1}',
        "--data-urlencoded", "a=1",
        "-Q", "k=v",
        "-a", "CustomUA/1.0",
        "--rua",
        "-r",
        "-k",
        "--proxy", "http://127.0.0.1:8080",
        "--burp",
        "--replay-proxy", "http://127.0.0.1:8081",
        "--client-cert", str(dummy_file),
        "--client-key", str(dummy_file),
        "-t", "10",
        "--timeout", "5",
        "--delay", "0.1",
        "--rate-limit", "50",
        "--retry",
        "--ra", "2",
        "--auto-throttle",
        "-s", "200,301-302",
        "-b", "404,500",
        "--recurse",
        "--depth", "3",
        "--case-sensitive-paths",
        "--debug-recursion",
        "--force",
        "--no-redirect",
        "--no-crawl",
        "--crawl-path", "/secure",
        "--crawl-path", "/portal",
        "--max-crawl-pages", "100",
        "--max-crawl-requests", "200",
        "--dont-scan", "logout", "delete",
        "--resp-limit", "65536",
        "-S", "100",
        "-W", "10",
        "-N", "5",
        "-Xr", "NotFound",
        "-C", "418",
        "--filter-similar-to", "https://example.com/404",
        "--xl", "200",
        "--db",
        "-E",
        "-g",
        "--links",
        "--bypass-403",
        "--bypass-only",
        "--bypass-urls", "https://example.com/a,https://example.com/b",
        "--wayback",
        "--wayback-only",
        "--wayback-all",
        "--wayback-output", str(tmp_path / "wb.txt"),
        "--wayback-filter-status", "200,403",
        "--no-probe",
        "--probe-path", "/admin",
        "--probe-path", "/internal",
        "--list-dir",
        "--param-mine",
        "--no-secrets",
        "--wp-detect",
        "--smart",
        "--thorough",
        "-o", str(tmp_path / "out.txt"),
        "--json",
        "--jsonl", str(tmp_path / "out.jsonl"),
        "--csv", str(tmp_path / "out.csv"),
        "--save-state", str(tmp_path / "state.json"),
        "--resume", str(tmp_path / "state.json"),
        "-q",
        "--np",
        "--ne",
        "--nc",
        "--no-status",
        "--hl",
        "-vv",
        "--debug",
    ])
    assert args.crawl_paths == ["/secure", "/portal"]
    assert args.probe_paths == ["/admin", "/internal"]
    assert args.case_sensitive_paths is True
    assert args.debug_recursion is True
    assert args.no_status is True
    assert args.verbose == 2
    assert args.codes == [200, 301, 302]
    assert args.probe is False
    assert args.extract_secrets is False

    default_args = p.parse_args(["-u", "https://example.com"])
    assert default_args.probe is True
    assert default_args.extract_secrets is True
    assert default_args.enable_sourcemaps is True
    assert default_args.browser is True
    assert default_args.choose_wordlist is None
    assert default_args.codes == DEFAULT_STATUS_CODES
    assert format_status_codes(DEFAULT_STATUS_CODES) == "200-399,401,403,500-599"

    quick_args = p.parse_args(["-u", "https://example.com", "--cw", "quick"])
    assert quick_args.choose_wordlist == "quick"
    interactive_args = p.parse_args(["-u", "https://example.com", "--cw"])
    assert interactive_args.choose_wordlist == "__interactive__"


def test_subdomain_vhost_fuzz_cloud_xmlrpc_parsers(tmp_path):
    dummy = tmp_path / "d.txt"
    dummy.write_text("x\n", encoding="utf-8")

    sp = _build_subdomain_parser().parse_args([
        "--do", "example.com", "-w", str(dummy), "--url-file", str(dummy),
        "--wo", "1", "-p", str(dummy), "--resolver", "8.8.8.8:53",
        "--protocol", "tcp", "-c", "--wc", "--nf", "--dns-timeout", "2.0",
        "-t", "5", "-d", "0.1", "-o", "s.txt", "-q", "--np", "--ne", "--nc", "--debug",
    ])
    assert sp.domain == "example.com" and sp.protocol == "tcp" and sp.check_cname is True

    vp = _build_vhost_parser().parse_args([
        "-u", "http://127.0.0.1", "--url-file", str(dummy), "-w", str(dummy),
        "--url-file2", str(dummy), "--wo", "0", "-p", str(dummy),
        "--ad", "--do", "target.local", "--force", "--xh", "--xs", "302,404", "--xl", "10",
        "-m2", "HEAD", "-H", "X-A:1", "--nch", "-c", "a=b", "-U", "u", "-P", "p",
        "-r", "-a", "UA", "--rua", "-k", "--proxy", "http://127.0.0.1:8080",
        "--ccp", str(dummy), "--ccpk", str(dummy), "-t", "5", "--to", "3",
        "-d", "0", "--retry", "--ra", "2", "-o", "v.txt", "-q", "--np", "--ne", "--nc", "--debug",
    ])
    assert vp.append_domain is True and vp.wordfile_alt == str(dummy) and vp.url_file == str(dummy)

    fp = _build_fuzz_parser().parse_args([
        "-u", "http://127.0.0.1/FUZZ", "--url-file", str(dummy), "-w", str(dummy),
        "--wo", "0", "-p", str(dummy), "-B", "a=FUZZ", "--data-urlencoded", "a=FUZZ",
        "--data-json", '{"a":"FUZZ"}', "-b", "404,400-402", "--xl", "0",
        "-m2", "POST", "-H", "X-F:FUZZ", "--nch", "-c", "s=FUZZ", "-U", "u", "-P", "p",
        "-r", "-a", "UA", "--rua", "-k", "--proxy", "", "--ccp", str(dummy), "--ccpk", str(dummy),
        "-t", "5", "--to", "4", "-d", "0", "--retry", "--ra", "2",
        "-o", "f.txt", "-q", "--np", "--ne", "--nc", "--debug",
    ])
    assert fp.exclude_status == "404,400-402"

    cp = _build_cloud_parser().parse_args([
        "-k", "acme", "-k", "corp", "-kf", str(dummy), "-M", str(dummy), "-qs",
        "--disable-aws", "--disable-gcp", "-t", "10", "--to", "5", "-ns", "1.1.1.1",
        "-mf", "3", "--no-files", "--proxy", "", "--no-tls-validation",
        "-l", "c.log", "-f", "json", "-q", "--np", "--ne", "--nc", "--debug",
    ])
    assert cp.keywords == ["acme", "corp"] and cp.quickscan is True

    xp = _build_xmlrpc_parser().parse_args([
        "-u", "http://127.0.0.1", "-U", "admin", "-P", str(dummy),
        "-t", "4", "--timeout", "5", "--delay", "0", "--stop-on-first",
        "-k", "--proxy", "", "--burp", "-o", "x.txt", "-q", "--np", "--nc", "--debug",
    ])
    assert xp.stop_on_first is True and xp.burp is True


@pytest.mark.parametrize(
    "argv",
    [
        ["--mode", "invalid_mode"],
        ["-m"],
        ["-m", "dir", "-u", "http://127.0.0.1", "--recurse", "--no-recurse"],
        ["-m", "dir", "-u", "http://127.0.0.1", "--bypass-only", "--wayback-only"],
        ["-m", "dir", "-u", "http://127.0.0.1", "-t", "0"],
        ["-m", "dir", "-u", "http://127.0.0.1", "--client-key", "key.pem"],
        ["-m", "dir", "-u", "http://127.0.0.1", "-Xr", "[invalid("],
        ["-m", "dir", "-u", "http://127.0.0.1", "--probe"],  # removed; probe is ON by default
        ["-m", "dir", "-u", "http://127.0.0.1", "--secrets"],  # removed; secrets is ON by default
        ["-m", "dir", "-u", "http://127.0.0.1", "--cw", "unknown_preset"],
        ["-m", "dir", "-u"],  # missing value
        ["-m", "dir", "--crawl-path"],  # missing value
        ["-m", "dir", "-w", "x.txt"],  # missing -u
        ["-m", "subdomain", "-w", "x.txt"],  # missing --domain
        ["-m", "vhost", "-u", "http://127.0.0.1"],  # missing -w
        ["-m", "fuzz", "-u", "http://127.0.0.1/no_kw", "-w", "x.txt"],
        ["-m", "cloud", "--quickscan"],  # missing -k/-kf
        ["-m", "cloud", "-k", "acme", "--disable-aws", "--disable-gcp", "--disable-azure"],
        ["-m", "xmlrpc", "-u", "http://127.0.0.1", "-U", "admin"],  # missing -P
    ],
)
def test_cli_rejects_invalid_and_conflicting_options(argv):
    with pytest.raises(SystemExit) as exc_info:
        cli_main(argv)
    assert exc_info.value.code != 0


def test_help_and_version_output(capsys):
    with pytest.raises(SystemExit) as exc:
        cli_main(["--version"])
    assert exc.value.code == 0
    assert "PathPlunderer v4.4.0" in capsys.readouterr().out

    with pytest.raises(SystemExit):
        cli_main(["--help"])
    root_out = capsys.readouterr().out
    assert "--crawl-path" in root_out
    assert "--probe-path" in root_out
    assert "--case-sensitive-paths" in root_out

    for mode in MODES:
        # Mode with no additional args displays mode help cleanly (exit 0)
        with pytest.raises(SystemExit) as bare_exc:
            cli_main(["-m", mode])
        assert bare_exc.value.code == 0
        capsys.readouterr()

        with pytest.raises(SystemExit) as m_exc:
            cli_main(["-m", mode, "--help"])
        assert m_exc.value.code == 0
        m_out = capsys.readouterr().out
        assert "4.4.0" in m_out
        if mode == "dir":
            assert "--crawl-path" in m_out
            assert "--probe-path" in m_out
            assert "--case-sensitive-paths" in m_out
            assert "--debug-recursion" in m_out
            assert "--no-sourcemaps" in m_out
            assert "--no-browser" in m_out
            assert "--browser-settle" in m_out
            assert "--cw" in m_out and "quick" in m_out
            assert "/secure" in m_out and "/admin" in m_out


# ─────────────────────────────────────────────────────────────────────────────
#  LOCAL FIXTURE TESTS FOR ALL 6 MODES
# ─────────────────────────────────────────────────────────────────────────────
def test_dir_mode_features_exports_and_soft404(make_server, tmp_path):
    routes = {
        "/": (200, {}, b'<html><link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=4.1.0"><a href="/ok.php">OK</a></html>'),
        "/ok.php": (200, {}, b"hello world\nline2"),
        "/ok.php.bak": (200, {}, b"backup-php"),
        "/drop_me": (200, {}, b"DROP_REGEX_MARKER"),
        "/forbidden": (403, {}, b"Forbidden"),
        "/forbidden/.": (200, {}, b"Bypassed!"),
        "/api/config.json": (200, {}, b'{"token": "ghp_123456789012345678901234567890123456"}'),
        "/mine": (200, {}, b"baseline-page"),
    }

    def handler(method, path, headers, body):
        if path.startswith("/mine") and "debug=pp" in path:
            return (200, {}, b"DEBUG-MODE-ENABLED-" + b"X" * 200)
        base_p = path.split("?", 1)[0]
        if base_p in routes:
            return routes[base_p]
        # Soft-404 catch-all for nonexistent paths when testing soft404 below? Keep normal 404 here
        return (404, {}, b"Not Found")

    srv = make_server(handler)
    wl = tmp_path / "wl.txt"
    wl.write_text("ok\ndrop_me\nforbidden\napi/config.json\n", encoding="utf-8")

    out_log = tmp_path / "scan.txt"
    out_jsonl = tmp_path / "scan.jsonl"
    out_csv = tmp_path / "scan.csv"
    state_file = tmp_path / "state.json"

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        exts="php",
        threads=4,
        logfile=str(out_log),
        output_json=True,
        output_jsonl=str(out_jsonl),
        output_csv=str(out_csv),
        save_state_file=str(state_file),
        filter_regex="DROP_REGEX_MARKER",
        collect_backups=True,
        bypass_403=True,
        wp_detect=True,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    urls = {r.url for r in results}
    assert f"{srv.base_url}/ok.php" in urls
    assert f"{srv.base_url}/ok.php.bak" in urls
    assert f"{srv.base_url}/drop_me" not in urls
    assert any(s["type"] == "GitHub Token" for s in scanner.all_secrets)
    assert any(r.note.startswith("403BYPASS") for r in results)

    assert (tmp_path / "scan.json").is_file()
    assert out_jsonl.is_file() and len(out_jsonl.read_text(encoding="utf-8").splitlines()) >= 2
    assert out_csv.is_file()
    with out_csv.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
        assert len(rows) >= 2
    assert state_file.is_file()


def test_dir_mode_wildcard_soft404_filtering(make_server, tmp_path):
    def handler(method, path, headers, body):
        if path == "/":
            return (200, {}, b"<html>home</html>")
        if path == "/real":
            return (200, {}, b"REAL_UNIQUE_ADMIN_DASHBOARD_" + b"A" * 300)
        # Soft-404 reflecting requested path inside a common 200 template
        return (200, {}, f"<html>Page {path} was not found on this server! {'padding ' * 30}</html>".encode())

    srv = make_server(handler)
    wl = tmp_path / "wl.txt"
    wl.write_text("real\nfake1\nfake2\n", encoding="utf-8")

    # Without --force, wildcard aborts cleanly
    s_no_force = PathPlunderer(
        browser=False,
        url=srv.base_url, wordfile=str(wl), force=False, quiet=True, no_progress=True, no_color=True
    )
    assert s_no_force.checkAndRun() == []

    # With --force, soft-404 fakes are suppressed while /real is preserved
    s_force = PathPlunderer(
        browser=False,
        url=srv.base_url, wordfile=str(wl), force=True, crawl=False, quiet=True, no_progress=True, no_color=True
    )
    res = s_force.checkAndRun()
    found_urls = {r.url for r in res}
    assert f"{srv.base_url}/real" in found_urls
    assert f"{srv.base_url}/fake1" not in found_urls
    assert f"{srv.base_url}/fake2" not in found_urls


def test_subdomain_mode_mocked_dns(tmp_path):
    wl = tmp_path / "subs.txt"
    wl.write_text("www\napi\nwww\nnonexistent\n", encoding="utf-8")
    out_file = tmp_path / "subs_out.txt"

    mock_resolver_inst = MagicMock()

    def fake_resolve(qname, rdtype, tcp=False):
        if rdtype == "A":
            if qname == "www.example.test":
                return [SimpleNamespace(address="93.184.216.34")]
            if qname == "api.example.test":
                return [SimpleNamespace(address="93.184.216.35")]
        if rdtype == "CNAME" and qname == "api.example.test":
            return [SimpleNamespace(target="edge.example.test.")]
        raise Exception("NXDOMAIN")

    mock_resolver_inst.resolve.side_effect = fake_resolve

    with patch("pathplunderer.modes.subdomain.dns.resolver.Resolver", return_value=mock_resolver_inst):
        scanner = SubdomainScanner(
            domain="example.test",
            wordfile=str(wl),
            threads=2,
            resolver="127.0.0.1:5353",
            protocol="tcp",
            check_cname=True,
            output=str(out_file),
            quiet=True,
            no_progress=True,
            no_color=True,
        )
        res = scanner.run()

    assert len(res) == 2  # duplicate 'www' suppressed
    assert any(r["subdomain"] == "api.example.test." and r["cname"] == "edge.example.test." for r in res)
    assert out_file.is_file()
    mock_resolver_inst.resolve.assert_any_call("api.example.test", "A", tcp=True)


def test_vhost_mode_local_fixture(make_server, tmp_path):
    def handler(method, path, headers, body):
        host = headers.get("Host", "").lower()
        if host == "admin.target.local":
            return (200, {}, b"SECRET ADMIN VHOST PANEL")
        if host == "dyn.target.local":
            return (200, {}, f"Default page for {host}".encode())
        # Default / random vhost reflects host length when --xh is active
        return (200, {}, f"Default page for {host}".encode())

    srv = make_server(handler)
    wl = tmp_path / "vhosts.txt"
    wl.write_text("admin\ndyn\nunknown\n", encoding="utf-8")
    out = tmp_path / "vhosts_out.txt"

    scanner = VhostScanner(
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        append_domain=True,
        domain="target.local",
        exclude_hostname_length=True,
        output=str(out),
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    res = scanner.run()
    assert len(res) == 1
    assert res[0]["host"] == "admin.target.local"
    assert out.is_file()


def test_fuzz_mode_url_header_and_json_body(make_server, tmp_path):
    def handler(method, path, headers, body):
        if path == "/api/v1/users":
            return (200, {}, b"users-ok")
        if headers.get("X-Api-Version") == "v2":
            return (200, {}, b"header-hit")
        if method == "POST" and headers.get("Content-Type") == "application/json":
            data = json.loads(body.decode("utf-8"))
            if data.get("token") == "alpha":
                return (200, {}, b"json-hit")
            return (401, {}, b"denied")
        if method == "POST" and headers.get("Content-Type") == "application/x-www-form-urlencoded":
            if b"item=beta" in body:
                return (200, {}, b"form-hit")
        return (404, {}, b"missing")

    srv = make_server(handler)
    wl = tmp_path / "fuzz.txt"
    wl.write_text("v1/users\nv2\nalpha\nbeta\n", encoding="utf-8")

    # 1. URL path fuzzing preserving '/' in payload
    f_url = FuzzScanner(
        url=f"{srv.base_url}/api/FUZZ",
        wordfile=str(wl),
        threads=2,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    r_url = f_url.run()
    assert [r["word"] for r in r_url] == ["v1/users"]

    # 2. Header fuzzing
    f_hdr = FuzzScanner(
        url=srv.base_url,
        wordfile=str(wl),
        headers="X-Api-Version: FUZZ",
        exclude_status="404",
        threads=2,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    r_hdr = f_hdr.run()
    assert [r["word"] for r in r_hdr] == ["v2"]

    # 3. JSON body fuzzing
    f_json = FuzzScanner(
        url=srv.base_url,
        wordfile=str(wl),
        body='{"token":"FUZZ"}',
        headers="Content-Type:application/json",
        method="POST",
        exclude_status="404,401",
        threads=2,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    r_json = f_json.run()
    assert [r["word"] for r in r_json] == ["alpha"]


def test_cloud_mode_mocked_responses_and_csv(tmp_path):
    mut = tmp_path / "mut.txt"
    mut.write_text("# comment line\n-backup\n", encoding="utf-8")
    out_csv = tmp_path / "cloud.csv"

    def fake_get(url, timeout=10, allow_redirects=True):
        if "acme-backup.s3.amazonaws.com" in url:
            return SimpleNamespace(
                status_code=200,
                content=b"<ListBucketResult><Key>db.sql</Key></ListBucketResult>",
                text="<ListBucketResult><Key>db.sql</Key></ListBucketResult>",
                headers={},
            )
        if "storage.googleapis.com/acme-backup" in url:
            return SimpleNamespace(status_code=403, content=b"denied", text="denied", headers={})
        return SimpleNamespace(status_code=404, content=b"", text="", headers={})

    mock_sess = MagicMock()
    mock_sess.get.side_effect = fake_get

    with patch("pathplunderer.modes.cloud.create_session", return_value=mock_sess):
        scanner = CloudScanner(
            keywords=["acme"],
            mutations=str(mut),
            threads=4,
            disable_azure=True,
            logfile=str(out_csv),
            log_format="csv",
            quiet=True,
            no_progress=True,
            no_color=True,
        )
        res = scanner.run()

    assert any(r["platform"] == "AWS-S3" and r["label"] == "OPEN" and r["files"] == ["db.sql"] for r in res)
    assert any(r["platform"] == "GCP" and r["label"] == "PRIVATE" for r in res)
    assert out_csv.is_file()
    assert "platform,label,url,files" in out_csv.read_text(encoding="utf-8")


def test_xmlrpc_mode_local_dummy_fixture_and_xml_escaping(make_server, tmp_path):
    received_bodies = []

    def handler(method, path, headers, body):
        if path == "/legacy/xmlrpc.php":
            # Redirect must preserve POST + XML body rather than downgrading to GET
            if method == "POST":
                return (301, {"Location": "/xmlrpc.php"}, b"")
            return (405, {}, b"Method Not Allowed")
        if path != "/xmlrpc.php":
            return (404, {}, b"")
        if method != "POST":
            return (405, {}, b"XML-RPC server accepts POST requests only.")
        txt = body.decode("utf-8", errors="replace")
        received_bodies.append(txt)
        if "<value><string>testuser</string></value>" in txt and "<value><string>pass&amp;1&lt;2 ü </string></value>" in txt:
            return (200, {"Content-Type": "text/xml"}, b"<methodResponse><params><param><value><array><data></data></array></value></param></params></methodResponse>")
        return (200, {"Content-Type": "text/xml"}, b"<methodResponse><fault><value>Incorrect username or password</value></fault></methodResponse>")

    srv = make_server(handler)
    passfile = tmp_path / "pw.txt"
    # Includes trailing space + UTF-8 char + XML special chars
    passfile.write_text("wrong\npass&1<2 ü \nafter_match\n", encoding="utf-8")
    out = tmp_path / "xmlrpc_out.txt"

    scanner = XmlRpcScanner(
        url=f"{srv.base_url}/legacy",
        userfile="testuser",
        passfile=str(passfile),
        threads=1,
        stop_on_first=True,
        output=str(out),
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    res = scanner.run()
    assert len(res) == 1
    assert res[0]["username"] == "testuser"
    assert res[0]["password"] == "pass&1<2 ü "
    assert any("&amp;" in b and "&lt;" in b and "<string>" in b for b in received_bodies)
    assert out.read_text(encoding="utf-8").rstrip("\r\n") == "testuser:pass&1<2 ü "


def test_xmlrpc_mode_diagnostics_for_blocked_or_html_pages(make_server, capsys):
    def handler(method, path, headers, body):
        if path == "/blocked/xmlrpc.php":
            return (403, {}, b"Forbidden by WAF")
        if path == "/html200/xmlrpc.php":
            return (200, {"Content-Type": "text/html"}, b"<html><body>Challenge page</body></html>")
        return (404, {}, b"")

    srv = make_server(handler)

    s_blocked = XmlRpcScanner(
        url=f"{srv.base_url}/blocked",
        userfile="admin",
        passfile="pw",
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    assert s_blocked.run() == []
    out_b = capsys.readouterr().out
    assert "Non-200 responses received (HTTP 403: 1)" in out_b

    # Non-XML 200 HTML page must NOT trigger false positive valid credentials
    s_html = XmlRpcScanner(
        url=f"{srv.base_url}/html200",
        userfile="admin",
        passfile="pw",
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    assert s_html.run() == []


def test_dir_param_mine_robots_sitemap_and_wayback(make_server, tmp_path):
    routes = {
        "/": (200, {}, b'<html><a href="/robots.txt">robots</a><a href="/sitemap.xml">sitemap</a><a href="/search">search</a></html>'),
        "/robots.txt": (200, {"Content-Type": "text/plain"}, b"User-agent: *\nDisallow: /hidden-portal/panel.html\n"),
        "/hidden-portal/panel.html": (200, {}, b"portal"),
        "/sitemap.xml": (200, {"Content-Type": "application/xml"}, b"<urlset><url><loc>/api/v2/health</loc></url></urlset>"),
        "/api/v2/health": (200, {"Content-Type": "application/json"}, b'{"ok":true}'),
        "/search": (200, {}, b"baseline-search"),
    }

    def handler(method, path, headers, body):
        base_p = path.split("?", 1)[0]
        if base_p == "/search" and "debug=" in path:
            return (200, {}, b"DEBUG_REFLECTED_" + b"Z" * 200)
        return routes.get(base_p, (404, {}, b""))

    srv = make_server(handler)
    wl = tmp_path / "w.txt"
    wl.write_text("robots.txt\n", encoding="utf-8")

    # Test robots.txt + sitemap.xml + param_mine
    s1 = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        param_mine=True,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    res1 = s1.checkAndRun()
    found_urls = {r.url for r in res1}
    assert any(u.endswith("/hidden-portal/panel.html") for u in found_urls)
    assert any(u.endswith("/api/v2/health") for u in found_urls)
    assert any("PARAM" in r.note and "debug" in r.note for r in res1)

    # Test mocked Wayback CDX API
    wb_out = tmp_path / "wayback.txt"
    fake_cdx = [
        ["original", "statuscode", "timestamp", "length"],
        [f"{srv.base_url}/backup.sql", "200", "20240101", "100"],
        [f"{srv.base_url}/plain.html", "200", "20240101", "100"],
    ]

    with patch("requests.Session.get") as mock_get:
        mock_get.side_effect = [
            SimpleNamespace(url=srv.base_url + "/", status_code=200, content=b"ok", text="ok", headers={}),
            SimpleNamespace(url=srv.base_url + "/", status_code=200, content=b"ok", text="ok", headers={}),
            SimpleNamespace(url=srv.base_url + "/", status_code=200, content=b"ok", text="ok", headers={}),
            SimpleNamespace(url=srv.base_url + "/", status_code=200, content=b"ok", text="ok", headers={}),
            SimpleNamespace(status_code=200, json=lambda: fake_cdx),
        ]
        s_wb = PathPlunderer(
        browser=False,
            url=srv.base_url,
            wordfile=str(wl),
            wayback_only=True,
            wayback_all=True,
            wayback_output=str(wb_out),
            force=True,
            quiet=True,
            no_progress=True,
            no_color=True,
        )
        s_wb.checkAndRun()
    assert wb_out.is_file()
    assert "backup.sql" in wb_out.read_text(encoding="utf-8")


def test_default_status_codes_and_probe_defaults(make_server, tmp_path, capsys):
    routes = {
        "/": (200, {}, b"<html>home</html>"),
        "/c201": (201, {}, b"created"),
        "/c206": (206, {}, b"partial"),
        "/c303": (303, {"Location": "/other"}, b"see-other"),
        "/c308": (308, {"Location": "/perm"}, b"perm"),
        "/c401": (401, {}, b"unauth"),
        "/c403": (403, {}, b"forbidden"),
        "/c418": (418, {}, b"teapot"),
        "/c500": (500, {}, b"err500"),
        "/c502": (502, {}, b"badgw"),
        "/c503": (503, {}, b"unavail"),
        "/c599": (599, {}, b"custom599"),
        "/.htpasswd": (200, {}, b"alice:hash"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("c201\nc206\nc303\nc308\nc401\nc403\nc418\nc500\nc502\nc503\nc599\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=4,
        quiet=False,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    header_out = capsys.readouterr().out
    assert "200-399,401,403,500-599" in header_out
    assert "Probe             ON" in header_out
    assert "Secrets           ON" in header_out

    by_path = {r.url.replace(srv.base_url, ""): r.status for r in results}
    for ep, code in (
        ("/c201", 201),
        ("/c206", 206),
        ("/c303", 303),
        ("/c308", 308),
        ("/c401", 401),
        ("/c403", 403),
        ("/c500", 500),
        ("/c502", 502),
        ("/c503", 503),
        ("/c599", 599),
    ):
        assert by_path.get(ep) == code
    assert "/c418" not in by_path
    assert "/.htpasswd" in by_path

    # Curated KNOWN_PATHS includes key missed files and omits noisy/hanging ones
    for expected in ("/.htpasswd", "/.htaccess", "/.DS_Store", "/.svn/entries", "/appsettings.json", "/application.yml", "/WEB-INF/web.xml", "/v3/api-docs", "/swagger-ui.html", "/.kube/config"):
        assert expected in KNOWN_PATHS
    for removed in ("/__webpack_hmr", "/WebResource.axd", "/_next/static", "/static/", "/license.txt", "/phpMyAdmin", "/.dockerignore", "/phpmyadmin", "/pma", "/manager"):
        assert removed not in KNOWN_PATHS

