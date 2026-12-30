"""Functional end-to-end tests verifying CLI options and flag interactions behave as documented."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

from pathplunderer.cli import _build_dir_parser
from pathplunderer.modes.dir.scanner import PathPlunderer

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = PROJECT_ROOT / "PathPlunderer.py"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(LAUNCHER), *args],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_browser_assets_and_no_browser_last_flag_wins():
    p = _build_dir_parser()
    assert p.parse_args(["-u", "http://127.0.0.1", "--browser-assets", "--no-browser"]).browser is False
    assert p.parse_args(["-u", "http://127.0.0.1", "--no-browser", "--browser-assets"]).browser is True
    assert p.parse_args(["-u", "http://127.0.0.1", "--no-browser"]).browser is False
    assert p.parse_args(["-u", "http://127.0.0.1"]).browser is True


def test_dir_response_filters_formatting_and_request_options(make_server, tmp_path, capsys):
    seen_reqs = []

    def handler(method, path, headers, body):
        seen_reqs.append((method, path, dict(headers), body))
        base_p = path.split("?", 1)[0]
        if base_p == "/":
            return (200, {"Content-Type": "text/html"}, b"home")
        if base_p == "/keep":
            return (200, {"Content-Type": "text/plain"}, b"alpha beta gamma delta")
        if base_p == "/drop_size":
            return (200, {"Content-Type": "text/plain"}, b"1234567890")
        if base_p == "/drop_words":
            return (200, {"Content-Type": "text/plain"}, b"one two three")
        if base_p == "/drop_lines":
            return (200, {"Content-Type": "text/plain"}, b"l1\nl2\nl3\nl4\nl5")
        if base_p == "/drop_status":
            return (201, {"Content-Type": "text/plain"}, b"created")
        if base_p == "/drop_regex":
            return (200, {"Content-Type": "text/plain"}, b"BAD_MARKER_XYZ")
        if base_p == "/drop_sim":
            return (200, {"Content-Type": "text/plain"}, b"SIMILAR_TEMPLATE_" + b"Z" * 100)
        if base_p == "/sim_ref":
            return (200, {"Content-Type": "text/plain"}, b"SIMILAR_TEMPLATE_" + b"Z" * 100)
        if base_p == "/never_hit":
            return (200, {}, b"should be skipped")
        if base_p == "/slashdir/":
            return (200, {}, b"slashed")
        if base_p == "/api/submit" and method == "POST":
            return (200, {"Content-Type": "application/json"}, body or b"{}")
        return (404, {}, b"")

    srv = make_server(handler)
    wl = tmp_path / "w.txt"
    wl.write_text("keep\ndrop_size\ndrop_words\ndrop_lines\ndrop_status\ndrop_regex\ndrop_sim\nnever_hit\n", encoding="utf-8")

    # 1. Filters: -S, -W, -N, -C, -Xr, --filter-similar-to, --dont-scan, -Q, -H, -c, --no-status, --hl, --no-secrets, --no-probe, --no-crawl, --no-browser
    scanner = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl),
        threads=4,
        filter_size=["10"],
        filter_words=["3"],
        filter_lines=["5"],
        filter_status=["201"],
        filter_regex="BAD_MARKER_XYZ",
        filter_similar=f"{srv.base_url}/sim_ref",
        dont_scan=["never_hit"],
        query_params="env=test",
        headers="X-Custom:abc",
        cookies="sid=xyz",
        no_status=True,
        hide_length=True,
        crawl=False,
        probe=False,
        browser=False,
        extract_secrets=False,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    out = capsys.readouterr().out
    found_paths = {urlparse(r.url).path for r in results}
    assert found_paths == {"/keep"}
    assert srv.count_requests("/never_hit") == 0
    assert any("env=test" in p for _, p, _, _ in seen_reqs)
    assert any(h.get("X-Custom") == "abc" and "sid=xyz" in h.get("Cookie", "") for _, _, h, _ in seen_reqs)
    # --no-status and --hl omitted status code/method and l/w/c metrics from printed line
    keep_line = next(ln for ln in out.splitlines() if "/keep" in ln)
    assert "GET" not in keep_line
    assert "200" not in keep_line
    assert "22c" not in keep_line

    # 2. --add-slash
    wl_s = tmp_path / "ws.txt"
    wl_s.write_text("slashdir\n", encoding="utf-8")
    s_slash = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl_s),
        add_slash=True,
        crawl=False,
        probe=False,
        browser=False,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    r_slash = s_slash.checkAndRun()
    assert [urlparse(r.url).path for r in r_slash] == ["/slashdir/"]

    # 3. --data-json with pre-existing Content-Type must NOT duplicate Content-Type header
    wl_j = tmp_path / "wj.txt"
    wl_j.write_text("api/submit\n", encoding="utf-8")
    seen_reqs.clear()
    s_json = PathPlunderer(
        url=srv.base_url,
        wordfile=str(wl_j),
        headers="Content-Type: application/json",
        data_json='{"hello":"world"}',
        crawl=False,
        probe=False,
        browser=False,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    r_json = s_json.checkAndRun()
    assert len(r_json) == 1
    post_hits = [(m, h, b) for m, p, h, b in seen_reqs if p == "/api/submit"]
    assert post_hits and post_hits[0][0] == "POST"
    assert post_hits[0][1].get("Content-Type") == "application/json"
    assert post_hits[0][2] == b'{"hello":"world"}'


def test_cli_cw_quick_and_json_warn_and_ext_file_comments(make_server, tmp_path):
    routes = {
        "/": (200, {}, b"home"),
        "/admin": (200, {}, b"admin"),
        "/notes.txt": (200, {}, b"notes"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))

    # --json without -o emits a clear warning
    wl = tmp_path / "w.txt"
    wl.write_text("admin\n", encoding="utf-8")
    ext_file = tmp_path / "exts.txt"
    ext_file.write_text("# comment\ntxt\n\n", encoding="utf-8")
    r_warn = _run_cli(
        "-m", "dir", "-u", srv.base_url, "-w", str(wl),
        "-X", str(ext_file), "--json",
        "--no-crawl", "--no-probe", "--no-browser", "--no-secrets",
        "-q", "--np", "--nc",
    )
    assert r_warn.returncode == 0
    assert "--json requires -o/--output" in r_warn.stdout
    assert "/admin" in r_warn.stdout

    # --cw quick loads raft-medium wordlists (excludes small.txt) and prints summary in header
    r_quick = _run_cli(
        "-m", "dir", "-u", srv.base_url,
        "--cw", "quick", "--wo", "0",
        "--no-crawl", "--no-probe", "--no-browser", "--no-secrets",
        "--max-crawl-requests", "1",
        "--threads", "20", "--timeout", "3",
        "--dont-scan", "a", "e", "i", "o", "u",  # fast skip so CLI test completes in ~1s while validating full load!
        "--np", "--nc",
    )
    assert r_quick.returncode == 0
    assert "quick (raft-medium-directories.txt, raft-medium-files.txt, raft-medium-words.txt)" in r_quick.stdout
    assert "small.txt" not in r_quick.stdout


def test_resume_checkpoint_prevents_duplicate_results(make_server, tmp_path):
    routes = {
        "/": (200, {}, b"home"),
        "/one": (200, {}, b"one"),
        "/two": (200, {}, b"two"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("one\ntwo\n", encoding="utf-8")
    ckpt = tmp_path / "ckpt.json"

    s1 = PathPlunderer(
        url=srv.base_url, wordfile=str(wl), save_state_file=str(ckpt),
        crawl=False, probe=False, browser=False, quiet=True, no_progress=True, no_color=True,
    )
    r1 = s1.checkAndRun()
    assert len(r1) == 2

    s2 = PathPlunderer(
        url=srv.base_url, wordfile=str(wl), resume_state_file=str(ckpt),
        crawl=False, probe=False, browser=False, quiet=True, no_progress=True, no_color=True,
    )
    r2 = s2.checkAndRun()
    assert len(r2) == 2
    assert len(s2._reported_output_keys) == 2
    # Attempting to re-record /one after resume must be suppressed
    s2._record_and_print_result(r2[0], print_line=False)
    assert len(s2.results) == 2


def test_dir_wordfile_stdin_and_json_export_schema(make_server, tmp_path):
    srv = make_server(lambda m, p, h, b: (200, {"Content-Type": "text/plain"}, b"ok") if p in ("/", "/piped_ep") else (404, {}, b""))
    out_txt = tmp_path / "scan.txt"
    proc = subprocess.run(
        [
            sys.executable, str(LAUNCHER),
            "-m", "dir", "-u", srv.base_url, "-w", "-",
            "-o", str(out_txt), "--json",
            "--no-crawl", "--no-probe", "--no-browser",
            "-q", "--np", "--nc",
        ],
        cwd=str(PROJECT_ROOT),
        input="piped_ep\n",
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    json_file = tmp_path / "scan.json"
    assert json_file.is_file()
    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["meta"]["version"] == "4.4.0"
    assert "secrets_summary" in payload
    assert "browser_discovery" in payload
    assert any(r["url"].endswith("/piped_ep") for r in payload["results"])
