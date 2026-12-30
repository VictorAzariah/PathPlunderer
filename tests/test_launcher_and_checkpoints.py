"""End-to-end subprocess tests for root PathPlunderer.py launcher, legacy imports, and state resume."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from pathplunderer.modes.dir.scanner import PathPlunderer

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = PROJECT_ROOT / "PathPlunderer.py"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(LAUNCHER), *args],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_launcher_version_and_all_help_screens():
    r_ver = _run_cli("--version")
    assert r_ver.returncode == 0
    assert "PathPlunderer v4.4.0" in r_ver.stdout

    r_root = _run_cli("--help")
    assert r_root.returncode == 0
    assert "v4.4.0" in r_root.stdout
    assert "--crawl-path" in r_root.stdout
    assert "--probe-path" in r_root.stdout

    for mode in ("dir", "subdomain", "vhost", "fuzz", "cloud", "xmlrpc"):
        r_mode = _run_cli("-m", mode, "--help")
        assert r_mode.returncode == 0
        assert "v4.4.0" in r_mode.stdout


def test_all_mode_help_menus_have_uniform_column_alignment():
    import re
    ansi = re.compile(r"\x1b\[[0-9;]*m")

    for mode in ("dir", "subdomain", "vhost", "fuzz", "cloud", "xmlrpc"):
        r = _run_cli("-m", mode, "--help")
        assert r.returncode == 0
        plain = ansi.sub("", r.stdout)
        lines = plain.splitlines()

        # Find option section lines (starting after 'Target:' / first section)
        opt_desc_cols = set()
        in_sections = False
        for line in lines:
            if line.strip().endswith(":") and not line.strip().startswith(("Usage:", "Short:", "Crawl:", "Probe:", "Both:", "Context:", "e.g.")):
                in_sections = True
                continue
            if not in_sections or not line.strip():
                continue
            if line.startswith("    -"):
                # Option line with 2+ spaces separating flag and description
                m = re.match(r"^(    .+?)\s{2,}(\S.*)$", line)
                assert m is not None, f"Missing description alignment on {mode} line: {line!r}"
                opt_desc_cols.add(len(m.group(1)) + (len(line) - len(m.group(1)) - len(m.group(2))))
            elif line.startswith("      "):
                # Continuation line of wrapped description
                leading = len(line) - len(line.lstrip(" "))
                opt_desc_cols.add(leading)

        assert len(opt_desc_cols) == 1, f"Misaligned help columns in mode {mode}: {opt_desc_cols}"


def test_launcher_backward_compatible_imports():
    import PathPlunderer as legacy_mod

    assert legacy_mod.VERSION == "4.4.0"
    assert hasattr(legacy_mod, "PathPlunderer")
    assert hasattr(legacy_mod, "SubdomainScanner")
    assert hasattr(legacy_mod, "VhostScanner")
    assert hasattr(legacy_mod, "FuzzScanner")
    assert hasattr(legacy_mod, "CloudScanner")
    assert hasattr(legacy_mod, "XmlRpcScanner")
    assert hasattr(legacy_mod, "ScanResult")
    assert hasattr(legacy_mod, "extract_links")
    assert hasattr(legacy_mod, "extract_secrets")
    assert hasattr(legacy_mod, "generate_bypass_paths")
    assert hasattr(legacy_mod, "lister")


def test_launcher_subprocess_dir_and_fuzz_against_local_server(make_server, tmp_path):
    routes = {
        "/app/": (200, {}, b'<html><a href="hello.html">hello</a><script src="app.js"></script></html>'),
        "/app/hello.html": (200, {}, b"<html>hi</html>"),
        "/secure/hello.html": (200, {}, b"<html>secure hi</html>"),
        "/app/app.js": (200, {"Content-Type": "application/javascript"}, b"var x=1;"),
        "/admin/app.js": (200, {"Content-Type": "application/javascript"}, b"var y=2;"),
        "/api/ping": (200, {}, b"pong"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "wl.txt"
    wl.write_text("ping\n", encoding="utf-8")

    out_jsonl = tmp_path / "cli_out.jsonl"
    res_dir = _run_cli(
        "-m", "dir",
        "-u", f"{srv.base_url}/app/",
        "-w", str(wl),
        "--crawl-path", "/secure",
        "--probe-path", "/admin",
        "--jsonl", str(out_jsonl),
        "-q", "--np", "--nc",
    )
    assert res_dir.returncode == 0
    txt = out_jsonl.read_text(encoding="utf-8")
    assert "/app/hello.html" in txt
    assert "/secure/hello.html" in txt
    assert "/admin/app.js" in txt

    res_fuzz = _run_cli(
        "-m", "fuzz",
        "-u", f"{srv.base_url}/api/FUZZ",
        "-w", str(wl),
        "-q", "--np", "--nc",
    )
    assert res_fuzz.returncode == 0
    assert "/api/ping" in res_fuzz.stdout


def test_save_and_resume_checkpoint(make_server, tmp_path):
    routes = {
        "/": (200, {}, b"<html>home</html>"),
        "/one": (200, {}, b"one"),
        "/two": (200, {}, b"two"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "wl.txt"
    wl.write_text("one\ntwo\n", encoding="utf-8")
    state_file = tmp_path / "ckpt.json"

    s1 = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        save_state_file=str(state_file),
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    r1 = s1.checkAndRun()
    assert len(r1) == 2
    assert state_file.is_file()
    reqs_after_first = srv.count_requests("/one")
    assert reqs_after_first == 1

    # Resuming with same checkpoint should not re-request already completed endpoints
    s2 = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        resume_state_file=str(state_file),
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    r2 = s2.checkAndRun()
    assert srv.count_requests("/one") == 1
    assert len(r2) == 2
