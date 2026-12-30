"""Reliability, edge-case, missing optional dependencies, and self-update safety tests."""

from __future__ import annotations

import builtins
import io
import shutil
import sys
import zipfile
from pathlib import Path
from unittest.mock import patch

from pathplunderer import version as version_mod
from pathplunderer.core.deduplication import DeduplicationRegistry
from pathplunderer.core.url_utils import resolve_url
from pathplunderer.modes.dir.endpoint_discovery import extract_link_references
from pathplunderer.modes.dir.scanner import PathPlunderer


def test_duplicate_heavy_wordlist_and_large_links(make_server, tmp_path):
    many_links = "\n".join(f'<a href="/item/{i}">item {i}</a>' for i in range(60))

    def handler(method, path, headers, body):
        if path == "/":
            return (200, {}, f"<html>{many_links}</html>".encode())
        if path.startswith("/item/"):
            return (200, {}, b"ok")
        if path == "/dup":
            return (200, {}, b"dup-ok")
        return (404, {}, b"")

    srv = make_server(handler)
    wl = tmp_path / "dups.txt"
    wl.write_text("\n".join(["dup"] * 25), encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=4,
        probe=False,
        max_crawl_pages=15,
        max_crawl_requests=20,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    # /dup requested only once despite 25 duplicate lines
    assert srv.count_requests("/dup") == 1
    # Crawl bounded by safety limits
    item_reqs = sum(1 for p in srv.request_paths() if p.startswith("/item/"))
    assert item_reqs <= 20
    assert any(r.url.endswith("/dup") for r in results)


def test_malformed_html_empty_responses_500_and_resp_limit(make_server, tmp_path):
    malformed = b'<html><a href="valid_page">ok<a href="broken\nbad">x<img src="pic.png"><script src="/good.js">'
    huge_payload = b"A" * 50_000

    routes = {
        "/": (200, {}, malformed),
        "/valid_page": (200, {}, b""),  # empty response
        "/good.js": (200, {"Content-Type": "application/javascript"}, huge_payload),
        "/err500": (500, {}, b"server error"),
    }
    srv = make_server(lambda m, p, h, b: routes.get(p, (404, {}, b"")))
    wl = tmp_path / "w.txt"
    wl.write_text("err500\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        response_size_limit=1024,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    results = scanner.checkAndRun()
    js_hits = [r for r in results if r.url.endswith("/good.js")]
    assert len(js_hits) == 1
    assert js_hits[0].size <= 1024
    assert any(r.url.endswith("/valid_page") for r in results)


def test_interrupted_scan_stops_cleanly(make_server, tmp_path):
    srv = make_server(lambda m, p, h, b: (200, {}, b"ok"))
    wl = tmp_path / "w.txt"
    wl.write_text("a\nb\nc\nd\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        force=True,
        threads=1,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    scanner._stop.set()
    res = scanner.checkAndRun()
    assert res == []


def test_missing_optional_dependencies_graceful(monkeypatch):
    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name.startswith(("colorama", "tqdm", "dns")):
            raise ImportError(f"Simulated missing {name}")
        return real_import(name, globals, locals, fromlist, level)

    # Clear cached imports in a clean test check
    import importlib
    import pathplunderer.output as out_mod
    import pathplunderer.modes.subdomain as sub_mod

    monkeypatch.setattr(builtins, "__import__", fake_import)
    importlib.reload(out_mod)
    importlib.reload(sub_mod)
    try:
        assert out_mod.HAS_COLORAMA is False
        assert out_mod.HAS_TQDM is False
        assert sub_mod.HAS_DNSPY is False
        assert "PathPlunderer" in out_mod.pretty_banner(no_color=True)
    finally:
        monkeypatch.undo()
        importlib.reload(out_mod)
        importlib.reload(sub_mod)


def test_self_update_refuses_legacy_single_file_and_applies_modular_zip(tmp_path):
    install_dir = tmp_path / "install"
    pkg_dir = install_dir / "pathplunderer"
    pkg_dir.mkdir(parents=True)
    launcher = install_dir / "PathPlunderer.py"
    launcher.write_text("LAUNCHER_ORIGINAL\n", encoding="utf-8")
    (pkg_dir / "__init__.py").write_text("VERSION = '4.4.0'\n", encoding="utf-8")
    (pkg_dir / "version.py").write_text('VERSION = "4.4.0"\n', encoding="utf-8")

    # 1. Legacy single-file payload must be refused without touching disk files
    class _FakeResp:
        def __init__(self, status: int, body: bytes):
            self.status = status
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    def fake_urlopen_legacy(url, timeout=15):
        if "version.py" in url:
            return _FakeResp(200, b'VERSION = "4.5.0"\n')
        return _FakeResp(200, b'#!/usr/bin/env python3\n# PathPlunderer legacy\nVERSION = "4.5.0"\n')

    with patch("urllib.request.urlopen", side_effect=fake_urlopen_legacy):
        ok = version_mod._do_self_update(install_root=install_dir)
    assert ok is False
    assert launcher.read_text(encoding="utf-8") == "LAUNCHER_ORIGINAL\n"
    assert (pkg_dir / "version.py").is_file()

    # 2. Valid modular zip archive updates cleanly (including setup.py & Wordlists)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("PathPlunderer-main/PathPlunderer.py", "LAUNCHER_NEW\n")
        zf.writestr("PathPlunderer-main/setup.py", "# setup 4.5\n")
        zf.writestr("PathPlunderer-main/Wordlists/common.txt", "admin\n")
        zf.writestr("PathPlunderer-main/pathplunderer/__init__.py", "__version__ = '4.5.0'\n")
        zf.writestr("PathPlunderer-main/pathplunderer/version.py", 'VERSION = "4.5.0"\n')
    zip_bytes = buf.getvalue()

    def fake_urlopen_zip(url, timeout=15):
        if "version.py" in url:
            return _FakeResp(200, b'VERSION = "4.5.0"\n')
        return _FakeResp(200, zip_bytes)

    with patch("urllib.request.urlopen", side_effect=fake_urlopen_zip):
        ok2 = version_mod._do_self_update(install_root=install_dir)
    assert ok2 is True
    assert launcher.read_text(encoding="utf-8") == "LAUNCHER_NEW\n"
    assert (install_dir / "setup.py").read_text(encoding="utf-8") == "# setup 4.5\n"
    assert (install_dir / "Wordlists" / "common.txt").read_text(encoding="utf-8") == "admin\n"
    assert 'VERSION = "4.5.0"' in (pkg_dir / "version.py").read_text(encoding="utf-8")

    # 3. Fast version pre-check skips archive download when already up-to-date
    archive_called = False

    def fake_urlopen_uptodate(url, timeout=15):
        nonlocal archive_called
        if "version.py" in url:
            return _FakeResp(200, b'VERSION = "4.4.0"\n')
        archive_called = True
        return _FakeResp(200, b"")

    with patch("urllib.request.urlopen", side_effect=fake_urlopen_uptodate):
        assert version_mod._do_self_update(install_root=install_dir) is True
    assert archive_called is False


def test_self_update_git_and_pip_install_paths(tmp_path):
    # Dirty git repo refuses to clobber uncommitted changes
    repo_dir = tmp_path / "git_repo"
    (repo_dir / ".git").mkdir(parents=True)
    with patch("shutil.which", return_value="git"), patch(
        "subprocess.run",
        return_value=type("P", (), {"returncode": 0, "stdout": " M pathplunderer/cli.py\n", "stderr": ""})(),
    ):
        assert version_mod._try_git_update(repo_dir) is False

    # Clean git repo updates via git pull --ff-only
    with patch("shutil.which", return_value="git"), patch(
        "subprocess.run",
        side_effect=[
            type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
            type("P", (), {"returncode": 0, "stdout": "Updating abc..def\n", "stderr": ""})(),
        ],
    ):
        assert version_mod._try_git_update(repo_dir) is True

    # Pip-installed package detection & upgrade call
    fake_site_pkg = tmp_path / "venv" / "Lib" / "site-packages" / "pathplunderer"
    fake_site_pkg.mkdir(parents=True)
    assert version_mod._is_pip_installed(fake_site_pkg) is True

    src_root = tmp_path / "extracted_pkg"
    src_root.mkdir()
    (src_root / "setup.py").write_text("from setuptools import setup\n", encoding="utf-8")
    with patch.object(sys, "platform", "win32"), patch(
        "subprocess.run",
        return_value=type("P", (), {"returncode": 0, "stdout": "Successfully installed", "stderr": ""})(),
    ) as mock_run:
        assert version_mod._update_pip_installation(src_root, "4.4") is True
        assert mock_run.called
        assert "--break-system-packages" not in mock_run.call_args[0][0]

    # On Linux (PEP 668), --break-system-packages is passed automatically
    with patch.object(sys, "platform", "linux"), patch(
        "subprocess.run",
        return_value=type("P", (), {"returncode": 0, "stdout": "Successfully installed", "stderr": ""})(),
    ) as mock_run_linux:
        assert version_mod._update_pip_installation(src_root, "4.4") is True
        linux_cmd = mock_run_linux.call_args[0][0]
        assert "--break-system-packages" in linux_cmd

    # On older Linux pip (<23.0.1) that rejects --break-system-packages, retry drops it cleanly
    with patch.object(sys, "platform", "linux"), patch(
        "subprocess.run",
        side_effect=[
            type("P", (), {"returncode": 2, "stdout": "", "stderr": "ERROR: no such option: --break-system-packages"})(),
            type("P", (), {"returncode": 0, "stdout": "Successfully installed", "stderr": ""})(),
        ],
    ) as mock_run_old_pip:
        assert version_mod._update_pip_installation(src_root, "4.4") is True
        assert mock_run_old_pip.call_count == 2
        assert "--break-system-packages" in mock_run_old_pip.call_args_list[0][0][0]
        assert "--break-system-packages" not in mock_run_old_pip.call_args_list[1][0][0]

    # On Linux permission error, retry preserves --break-system-packages and adds --user
    with patch.object(sys, "platform", "linux"), patch(
        "subprocess.run",
        side_effect=[
            type("P", (), {"returncode": 1, "stdout": "", "stderr": "ERROR: Permission denied"})(),
            type("P", (), {"returncode": 0, "stdout": "Successfully installed", "stderr": ""})(),
        ],
    ) as mock_run_perm:
        assert version_mod._update_pip_installation(src_root, "4.4") is True
        retry_cmd = mock_run_perm.call_args_list[1][0][0]
        assert "--break-system-packages" in retry_cmd
        assert "--user" in retry_cmd
