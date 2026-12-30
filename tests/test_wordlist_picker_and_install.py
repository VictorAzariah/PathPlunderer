"""Tests for cross-platform installed Wordlists resolution and loxs-inspired CLI wordlist picker."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from pathplunderer import config as config_mod
from pathplunderer.cli import main as cli_main
from pathplunderer.modes.dir.scanner import PathPlunderer
from pathplunderer.wordlist_picker import (
    _iter_matching_suggestions,
    build_wordlist_suggestions,
    choose_wordlist_interactive,
    create_wordlist_completer,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_find_wordlists_and_resolve_from_unrelated_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    # Resolves bare bundled filename, Wordlists/ prefix, Windows slashes, and case-insensitive match
    assert config_mod.resolve_default_wordlist().is_file()
    assert config_mod.resolve_wordlist_path("common.txt").name == "common.txt"
    assert config_mod.resolve_wordlist_path("COMMON.TXT").name.lower() == "common.txt"
    assert config_mod.resolve_wordlist_path("Wordlists/big.txt").name == "big.txt"
    assert config_mod.resolve_wordlist_path(r"wordlists\small.txt").name == "small.txt"

    # Simulated pip/site-packages layout: Wordlists/ lives inside pkg_dir alongside config.py
    fake_pkg = tmp_path / "site-packages" / "pathplunderer"
    fake_wl = fake_pkg / "Wordlists"
    fake_wl.mkdir(parents=True)
    (fake_wl / "common.txt").write_text("admin\n", encoding="utf-8")

    fake_cfg_file = fake_pkg / "config.py"
    fake_cfg_file.write_text("# stub\n", encoding="utf-8")

    monkeypatch.setattr(config_mod, "__file__", str(fake_cfg_file))
    found = config_mod.find_wordlists_dir()
    assert found == fake_wl
    assert config_mod.resolve_default_wordlist() == fake_wl / "common.txt"


def test_find_wordlists_checks_sysconfig_and_posix_local_share(tmp_path, monkeypatch):
    empty_pkg = tmp_path / "site" / "pathplunderer"
    empty_pkg.mkdir(parents=True)
    monkeypatch.setattr(config_mod, "__file__", str(empty_pkg / "config.py"))

    # Simulate Linux /usr/local data scheme where sys.prefix is /usr
    data_root = tmp_path / "usr_local"
    share_wl = data_root / "share" / "pathplunderer" / "Wordlists"
    share_wl.mkdir(parents=True)
    (share_wl / "common.txt").write_text("login\n", encoding="utf-8")

    monkeypatch.setattr(config_mod.sysconfig, "get_path", lambda name, scheme=None: str(data_root) if name == "data" else None)
    monkeypatch.setattr(config_mod.sysconfig, "get_scheme_names", lambda: ("posix_local",))
    monkeypatch.setattr(config_mod.sys, "prefix", str(tmp_path / "usr"))
    monkeypatch.chdir(tmp_path)

    assert config_mod.find_wordlists_dir() == share_wl
    assert config_mod.resolve_default_wordlist() == share_wl / "common.txt"


def test_dir_default_common_works_from_empty_cwd_in_non_tty(make_server, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    srv = make_server(lambda m, p, h, b: (200, {}, b"ok") if p in ("/", "/admin") else (404, {}, b""))

    # Even when stdin is non-TTY (e.g. Git Bash / subprocess), omitted -w uses common.txt
    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=None,
        threads=4,
        quiet=True,
        no_progress=True,
        no_color=True,
    )
    assert len(scanner.wordlist) > 100
    res = scanner.checkAndRun()
    assert any(r.url.endswith("/admin") for r in res)


def test_wordlist_picker_interactive_flows(tmp_path, capsys):
    # 1. Default Enter selects top recommended list per mode
    for mode, expected_name in [
        ("dir", "common.txt"),
        ("subdomain", "subdomains-top1million-5000.txt"),
        ("vhost", "vhosts.txt"),
        ("fuzz", "api-endpoints.txt"),
    ]:
        picked = choose_wordlist_interactive(
            mode,
            no_color=True,
            input_fn=lambda _p="": "",
        )
        assert picked is not None and Path(picked).name == expected_name

    # 2. Keyword filter '/raft' + numeric pick
    inputs_filter = iter(["/raft", "1"])
    picked_raft = choose_wordlist_interactive(
        "dir",
        no_color=True,
        input_fn=lambda _p="": next(inputs_filter),
    )
    assert picked_raft is not None and "raft" in Path(picked_raft).name.lower()

    # 3. 'a' expands all lists; 'p' validates custom file path with retry on nonexistent path
    custom = tmp_path / "my_custom.txt"
    custom.write_text("secret_ep\n", encoding="utf-8")
    inputs_custom = iter(["a", "p", str(tmp_path / "missing.txt"), str(custom)])
    picked_custom = choose_wordlist_interactive(
        "dir",
        no_color=True,
        input_fn=lambda _p="": next(inputs_custom),
    )
    assert picked_custom == str(custom)

    # 4. Direct bare filename entered at prompt resolves bundled list
    picked_direct = choose_wordlist_interactive(
        "dir",
        no_color=True,
        input_fn=lambda _p="": "big.txt",
    )
    assert picked_direct is not None and Path(picked_direct).name == "big.txt"

    # 5. 'q' cancels cleanly
    assert choose_wordlist_interactive("dir", no_color=True, input_fn=lambda _p="": "q") is None
    capsys.readouterr()


def test_cli_wordlists_and_choose_flag(make_server, tmp_path, monkeypatch, capsys):
    srv = make_server(lambda m, p, h, b: (200, {}, b"hit") if p in ("/", "/loxs_hit") else (404, {}, b""))
    custom = tmp_path / "chosen.txt"
    custom.write_text("loxs_hit\n", encoding="utf-8")

    # --wordlists lists all bundled wordlists from any cwd
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc:
        cli_main(["--wordlists", "--nc"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "common.txt" in out and "Bundled" in out or "BUNDLED WORDLISTS" in out

    # -m dir -u ... -w ? opens selector, chooses custom file, and runs scan
    answers = iter(["p", str(custom)])
    monkeypatch.setattr("builtins.input", lambda _p="": next(answers))
    out_jsonl = tmp_path / "picked.jsonl"
    cli_main(["-m", "dir", "-u", srv.base_url, "-w", "?", "--jsonl", str(out_jsonl), "-q", "--np", "--nc"])
    assert "/loxs_hit" in out_jsonl.read_text(encoding="utf-8")


def test_pip_install_runs_from_unrelated_directory_without_w(make_server, tmp_path):
    venv_dir = tmp_path / "venv"
    res_venv = subprocess.run(
        [sys.executable, "-m", "venv", "--system-site-packages", str(venv_dir)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if res_venv.returncode != 0:
        pytest.skip(f"venv unavailable in environment: {res_venv.stderr}")

    scripts_dir = venv_dir / ("Scripts" if sys.platform.startswith("win") else "bin")
    venv_python = scripts_dir / ("python.exe" if sys.platform.startswith("win") else "python")
    pp_bin = scripts_dir / ("pathplunderer.exe" if sys.platform.startswith("win") else "pathplunderer")

    # Install current repo (non-editable wheel) cleanly into temp venv
    res_pip = subprocess.run(
        [
            str(venv_python),
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--ignore-installed",
            str(PROJECT_ROOT),
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if res_pip.returncode != 0:
        pytest.skip(f"pip install skipped ({res_pip.stderr.strip()[:200]})")

    work_dir = tmp_path / "random_cwd"
    work_dir.mkdir()

    # Check bundled wordlists inside installed package
    wl_check = subprocess.run(
        [str(pp_bin), "--wordlists", "--nc"],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert wl_check.returncode == 0
    assert "common.txt" in wl_check.stdout

    # Run dir scan from random_cwd WITHOUT -w (default common.txt must work!) and with bare -w small.txt
    srv = make_server(lambda m, p, h, b: (200, {}, b"ok") if p in ("/", "/admin", "/Admin") else (404, {}, b""))
    out_default = tmp_path / "inst_default.jsonl"
    run_default = subprocess.run(
        [str(pp_bin), "-m", "dir", "-u", srv.base_url, "--jsonl", str(out_default), "-t", "8", "-q", "--np", "--nc"],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert run_default.returncode == 0, run_default.stderr + run_default.stdout
    assert "not found" not in (run_default.stdout + run_default.stderr).lower()
    assert "/admin" in out_default.read_text(encoding="utf-8")

    out_small = tmp_path / "inst_small.jsonl"
    run_small = subprocess.run(
        [str(pp_bin), "-m", "dir", "-u", srv.base_url, "-w", "small.txt", "--jsonl", str(out_small), "-t", "8", "-q", "--np", "--nc"],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert run_small.returncode == 0, run_small.stderr + run_small.stdout
    assert "/Admin" in out_small.read_text(encoding="utf-8")


def test_tab_suggestions_yield_all_bundled_wordlists_and_paths():
    suggestions = build_wordlist_suggestions("dir")
    assert len(suggestions) >= 70
    # Mode-recommended lists appear first on Tab (small.txt removed, raft-medium included)
    assert suggestions[0][0] == "common.txt"
    assert "recommended" in suggestions[0][1]
    dir_rec_names = [name for name, meta in suggestions if meta.startswith("recommended · ")]
    assert "small.txt" not in dir_rec_names
    assert "raft-medium-directories.txt" in dir_rec_names
    assert "raft-medium-files.txt" in dir_rec_names
    assert "raft-medium-words.txt" in dir_rec_names

    # Empty Tab gives ALL bundled wordlists; menu shortcut digits don't pop up unsolicited while typing
    tab_all = _iter_matching_suggestions("", suggestions, explicit_tab=True, suppress_shortcuts=True)
    assert len(tab_all) == len(suggestions)
    assert _iter_matching_suggestions("1", suggestions, explicit_tab=False, suppress_shortcuts=True) == []

    # Typing hyphenated prefix 'raft-' matches raft lists cleanly
    raft_hits = _iter_matching_suggestions("raft-", suggestions, explicit_tab=True, suppress_shortcuts=True)
    assert any(name == "raft-large-words.txt" for name, _ in raft_hits)

    # If prompt_toolkit is available, verify Completer yields all lists on Document("") Tab and preserves '-' prefixes
    try:
        from prompt_toolkit.completion import CompleteEvent
        from prompt_toolkit.document import Document
    except ImportError:
        return

    completer = create_wordlist_completer(suggestions, suppress_shortcuts=True)
    comps = list(completer.get_completions(Document(""), CompleteEvent(completion_requested=True)))
    comp_names = [c.text for c in comps]
    assert "common.txt" in comp_names
    assert "raft-large-words.txt" in comp_names
    assert "subdomains-top1million-5000.txt" in comp_names

    # Hyphenated typing preserves full replacement start_position
    raft_comps = list(completer.get_completions(Document("raft-"), CompleteEvent(completion_requested=True)))
    assert any(c.text == "raft-large-words.txt" and c.start_position == -5 for c in raft_comps)
