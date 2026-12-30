"""Tests for interactive Ctrl+C (SIGINT) skip-directory, continue, and full-stop controls."""

from __future__ import annotations

import json
import signal
import threading
import time
from types import SimpleNamespace

import pytest

from pathplunderer.core.http_client import HttpClient
from pathplunderer.core.rate_limiter import RateLimiter
from pathplunderer.modes.dir.interrupt import InterruptController
from pathplunderer.modes.dir.scanner import PathPlunderer


def test_ctrl_c_skip_dir_moves_to_next_directory(make_server, tmp_path):
    routes = {
        "/": (200, {}, b'<html><a href="/slow/">slow</a><a href="/fast/">fast</a></html>'),
        "/slow/": (200, {}, b"<html>slow root</html>"),
        "/slow/w1": (200, {}, b"slow-w1"),
        "/slow/tail_check": (200, {}, b"should-not-hit"),
        "/fast/": (200, {}, b"<html>fast root</html>"),
        "/fast/tail_check": (200, {}, b"fast-tail-hit"),
    }
    triggered = False
    scanner_ref: list[PathPlunderer] = []

    def handler(method, path, headers, body):
        nonlocal triggered
        if path == "/slow/w1" and not triggered and scanner_ref:
            triggered = True
            scanner_ref[0]._interrupt.trigger_interrupt()
        return routes.get(path, (404, {}, b""))

    srv = make_server(handler)
    wl = tmp_path / "wl.txt"
    wl.write_text("w1\nw2\nw3\ntail_check\n", encoding="utf-8")

    prompts: list[tuple[str, str, int]] = []

    def fake_prompt(kind: str, label: str, remaining: int) -> str:
        prompts.append((kind, label, remaining))
        return "s"

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=1,
        quiet=True,
        no_progress=True,
        no_color=True,
        interrupt_prompt=fake_prompt,
    )
    scanner_ref.append(scanner)
    results = scanner.checkAndRun()

    assert triggered is True
    assert len(prompts) == 1
    assert prompts[0][0] == "dir"
    assert prompts[0][1].endswith("/slow/")
    assert prompts[0][2] >= 1

    assert not scanner._stop.is_set()
    assert srv.count_requests("/slow/tail_check") == 0
    assert srv.count_requests("/fast/tail_check") == 1
    assert any(r.url.endswith("/fast/tail_check") for r in results)


def test_ctrl_c_stop_completely_aborts_and_saves_checkpoint(make_server, tmp_path):
    routes = {
        "/": (200, {}, b'<html><a href="/slow/">slow</a><a href="/fast/">fast</a></html>'),
        "/slow/": (200, {}, b"<html>slow</html>"),
        "/slow/w1": (200, {}, b"slow-w1"),
        "/slow/tail_check": (200, {}, b"never"),
        "/fast/": (200, {}, b"<html>fast</html>"),
        "/fast/tail_check": (200, {}, b"never-fast"),
    }
    triggered = False
    scanner_ref: list[PathPlunderer] = []

    def handler(method, path, headers, body):
        nonlocal triggered
        if path == "/slow/w1" and not triggered and scanner_ref:
            triggered = True
            scanner_ref[0]._interrupt.trigger_interrupt()
        return routes.get(path, (404, {}, b""))

    srv = make_server(handler)
    wl = tmp_path / "wl.txt"
    wl.write_text("w1\nw2\ntail_check\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    jsonl_file = tmp_path / "out.jsonl"

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=1,
        quiet=True,
        no_progress=True,
        no_color=True,
        save_state_file=str(state_file),
        output_jsonl=str(jsonl_file),
        interrupt_prompt=lambda kind, label, rem: "q",
    )
    scanner_ref.append(scanner)
    scanner.checkAndRun()

    assert scanner._stop.is_set()
    assert srv.count_requests("/slow/tail_check") == 0
    assert srv.count_requests("/fast/tail_check") == 0
    assert state_file.is_file()
    assert jsonl_file.is_file()
    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert any("/fast/" in q["url"] for q in state["recursion"]["queue"])


def test_ctrl_c_continue_resumes_all_words_and_dirs(make_server, tmp_path):
    routes = {
        "/": (200, {}, b'<html><a href="/alpha/">alpha</a><a href="/beta/">beta</a></html>'),
        "/alpha/": (200, {}, b"alpha"),
        "/alpha/w1": (200, {}, b"a1"),
        "/alpha/tail_check": (200, {}, b"a-tail"),
        "/beta/": (200, {}, b"beta"),
        "/beta/tail_check": (200, {}, b"b-tail"),
    }
    triggered = False
    scanner_ref: list[PathPlunderer] = []

    def handler(method, path, headers, body):
        nonlocal triggered
        if path == "/alpha/w1" and not triggered and scanner_ref:
            triggered = True
            scanner_ref[0]._interrupt.trigger_interrupt()
        return routes.get(path, (404, {}, b""))

    srv = make_server(handler)
    wl = tmp_path / "wl.txt"
    wl.write_text("w1\nw2\ntail_check\n", encoding="utf-8")

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=2,
        quiet=True,
        no_progress=True,
        no_color=True,
        interrupt_prompt=lambda kind, label, rem: "c",
    )
    scanner_ref.append(scanner)
    results = scanner.checkAndRun()

    assert not scanner._stop.is_set()
    assert srv.count_requests("/alpha/tail_check") == 1
    assert srv.count_requests("/beta/tail_check") == 1
    assert any(r.url.endswith("/alpha/tail_check") for r in results)
    assert any(r.url.endswith("/beta/tail_check") for r in results)


def test_ctrl_c_skip_dir_during_crawl_phase(make_server, tmp_path):
    # Case 1: Root finds /dirA/ (with empty HTML) and /dirB/ via wordlist;
    # /dirA/entry is discovered during /dirA/'s dirbust and links to /dirA/p1.html (crawl-only),
    # which links to /dirA/deep_skip.html. Triggering Ctrl+C on /dirA/p1.html skips /dirA/ crawl.
    routes_a = {
        "/": (200, {}, b"<html>root</html>"),
        "/dirA": (301, {"Location": "/dirA/"}, b""),
        "/dirA/": (200, {}, b"<html>dirA empty index</html>"),
        "/dirA/entry": (200, {}, b'<html><a href="/dirA/p1.html">p1</a></html>'),
        "/dirA/p1.html": (200, {}, b'<html><a href="/dirA/deep_skip.html">deep</a></html>'),
        "/dirA/deep_skip.html": (200, {}, b"never-crawl"),
        "/dirB": (301, {"Location": "/dirB/"}, b""),
        "/dirB/": (200, {}, b'<html><a href="/dirB/keep.html">keep</a></html>'),
        "/dirB/keep.html": (200, {}, b"kept"),
    }
    triggered = False
    scanner_ref: list[PathPlunderer] = []

    def handler(method, path, headers, body):
        nonlocal triggered
        if path == "/dirA/p1.html" and not triggered and scanner_ref:
            if scanner_ref[0]._interrupt._scope_label.endswith("/dirA/"):
                triggered = True
                scanner_ref[0]._interrupt.trigger_interrupt()
        return routes_a.get(path, (404, {}, b""))

    srv = make_server(handler)
    wl = tmp_path / "wl.txt"
    wl.write_text("dirA\ndirB\nentry\n", encoding="utf-8")

    seen_prompts: list[tuple[str, str]] = []

    def fake_prompt(kind: str, label: str, rem: int) -> str:
        seen_prompts.append((kind, label))
        return "s"

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=1,
        quiet=True,
        no_progress=True,
        no_color=True,
        interrupt_prompt=fake_prompt,
    )
    scanner_ref.append(scanner)
    results = scanner.checkAndRun()

    assert triggered is True
    assert len(seen_prompts) == 1
    assert seen_prompts[0][0] == "dir"
    assert seen_prompts[0][1].endswith("/dirA/")
    assert not scanner._stop.is_set()
    assert srv.count_requests("/dirA/p1.html") == 1
    assert srv.count_requests("/dirA/deep_skip.html") == 0
    assert any(r.url.endswith("/dirB/keep.html") for r in results)

    # Case 2: Skipping root crawl after /dirB/ was already parsed must NOT strand /dirB/keep.html
    routes_b = {
        "/": (200, {}, b'<html><a href="/dirA/">A</a><a href="/dirB/">B</a></html>'),
        "/dirA/": (200, {}, b'<html><a href="/dirA/p1.html">p1</a></html>'),
        "/dirA/p1.html": (200, {}, b"p1"),
        "/dirB/": (200, {}, b'<html><a href="/dirB/keep.html">keep</a></html>'),
        "/dirB/keep.html": (200, {}, b"kept"),
    }
    trig2 = False
    ref2: list[PathPlunderer] = []

    def handler2(method, path, headers, body):
        nonlocal trig2
        if path == "/dirA/p1.html" and not trig2 and ref2:
            trig2 = True
            ref2[0]._interrupt.trigger_interrupt()
        return routes_b.get(path, (404, {}, b""))

    srv2 = make_server(handler2)
    wl2 = tmp_path / "wl2.txt"
    wl2.write_text("nonexistent\n", encoding="utf-8")
    scanner2 = PathPlunderer(
        browser=False,
        url=srv2.base_url,
        wordfile=str(wl2),
        threads=1,
        quiet=True,
        no_progress=True,
        no_color=True,
        interrupt_prompt=lambda kind, label, rem: "s",
    )
    ref2.append(scanner2)
    res2 = scanner2.checkAndRun()
    assert trig2 is True
    assert any(r.url.endswith("/dirB/keep.html") for r in res2)


def test_ctrl_c_skip_during_probe_phase(make_server, tmp_path):
    routes = {
        "/": (200, {}, b"<html>home</html>"),
        "/.env": (200, {}, b"DB_PASS=secret"),
    }
    triggered = False
    scanner_ref: list[PathPlunderer] = []

    def handler(method, path, headers, body):
        nonlocal triggered
        if path in ("/.env", "/.git/config", "/robots.txt") and not triggered and scanner_ref:
            if scanner_ref[0]._interrupt._scope_kind == "phase":
                triggered = True
                scanner_ref[0]._interrupt.trigger_interrupt()
        return routes.get(path, (404, {}, b""))

    srv = make_server(handler)
    wl = tmp_path / "wl.txt"
    wl.write_text("missingword\n", encoding="utf-8")

    seen_prompts: list[tuple[str, str]] = []

    def fake_prompt(kind: str, label: str, rem: int) -> str:
        seen_prompts.append((kind, label))
        return "s"

    scanner = PathPlunderer(
        browser=False,
        url=srv.base_url,
        wordfile=str(wl),
        threads=1,
        probe=True,
        crawl=False,
        quiet=True,
        no_progress=True,
        no_color=True,
        interrupt_prompt=fake_prompt,
    )
    scanner_ref.append(scanner)
    scanner.checkAndRun()

    assert triggered is True
    assert seen_prompts == [("phase", "Probe")]
    assert not scanner._stop.is_set()


def test_interrupt_controller_input_retry_double_sigint_eof_and_real_signal(monkeypatch):
    stop_ev = threading.Event()
    resume_ev = threading.Event()
    resume_ev.set()
    ctrl = InterruptController(
        stop_event=stop_ev,
        resume_event=resume_ev,
        remaining_dirs_fn=lambda: 2,
        no_color=True,
    )

    # 1. Real SIGINT delivery pauses threads, retries invalid input, then skips dir
    prev = signal.getsignal(signal.SIGINT)
    try:
        signal.signal(signal.SIGINT, ctrl.handle_sigint)
        signal.raise_signal(signal.SIGINT)
    finally:
        signal.signal(signal.SIGINT, prev)

    assert ctrl.interrupt_pending.is_set()
    assert not resume_ev.is_set()

    cancel_a = ctrl.begin_scope("dir", "https://example.com/slow/")
    answers = iter(["invalid_key", "s"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    action = ctrl.poll()
    assert action == "skip"
    assert cancel_a.is_set()
    assert not stop_ev.is_set()
    assert resume_ev.is_set()
    ctrl.end_scope(cancel_a)

    # 2. Second Ctrl+C while prompt_active is True stops completely cleanly
    stop_ev.clear()
    cancel_b = ctrl.begin_scope("dir", "https://example.com/next/")
    ctrl.trigger_interrupt()

    def _second_ctrl_c(_prompt=""):
        ctrl.handle_sigint(signal.SIGINT, None)
        return "c"

    monkeypatch.setattr("builtins.input", _second_ctrl_c)
    action2 = ctrl.poll()
    assert action2 == "quit"
    assert stop_ev.is_set()
    assert cancel_b.is_set()
    assert resume_ev.is_set()
    ctrl.end_scope(cancel_b)

    # 3. EOFError defaults cleanly to quit
    stop_ev.clear()
    cancel_c = ctrl.begin_scope("dir", "https://example.com/eof/")
    ctrl.trigger_interrupt()

    def _raise_eof(_prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", _raise_eof)
    assert ctrl.poll() == "quit"
    assert stop_ev.is_set()
    assert cancel_c.is_set()

    # 4. Precheck interrupt raises KeyboardInterrupt immediately
    stop_ev.clear()
    ctrl.set_precheck(True)
    with pytest.raises(KeyboardInterrupt):
        ctrl.handle_sigint(signal.SIGINT, None)
    assert stop_ev.is_set()


def test_http_client_and_rate_limiter_respect_per_scope_cancel():
    stop_ev = threading.Event()
    pause_ev = threading.Event()
    pause_ev.set()
    rl = RateLimiter(rate=0.0, stop_event=stop_ev, pause_event=pause_ev)
    rl.set_cooldown(10.0)

    cancel_dir_a = threading.Event()
    cancel_dir_a.set()

    t0 = time.monotonic()
    assert rl.acquire(cancel_event=cancel_dir_a) is False
    assert time.monotonic() - t0 < 0.25

    rl2 = RateLimiter(rate=0.0, stop_event=stop_ev, pause_event=pause_ev)

    def _fake_request(method, url, **kwargs):
        # Simulate slow response where Dir A was skipped while in flight
        cancel_dir_a.set()
        return SimpleNamespace(status_code=200, content=b"late", headers={}, text="late", url=url)

    client = HttpClient(
        session_factory=lambda: SimpleNamespace(request=_fake_request),
        rate_limiter=rl2,
        stop_event=stop_ev,
        pause_event=pause_ev,
    )
    assert client.request("GET", "https://example.com/slow/late", cancel_event=cancel_dir_a) is None
    assert not stop_ev.is_set()
