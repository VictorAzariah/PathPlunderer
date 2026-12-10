"""Interactive Ctrl+C (SIGINT) pause, directory-skip, and stop controller for PathPlunderer."""

from __future__ import annotations

import threading
from concurrent.futures import FIRST_COMPLETED, Future, wait
from typing import Any, Callable, Iterable, Optional, Set

from ...output import Fore, Style, tqdm


def _normalize_choice(raw: str) -> Optional[str]:
    """Normalize interactive Ctrl+C prompt input into 'skip', 'quit', 'continue', or None."""
    val = raw.strip().lower()
    if val in ("s", "skip"):
        return "skip"
    if val in ("q", "quit", "stop", "exit", "abort"):
        return "quit"
    if val in ("c", "cont", "continue", "resume"):
        return "continue"
    return None


class InterruptController:
    """Manages Ctrl+C pause/prompt flow allowing skip-dir, continue, or full stop."""

    def __init__(
        self,
        *,
        stop_event: threading.Event,
        resume_event: threading.Event,
        remaining_dirs_fn: Optional[Callable[[], int]] = None,
        prompt_fn: Optional[Callable[[str, str, int], str]] = None,
        no_color: bool = False,
    ) -> None:
        self.stop_event = stop_event
        self.resume_event = resume_event
        self.remaining_dirs_fn = remaining_dirs_fn or (lambda: 0)
        self.prompt_fn = prompt_fn
        self.no_color = no_color

        self.interrupt_pending = threading.Event()
        self.prompt_active = threading.Event()
        self._lock = threading.Lock()
        self._in_precheck = False
        self._scope_kind = "dir"
        self._scope_label = ""
        self._scope_cancel: Optional[threading.Event] = None
        self._active_pbar: Any = None

    def set_precheck(self, active: bool) -> None:
        """Mark whether scanner is currently in precheck calibration."""
        with self._lock:
            self._in_precheck = active

    def set_pbar(self, pbar: Any) -> None:
        """Track the active progress bar so prompts can clear/refresh it cleanly."""
        with self._lock:
            self._active_pbar = pbar

    def begin_scope(self, kind: str, label: str) -> threading.Event:
        """Start a cancellable directory or phase scope and return its fresh cancel event."""
        cancel_event = threading.Event()
        with self._lock:
            self._scope_kind = kind
            self._scope_label = label
            self._scope_cancel = cancel_event
        return cancel_event

    def end_scope(self, cancel_event: threading.Event) -> None:
        """Clear controller reference once a scope completes (leaving its event retired)."""
        with self._lock:
            if self._scope_cancel is cancel_event:
                self._scope_cancel = None
                self._scope_label = ""

    def trigger_interrupt(self) -> None:
        """Simulate/signal a pause interrupt (safe to call from signal handler or tests)."""
        if self._in_precheck:
            self.stop_event.set()
            self.resume_event.set()
            raise KeyboardInterrupt
        if self.prompt_active.is_set():
            self.stop_event.set()
            if self._scope_cancel is not None:
                self._scope_cancel.set()
            self.resume_event.set()
            raise KeyboardInterrupt
        self.interrupt_pending.set()
        self.resume_event.clear()

    def handle_sigint(self, sig: Any = None, frame: Any = None) -> None:
        """OS SIGINT signal handler — never blocks on I/O or non-reentrant locks."""
        self.trigger_interrupt()

    def is_aborted(self, cancel_event: Optional[threading.Event] = None) -> bool:
        """Return True if either global stop or the specific scope cancel event is set."""
        return self.stop_event.is_set() or (cancel_event is not None and cancel_event.is_set())

    def wait_until_resumed(self, cancel_event: Optional[threading.Event] = None) -> bool:
        """Wait while paused; return True if safe to proceed, False if stopped/cancelled."""
        while True:
            if self.is_aborted(cancel_event):
                return False
            if not self.resume_event.is_set():
                self.resume_event.wait(0.05)
                continue
            return True

    def _default_prompt(self, kind: str, label: str, remaining_dirs: int) -> str:
        """Prompt user interactively on stdin to skip, stop completely, or continue."""
        yel = "" if self.no_color else Fore.YELLOW
        cyn = "" if self.no_color else Fore.CYAN
        red = "" if self.no_color else Fore.RED
        grn = "" if self.no_color else Fore.GREEN
        rst = "" if self.no_color else Style.RESET_ALL

        if kind == "dir":
            queue_note = (
                f" ({remaining_dirs} queued dir(s) remaining)"
                if remaining_dirs > 0
                else " (no queued dirs remaining)"
            )
            header = f"{yel}\n  [!] Ctrl+C detected while scanning directory: {cyn}{label}{yel}{queue_note}{rst}"
            skip_desc = "[s] Skip this directory  (move to next dir / phase)"
        else:
            header = f"{yel}\n  [!] Ctrl+C detected during phase: {cyn}{label}{rst}"
            skip_desc = "[s] Skip this phase      (move to next phase / summary)"

        tqdm.write(header)
        tqdm.write(f"      {cyn}{skip_desc}{rst}")
        tqdm.write(f"      {red}[q] Stop scan completely (save results & exit){rst}")
        tqdm.write(f"      {grn}[c] Continue current scan{rst}")

        self.prompt_active.set()
        try:
            while True:
                try:
                    raw = input("  Choice [s/q/c]: ")
                except (EOFError, KeyboardInterrupt):
                    tqdm.write("")
                    return "quit"
                choice = _normalize_choice(raw)
                if choice is not None:
                    return choice
                tqdm.write(f"{yel}  [!] Please enter 's' (skip), 'q' (stop completely), or 'c' (continue).{rst}")
        finally:
            self.prompt_active.clear()

    def poll(self) -> Optional[str]:
        """Handle any pending interrupt on the main thread; return chosen action or None."""
        if not self.interrupt_pending.is_set():
            return None

        self.interrupt_pending.clear()
        self.resume_event.clear()

        with self._lock:
            pbar = self._active_pbar
            kind = self._scope_kind
            label = self._scope_label
            scope_cancel = self._scope_cancel

        if pbar is not None:
            clear_fn = getattr(pbar, "clear", None)
            if callable(clear_fn):
                try:
                    clear_fn()
                except Exception:
                    pass

        remaining_dirs = self.remaining_dirs_fn()
        try:
            if self.prompt_fn is not None:
                raw_choice = self.prompt_fn(kind, label, remaining_dirs)
                action = _normalize_choice(str(raw_choice)) or "quit"
            else:
                action = self._default_prompt(kind, label, remaining_dirs)
        except (EOFError, KeyboardInterrupt):
            action = "quit"

        yel = "" if self.no_color else Fore.YELLOW
        grn = "" if self.no_color else Fore.GREEN
        rst = "" if self.no_color else Style.RESET_ALL

        if action == "skip":
            tqdm.write(f"{yel}  [*] Skipping {label or kind}...{rst}")
            if scope_cancel is not None:
                scope_cancel.set()
            self.resume_event.set()
            return "skip"

        if action == "continue":
            tqdm.write(f"{grn}  [*] Resuming {label or kind}...{rst}")
            self.resume_event.set()
            if pbar is not None:
                refresh_fn = getattr(pbar, "refresh", None)
                if callable(refresh_fn):
                    try:
                        refresh_fn()
                    except Exception:
                        pass
            return "continue"

        tqdm.write(f"{yel}  [!] Stopping scan completely...{rst}")
        self.stop_event.set()
        if scope_cancel is not None:
            scope_cancel.set()
        self.resume_event.set()
        return "quit"


def drain_futures_interruptible(
    futures: Iterable[Future[Any]],
    *,
    stop_event: threading.Event,
    cancel_event: Optional[threading.Event] = None,
    interrupt_poll: Optional[Callable[[], Any]] = None,
    pbar: Any = None,
    on_result: Optional[Callable[[Any], None]] = None,
    on_error: Optional[Callable[[Exception], None]] = None,
) -> None:
    """Wait on concurrent futures in 50ms slices so pause/skip/stop take effect promptly."""
    pending: Set[Future[Any]] = set(futures)
    while pending:
        if interrupt_poll is not None:
            interrupt_poll()
        if stop_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
            for fut in pending:
                fut.cancel()
            break

        done, pending = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
        for fut in done:
            if pbar is not None:
                pbar.update(1)
            try:
                val = fut.result()
                if on_result is not None:
                    on_result(val)
            except Exception as exc:
                if on_error is not None:
                    on_error(exc)
