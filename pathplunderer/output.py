"""Console formatting, banner, help formatter, result models, and export helpers."""

from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import textwrap
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .version import AUTHOR, VERSION

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    """Remove ANSI CSI escape sequences for accurate visible width calculation."""
    return _ANSI_ESCAPE_RE.sub("", text)


def visible_len(text: str) -> int:
    """Return printable character length ignoring ANSI color sequences."""
    return len(strip_ansi(text))

try:
    from colorama import Back, Fore, Style, init as _colorama_init

    _colorama_init(autoreset=True)
    HAS_COLORAMA = True
except ImportError:
    HAS_COLORAMA = False

    class _ColorFallback:
        BLACK = ""
        RED = ""
        GREEN = ""
        YELLOW = ""
        BLUE = ""
        MAGENTA = ""
        CYAN = ""
        WHITE = ""
        RESET = ""
        BRIGHT = ""
        DIM = ""
        NORMAL = ""
        RESET_ALL = ""

    Fore = _ColorFallback()  # type: ignore[assignment]
    Back = _ColorFallback()  # type: ignore[assignment]
    Style = _ColorFallback()  # type: ignore[assignment]

try:
    from tqdm import tqdm as _tqdm_real

    tqdm = _tqdm_real
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

    class tqdm:  # type: ignore[no-redef]
        """Lightweight fallback progress bar when tqdm is not installed."""

        def __init__(self, total: int = 0, desc: str = "", leave: bool = True, **kwargs: Any):
            self.total = total
            self.n = 0
            self._desc = desc

        def update(self, n: int = 1) -> None:
            self.n += n

        def clear(self) -> None:
            pass

        def refresh(self) -> None:
            pass

        def close(self) -> None:
            pass

        def __enter__(self) -> "tqdm":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        @staticmethod
        def write(msg: str, end: str = "\n") -> None:
            print(msg, end=end)


BOLD = "\033[1m" if HAS_COLORAMA else ""
DIM = "\033[2m" if HAS_COLORAMA else ""
RESET = "\033[0m" if HAS_COLORAMA else ""
CYAN = Fore.CYAN
GREEN = Fore.GREEN
RED = Fore.RED
YELLOW = Fore.YELLOW
BLUE = Fore.BLUE
MAGENTA = Fore.MAGENTA
WHITE = Fore.WHITE


def c(text: Any, color: str, bold: bool = False, no_color: bool = False) -> str:
    """Wrap text in ANSI color/brightness unless no_color is set."""
    if no_color or not HAS_COLORAMA:
        return str(text)
    prefix = (Style.BRIGHT if bold else "") + color
    return prefix + str(text) + Style.RESET_ALL


def banner_line(char: str = "─", width: int = 80, color: str = Fore.CYAN, no_color: bool = False) -> str:
    """Return a full-width horizontal rule."""
    if no_color or not HAS_COLORAMA:
        return char * width
    return color + (char * width) + Style.RESET_ALL


def divider(char: str = "─", width: Optional[int] = None, color: str = Fore.CYAN, no_color: bool = False) -> str:
    """Return a terminal-width divider line."""
    w = width or shutil.get_terminal_size((100, 24)).columns
    return banner_line(char=char, width=w, color=color, no_color=no_color)


def colorize_status(code: int, no_color: bool = False) -> str:
    """Colorize an HTTP status code."""
    if no_color or not HAS_COLORAMA:
        return str(code)
    if code < 300:
        return Fore.GREEN + str(code) + Fore.RESET
    if code < 400:
        return Fore.BLUE + str(code) + Fore.RESET
    if code in (401, 403):
        return Fore.YELLOW + str(code) + Fore.RESET
    if code == 404:
        return Fore.RED + str(code) + Fore.RESET
    if code >= 500:
        return Fore.MAGENTA + str(code) + Fore.RESET
    return str(code)


def pretty_banner(no_color: bool = False) -> str:
    """Render the PathPlunderer ASCII banner with current version."""
    import sys as _sys

    tw = shutil.get_terminal_size((100, 24)).columns
    left_art = [
        "█▀▀█ █▀▀█ ▀▀█▀▀ █  █",
        "█▄▄█ █▄▄█   █   █▀▀█",
        "█    █  █   █   █  █",
    ]
    right_art = [
        "█▀▀█ █    █  █ █▄ █ █▀▀▄ █▀▀▀ █▀▀█ █▀▀▀ █▀▀█",
        "█▄▄█ █    █  █ █ ▀█ █  █ █▀▀  █▄▄▀ █▀▀  █▄▄▀",
        "█    █▄▄█ ▀▄▄▀ █  █ █▄▄▀ █▄▄▄ █  █ █▄▄▄ █  █",
    ]
    plain_fallback = [
        r"    ____        __  __    ____  __               __                     ",
        r"   / __ \____ _/ /_/ /_  / __ \/ /_  ______  ___/ /___  ________  _____ ",
        r"  / /_/ / __ `/ __/ __ \/ /_/ / / / / / __ \/ __  / _ \/ ___/ _ \/ ___/ ",
        r" / ____/ /_/ / /_/ / / / ____/ / /_/ / / / / /_/ /  __/ /  /  __/ /     ",
        r"/_/    \__,_/\__/_/ /_/_/   /_/\__,_/_/ /_/\__,_/\___/_/   \___/_/      ",
    ]

    enc = getattr(_sys.stdout, "encoding", None) or "utf-8"
    try:
        "█▀▄·".encode(enc)
        unicode_ok = True
    except (LookupError, UnicodeEncodeError):
        unicode_ok = False

    use_color = (not no_color) and HAS_COLORAMA

    def _col(s: str, col: str, bright: bool = False) -> str:
        if not use_color:
            return s
        b = "\033[1m" if bright else ""
        return b + col + s + "\033[0m"

    c_col = "\033[96m"
    g_col = "\033[92m"
    b_col = "\033[94m"
    y_col = "\033[93m"
    r_col = "\033[91m"
    m_col = "\033[95m"
    w_col = "\033[97m"
    dim_col = "\033[2m"

    art_out: List[str] = []
    if unicode_ok:
        gap = "   "
        for l_part, r_part in zip(left_art, right_art):
            plain_row = l_part + gap + r_part
            pad = " " * max(0, (tw - len(plain_row)) // 2)
            if use_color:
                art_out.append(pad + _col(l_part, c_col, True) + gap + _col(r_part, w_col, True))
            else:
                art_out.append(pad + plain_row)
    else:
        for line in plain_fallback:
            pad = " " * max(0, (tw - len(line)) // 2)
            art_out.append(pad + (_col(line, c_col, True) if use_color else line))

    sep_char = "·" if unicode_ok else "|"
    ver_str = f"v{VERSION}"
    tagline_plain = f"PathPlunderer  {ver_str}  |  by {AUTHOR}"
    tagline_pad = " " * max(0, (tw - len(tagline_plain)) // 2)

    modes_sep = f"  {sep_char}  "
    mode_items = [
        ("dir", g_col),
        ("subdomain", m_col),
        ("vhost", b_col),
        ("fuzz", y_col),
        ("cloud", c_col),
        ("xmlrpc", r_col),
    ]
    modes_plain = modes_sep.join(name for name, _ in mode_items)
    modes_pad = " " * max(0, (tw - len(modes_plain)) // 2)

    if not use_color:
        tagline_line = tagline_pad + tagline_plain
        modes_line = modes_pad + modes_plain
    else:
        tagline_line = (
            tagline_pad
            + _col("PathPlunderer", w_col, True)
            + "  "
            + _col(ver_str, c_col, True)
            + _col("  |  ", dim_col)
            + _col(f"by {AUTHOR}", dim_col)
        )
        colored_sep = _col(modes_sep, dim_col)
        modes_line = modes_pad + colored_sep.join(_col(name, col, True) for name, col in mode_items)

    return "\n" + "\n".join(art_out) + "\n\n" + tagline_line + "\n" + modes_line + "\n"


def mode_header(mode_name: str, color: str, desc: str, no_color: bool = False) -> str:
    """Render mode header banner used in per-mode help screens."""
    banner = pretty_banner(no_color=no_color)
    label = f"{color + Style.BRIGHT}MODE: {mode_name.upper()}{Style.RESET_ALL}" if (not no_color and HAS_COLORAMA) else f"MODE: {mode_name.upper()}"
    return (
        banner
        + divider("═", no_color=no_color)
        + "\n"
        + f"  {label}  —  {desc}\n"
        + divider(no_color=no_color)
        + "\n"
    )


class PPHelpFormatter(argparse.HelpFormatter):
    """ANSI-aware, aligned, colorful argparse help formatter."""

    def __init__(
        self,
        prog: str,
        indent_increment: int = 4,
        max_help_position: int = 40,
        width: Optional[int] = None,
    ):
        tw = shutil.get_terminal_size((100, 24)).columns
        resolved_width = width if width is not None else max(90, min(tw, 120))
        super().__init__(prog, indent_increment, max_help_position, resolved_width)

    def _fill_text(self, text: str, width: int, indent: str) -> str:
        return indent + ("\n" + indent).join(text.splitlines()) + "\n"

    def _format_description(self, description: Optional[str]) -> str:
        if description:
            return self._fill_text(description, self._width, "") + "\n"
        return ""

    def start_section(self, heading: Optional[str]) -> None:
        clean = (heading or "").rstrip(":")
        if HAS_COLORAMA:
            super().start_section(Fore.CYAN + Style.BRIGHT + "  " + clean + Style.RESET_ALL)
        else:
            super().start_section("  " + clean)

    def _format_usage(self, usage: Optional[str], actions: Iterable[argparse.Action], groups: Iterable[Any], prefix: Optional[str]) -> str:
        return ""

    def add_argument(self, action: argparse.Action) -> None:
        if action.help is not argparse.SUPPRESS:
            get_invocation = self._format_action_invocation
            invocation_lengths = [visible_len(get_invocation(action)) + self._current_indent]
            for subaction in self._iter_indented_subactions(action):
                invocation_lengths.append(visible_len(get_invocation(subaction)) + self._current_indent)
            action_length = max(invocation_lengths)
            self._action_max_length = max(self._action_max_length, action_length)
            self._add_item(self._format_action, [action])

    def _format_action_invocation(self, action: argparse.Action) -> str:
        if not action.option_strings:
            raw = super()._format_action_invocation(action)
            return (Fore.GREEN + raw + Style.RESET_ALL) if HAS_COLORAMA else raw
        joined = ", ".join(action.option_strings)
        if HAS_COLORAMA:
            out = Fore.GREEN + joined + Style.RESET_ALL
            if action.nargs != 0 and action.metavar:
                out += " " + Fore.WHITE + str(action.metavar) + Style.RESET_ALL
            return out
        if action.nargs != 0 and action.metavar:
            return f"{joined} {action.metavar}"
        return joined

    def _split_lines(self, text: str, width: int) -> List[str]:
        cleaned = self._whitespace_matcher.sub(" ", text).strip()
        return textwrap.wrap(cleaned, max(width, 20))

    def _format_action(self, action: argparse.Action) -> str:
        help_position = min(self._action_max_length + 2, self._max_help_position)
        help_width = max(self._width - help_position, 20)
        action_width = max(help_position - self._current_indent - 2, 10)
        action_header = self._format_action_invocation(action)
        vis_len = visible_len(action_header)
        indent_str = " " * self._current_indent

        if not action.help:
            header_out = f"{indent_str}{action_header}\n"
            indent_first = help_position
        elif vis_len <= action_width:
            pad = " " * (action_width - vis_len + 2)
            header_out = f"{indent_str}{action_header}{pad}"
            indent_first = 0
        else:
            header_out = f"{indent_str}{action_header}\n"
            indent_first = help_position

        parts = [header_out]
        if action.help and action.help.strip():
            help_text = self._expand_help(action)
            if help_text:
                help_lines = self._split_lines(help_text, help_width)
                parts.append(f"{' ' * indent_first}{help_lines[0]}\n")
                for line in help_lines[1:]:
                    parts.append(f"{' ' * help_position}{line}\n")
        elif not header_out.endswith("\n"):
            parts.append("\n")

        for subaction in self._iter_indented_subactions(action):
            parts.append(self._format_action(subaction))

        return self._join_parts(parts)

    def _get_help_string(self, action: argparse.Action) -> str:
        return action.help or ""


@dataclass
class ScanResult:
    """Normalized finding record returned by dir-mode scanning and discovery."""

    url: str
    status: int
    size: int
    lines: int = 0
    words: int = 0
    redirect: str = ""
    method: str = "GET"
    note: str = ""
    secrets: List[Dict[str, Any]] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    content_type: str = ""
    source_page: str = ""
    discovery_source: str = ""
    crawl_depth: int = 0
    tested: bool = True

    def to_dict(self) -> Dict[str, Any]:
        """Serialize finding cleanly without exposing raw response bodies."""
        return asdict(self)


def write_jsonl_results(path: str | Path, results: Iterable[ScanResult]) -> None:
    """Write discovered endpoints in JSON Lines (JSONL) format."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as fh:
        for res in results:
            fh.write(json.dumps(res.to_dict(), ensure_ascii=False) + "\n")


def write_csv_results(path: str | Path, results: Iterable[ScanResult]) -> None:
    """Write discovered endpoints in CSV format."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "status",
        "method",
        "url",
        "content_type",
        "size",
        "lines",
        "words",
        "redirect",
        "source_page",
        "discovery_source",
        "crawl_depth",
        "tested",
        "note",
        "timestamp",
    ]
    with target.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for res in results:
            writer.writerow({k: getattr(res, k) for k in fieldnames})
