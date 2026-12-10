"""Configuration helpers, project/wordlist resolution, and wordlist loading."""

from __future__ import annotations

import site
import sys
from pathlib import Path
from typing import List, Optional


def get_project_root() -> Path:
    """Return the root directory containing the pathplunderer package."""
    return Path(__file__).resolve().parent.parent


def find_wordlists_dir(root: Optional[Path] = None) -> Path:
    """Locate the Wordlists directory across source checkouts and setup.py/pip installs."""
    pkg_dir = Path(__file__).resolve().parent
    base = root or get_project_root()

    candidates: List[Path] = [
        base / "Wordlists",
        base / "wordlists",
        pkg_dir / "Wordlists",
        pkg_dir / "wordlists",
        Path(sys.prefix) / "share" / "pathplunderer" / "Wordlists",
        Path(sys.prefix) / "share" / "pathplunderer" / "wordlists",
        base / "share" / "pathplunderer" / "Wordlists",
        Path.cwd() / "Wordlists",
        Path.cwd() / "wordlists",
    ]

    try:
        user_base = site.getuserbase()
        if user_base:
            candidates.append(Path(user_base) / "share" / "pathplunderer" / "Wordlists")
    except Exception:
        pass

    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return base / "Wordlists"


def resolve_default_wordlist(root: Optional[Path] = None) -> Path:
    """Return the default common.txt wordlist path."""
    return find_wordlists_dir(root) / "common.txt"


def normalize_cli_path(raw: Optional[str]) -> Optional[str]:
    """Normalize Windows-style backslashes in CLI file paths cleanly."""
    if raw is None or raw == "-":
        return raw
    return raw.replace("\\", "/")


def resolve_wordlist_path(wordfile: str) -> Path:
    """Resolve a user-supplied wordlist path, falling back to installed Wordlists/ for bundled lists."""
    norm = normalize_cli_path(wordfile) or wordfile
    wf = Path(norm)
    if wf.exists():
        return wf

    # If user passed e.g. 'Wordlists/big.txt' or 'wordlists/common.txt' from outside repo root
    parts = wf.parts
    if len(parts) >= 2 and parts[0].lower() == "wordlists":
        bundled = find_wordlists_dir().joinpath(*parts[1:])
        if bundled.exists():
            return bundled

    return wf


def load_wordlist(
    wordfile: Optional[str],
    *,
    offset: int = 0,
    pattern_file: Optional[str] = None,
    allow_stdin: bool = True,
    deduplicate: bool = False,
    strip_comments: bool = False,
) -> List[str]:
    """Load wordlist entries from disk or STDIN, applying offset and pattern substitution."""
    words: List[str] = []
    if wordfile is None:
        return words

    if wordfile == "-":
        if allow_stdin and not sys.stdin.isatty():
            words = [line.strip() for line in sys.stdin if line.strip()]
        else:
            raise ValueError("STDIN: nothing piped.")
    else:
        wf = resolve_wordlist_path(wordfile)
        if not wf.exists():
            raise FileNotFoundError(f"Wordlist not found: {wordfile}")
        with wf.open(encoding="utf-8", errors="ignore") as fh:
            for raw in fh:
                entry = raw.strip()
                if not entry:
                    continue
                if strip_comments and entry.startswith("#"):
                    continue
                words.append(entry)

    if offset and offset > 0:
        words = words[offset:]

    if pattern_file:
        pf = Path(normalize_cli_path(pattern_file) or pattern_file)
        if not pf.exists():
            raise FileNotFoundError(f"Pattern file not found: {pattern_file}")
        pats = [l.strip() for l in pf.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]
        if pats:
            expanded: List[str] = []
            for word in words:
                if "{PATTERN}" in word:
                    for pat in pats:
                        expanded.append(word.replace("{PATTERN}", pat))
            words.extend(expanded)

    if deduplicate:
        words = list(dict.fromkeys(words))

    return words


def load_cloud_mutations_default(root: Optional[Path] = None) -> List[str]:
    """Load built-in cloud mutations file from Wordlists/ if available."""
    from .constants import CLOUD_MUTATIONS_DEFAULT

    wl_dir = find_wordlists_dir(root)
    candidates = [
        wl_dir / "cloud_mutations.txt",
        wl_dir / "cloud_enum_fuzz.txt",
        wl_dir / "lazys3.txt",
        wl_dir / "cloud.txt",
    ]
    loaded: List[str] = []
    for cand in candidates:
        if cand.is_file():
            with cand.open(encoding="utf-8", errors="ignore") as fh:
                for raw in fh:
                    line = raw.strip()
                    if line and not line.startswith("#"):
                        loaded.append(line)
    return loaded if loaded else CLOUD_MUTATIONS_DEFAULT[:]
