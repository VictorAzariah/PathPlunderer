"""Configuration helpers, project/wordlist resolution, and wordlist loading."""

from __future__ import annotations

import site
import sys
import sysconfig
from pathlib import Path
from typing import List, Optional


def get_project_root() -> Path:
    """Return the root directory containing the pathplunderer package."""
    return Path(__file__).resolve().parent.parent


def find_wordlists_dir(root: Optional[Path] = None) -> Path:
    """Locate the Wordlists directory across source checkouts, editable installs, and pip/setup.py installs."""
    pkg_dir = Path(__file__).resolve().parent
    base = root or get_project_root()

    candidates: List[Path] = []
    if root is not None:
        # Respect an explicit root first (e.g., tests or portable archive validation)
        candidates.extend([base / "Wordlists", base / "wordlists"])

    # Package-internal Wordlists/ (populated by setup.py build_py inside site-packages/pathplunderer/)
    candidates.extend([
        pkg_dir / "Wordlists",
        pkg_dir / "wordlists",
        base / "Wordlists",
        base / "wordlists",
    ])

    # Data-file share/pathplunderer/Wordlists locations across Linux, macOS, and Windows schemes
    data_roots: List[Path] = []
    try:
        active_data = sysconfig.get_path("data")
        if active_data:
            data_roots.append(Path(active_data))
        for scheme in sysconfig.get_scheme_names():
            try:
                scheme_data = sysconfig.get_path("data", scheme)
                if scheme_data:
                    data_roots.append(Path(scheme_data))
            except Exception:
                pass
    except Exception:
        pass

    data_roots.extend([Path(sys.prefix), Path(getattr(sys, "base_prefix", sys.prefix)), base])
    try:
        user_base = site.getuserbase()
        if user_base:
            data_roots.append(Path(user_base))
    except Exception:
        pass
    if not sys.platform.startswith("win"):
        data_roots.extend([Path("/usr/local"), Path("/usr")])

    for data_root in data_roots:
        candidates.append(data_root / "share" / "pathplunderer" / "Wordlists")
        candidates.append(data_root / "share" / "pathplunderer" / "wordlists")

    candidates.extend([
        Path.cwd() / "Wordlists",
        Path.cwd() / "wordlists",
    ])

    seen: set[str] = set()
    unique_candidates: List[Path] = []
    for cand in candidates:
        key = str(cand)
        if key not in seen:
            seen.add(key)
            unique_candidates.append(cand)

    # Prefer a directory containing default common.txt first
    for cand in unique_candidates:
        if (cand / "common.txt").is_file():
            return cand

    # Otherwise any directory with at least one wordlist file
    for cand in unique_candidates:
        if cand.is_dir():
            try:
                if any(p.is_file() for p in cand.iterdir()):
                    return cand
            except OSError:
                pass

    for cand in unique_candidates:
        if cand.is_dir():
            return cand

    return base / "Wordlists"


def list_bundled_wordlists(root: Optional[Path] = None) -> List[Path]:
    """Return sorted list of bundled wordlist files from the resolved Wordlists directory."""
    wl_dir = find_wordlists_dir(root)
    if not wl_dir.is_dir():
        return []
    return sorted((p for p in wl_dir.iterdir() if p.is_file()), key=lambda p: p.name.lower())


def resolve_default_wordlist(root: Optional[Path] = None) -> Path:
    """Return the default common.txt wordlist path."""
    return find_wordlists_dir(root) / "common.txt"


def normalize_cli_path(raw: Optional[str]) -> Optional[str]:
    """Normalize Windows-style backslashes in CLI file paths cleanly."""
    if raw is None or raw == "-":
        return raw
    return raw.replace("\\", "/")


def resolve_wordlist_path(wordfile: str) -> Path:
    """Resolve a user-supplied wordlist path, falling back to installed bundled Wordlists/."""
    norm = normalize_cli_path(wordfile) or wordfile
    wf = Path(norm).expanduser()
    if wf.is_file():
        return wf

    wl_dir = find_wordlists_dir()
    if wl_dir.is_dir():
        parts = wf.parts
        rel_parts = parts[1:] if (len(parts) >= 2 and parts[0].lower() == "wordlists") else parts
        if rel_parts:
            bundled = wl_dir.joinpath(*rel_parts)
            if bundled.is_file():
                return bundled
            if len(rel_parts) == 1:
                target_low = rel_parts[0].lower()
                try:
                    for item in wl_dir.iterdir():
                        if item.is_file() and item.name.lower() == target_low:
                            return item
                except OSError:
                    pass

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
        if not wf.is_file():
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
        pf = Path(normalize_cli_path(pattern_file) or pattern_file).expanduser()
        if not pf.is_file():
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


def resolve_quick_wordlists(root: Optional[Path] = None) -> List[Path]:
    """Return deduplicated existing bundled wordlists for ``--cw quick`` (medium RAFT only, no small.txt)."""
    from .constants import QUICK_WORDLISTS

    wl_dir = find_wordlists_dir(root)
    if not wl_dir.is_dir():
        return []
    resolved: List[Path] = []
    seen: set[str] = set()
    for name in QUICK_WORDLISTS:
        if name.lower() == "small.txt":
            continue
        cand = wl_dir / name
        if not cand.is_file():
            target_low = name.lower()
            cand_match = next(
                (item for item in wl_dir.iterdir() if item.is_file() and item.name.lower() == target_low),
                None,
            )
            if cand_match is None:
                continue
            cand = cand_match
        key = str(cand.resolve()).lower()
        if key not in seen:
            seen.add(key)
            resolved.append(cand)
    return resolved


def load_quick_wordlist(
    root: Optional[Path] = None,
    *,
    offset: int = 0,
    pattern_file: Optional[str] = None,
) -> tuple[List[str], List[Path]]:
    """Load and deduplicate entries from the ``--cw quick`` RAFT-medium wordlists."""
    paths = resolve_quick_wordlists(root)
    if not paths:
        raise FileNotFoundError(
            "Quick RAFT-medium wordlists not found in bundled Wordlists directory."
        )
    combined: List[str] = []
    seen: set[str] = set()
    for p in paths:
        for entry in load_wordlist(str(p), allow_stdin=False):
            if entry not in seen:
                seen.add(entry)
                combined.append(entry)
    if offset and offset > 0:
        combined = combined[offset:]
    if pattern_file:
        pf = Path(normalize_cli_path(pattern_file) or pattern_file).expanduser()
        if not pf.is_file():
            raise FileNotFoundError(f"Pattern file not found: {pattern_file}")
        pats = [l.strip() for l in pf.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]
        if pats:
            for word in list(combined):
                if "{PATTERN}" in word:
                    for pat in pats:
                        sub = word.replace("{PATTERN}", pat)
                        if sub not in seen:
                            seen.add(sub)
                            combined.append(sub)
    return combined, paths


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
