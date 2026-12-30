"""Interactive loxs-inspired CLI wordlist browser, Tab-completer, and mode selector."""

from __future__ import annotations

import builtins
import glob
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .config import find_wordlists_dir, list_bundled_wordlists, resolve_wordlist_path
from .output import Fore, Style, divider, tqdm

_ORIG_BUILTIN_INPUT = builtins.input

_MODE_RECOMMENDED: Dict[str, List[str]] = {
    "dir": [
        "common.txt",
        "directory-list-2.3-small.txt",
        "directory-list-2.3-medium.txt",
        "raft-medium-directories.txt",
        "raft-medium-files.txt",
        "raft-medium-words.txt",
        "raft-large-directories.txt",
        "raft-large-words.txt",
        "big.txt",
        "api-endpoints.txt",
    ],
    "subdomain": [
        "subdomains-top1million-5000.txt",
        "subdomains-top1million-20000.txt",
        "subdomains-top1million-110000.txt",
        "dns-namelist.txt",
        "fierce-hostlist.txt",
    ],
    "vhost": [
        "vhosts.txt",
        "subdomains-top1million-5000.txt",
        "subdomains-top1million-20000.txt",
        "dns-namelist.txt",
    ],
    "fuzz": [
        "api-endpoints.txt",
        "common-api-endpoints-mazen160.txt",
        "fuzz-Bo0oM.txt",
        "swagger.txt",
        "graphql.txt",
        "LFI-Jhaddix.txt",
    ],
    "cloud": [
        "cloud_mutations.txt",
    ],
    "xmlrpc": [],
}

_LIST_DESCRIPTIONS: Dict[str, str] = {
    "common.txt": "Fast default scan (~4.7k high-value web paths)",
    "small.txt": "Quick targeted web scan",
    "big.txt": "Wide directory & file enumeration",
    "directory-list-2.3-small.txt": "DirBuster small",
    "directory-list-2.3-medium.txt": "DirBuster medium — thorough coverage",
    "directory-list-2.3-big.txt": "DirBuster big — deep exhaustive scan",
    "raft-medium-directories.txt": "RAFT medium directory list",
    "raft-medium-files.txt": "RAFT medium file list",
    "raft-medium-words.txt": "RAFT medium combined words",
    "raft-large-directories.txt": "RAFT large directory list",
    "raft-large-words.txt": "RAFT large combined words",
    "api-endpoints.txt": "REST/API path discovery & fuzzing",
    "common-api-endpoints-mazen160.txt": "Curated API endpoints (mazen160)",
    "swagger.txt": "Swagger / OpenAPI endpoint discovery",
    "graphql.txt": "GraphQL schema & playground endpoints",
    "fuzz-Bo0oM.txt": "General parameter & path fuzz payloads",
    "LFI-Jhaddix.txt": "LFI traversal payloads",
    "subdomains-top1million-5000.txt": "Fast DNS subdomain brute-force",
    "subdomains-top1million-20000.txt": "Medium DNS subdomain brute-force",
    "subdomains-top1million-110000.txt": "Deep DNS subdomain brute-force",
    "dns-namelist.txt": "Classic DNS hostname wordlist",
    "fierce-hostlist.txt": "Fierce subdomain wordlist",
    "vhosts.txt": "Virtual host discovery list",
    "cloud_mutations.txt": "Cloud bucket mutation suffixes",
}


def categorize_wordlist(name: str) -> str:
    """Group bundled wordlists into logical security-testing categories."""
    low = name.lower()
    if any(tok in low for tok in ("subdomain", "dns", "fierce")):
        return "Subdomains & DNS"
    if "vhost" in low:
        return "Virtual Hosts"
    if any(tok in low for tok in ("api", "swagger", "graphql", "fuzz-bo0om", "common-db")):
        return "APIs, GraphQL & Fuzzing"
    if "cloud" in low:
        return "Cloud"
    if any(tok in low for tok in ("lfi", "windows-")):
        return "LFI & Windows"
    if any(
        tok in low
        for tok in (
            "wp-", "wordpress", "drupal", "joomla", "sap", "apache",
            "nginx", "iis", "jboss", "java-", "oracle", "dotnet",
            "php-nuke", "magento", "cms", "dsstore",
        )
    ):
        return "CMS & Tech Stacks"
    return "Directories & Files"


def _fmt_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.1f} MB"


def count_wordlist_stats(path: Path) -> Tuple[int, str]:
    """Return approximate non-empty entry count and formatted size string."""
    try:
        data = path.read_bytes()
    except OSError:
        return 0, "0 B"
    if not data:
        return 0, "0 B"
    if len(data) < 512 * 1024:
        lines = sum(1 for ln in data.splitlines() if ln.strip())
    else:
        lines = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
    return lines, _fmt_size(len(data))


def build_wordlist_suggestions(
    mode: str = "dir",
    wl_files: Optional[List[Path]] = None,
) -> List[Tuple[str, str]]:
    """Build ordered (filename, metadata) suggestion entries with recommended lists first."""
    files = list_bundled_wordlists() if wl_files is None else wl_files
    rec_names = [n.lower() for n in _MODE_RECOMMENDED.get(mode, [])]
    rec_rank = {name: idx for idx, name in enumerate(rec_names)}

    ordered = sorted(
        files,
        key=lambda p: (
            0 if p.name.lower() in rec_rank else 1,
            rec_rank.get(p.name.lower(), 999),
            p.name.lower(),
        ),
    )

    suggestions: List[Tuple[str, str]] = []
    for p in ordered:
        entries, sz = count_wordlist_stats(p)
        cat = categorize_wordlist(p.name)
        prefix = "recommended · " if p.name.lower() in rec_rank else f"{cat} · "
        suggestions.append((p.name, f"{prefix}{entries:,} words ({sz})"))
    return suggestions


def _iter_matching_suggestions(
    raw: str,
    bundled_entries: List[Tuple[str, str]],
    *,
    explicit_tab: bool,
    suppress_shortcuts: bool,
) -> List[Tuple[str, str]]:
    """Return ordered (name, meta) completions matching user input or all entries on Tab."""
    if not raw:
        return bundled_entries if explicit_tab else []

    if suppress_shortcuts and not explicit_tab:
        if raw.isdigit() or raw.lower() in ("a", "p", "q", "r"):
            return []

    low = raw.lower()
    prefix_hits: List[Tuple[str, str]] = []
    substr_hits: List[Tuple[str, str]] = []
    seen: set[str] = set()

    for name, meta in bundled_entries:
        nl = name.lower()
        if nl.startswith(low):
            prefix_hits.append((name, meta))
            seen.add(nl)
        elif low in nl:
            substr_hits.append((name, meta))
            seen.add(nl)

    fuzzy_hits: List[Tuple[str, str]] = []
    if len(low) >= 2:
        for name, meta in bundled_entries:
            nl = name.lower()
            if nl in seen:
                continue
            it = iter(nl)
            if all(ch in it for ch in low):
                fuzzy_hits.append((name, meta))

    return prefix_hits + substr_hits + fuzzy_hits


def create_wordlist_completer(
    bundled_entries: List[Tuple[str, str]],
    *,
    suppress_shortcuts: bool = False,
) -> Any:
    """Create a prompt_toolkit Completer that yields all bundled wordlists + filesystem paths on Tab."""
    from prompt_toolkit.completion import Completer, Completion, PathCompleter

    path_completer = PathCompleter(expanduser=True)

    class _WordlistAndPathCompleter(Completer):
        def get_completions(self, document: Any, complete_event: Any) -> Iterable[Completion]:
            text = document.text_before_cursor
            raw = text.lstrip()
            leading_ws = len(text) - len(raw)
            start_pos = -(len(text) - leading_ws)

            explicit_tab = bool(getattr(complete_event, "completion_requested", False))
            has_path_sep = any(sep in raw for sep in ("/", "\\", "~", ":"))

            if has_path_sep:
                # If user typed 'Wordlists/<partial>' also offer matching bundled lists
                if raw.lower().startswith(("wordlists/", "wordlists\\")):
                    sub = raw.split("/", 1)[-1].split("\\", 1)[-1]
                    for name, meta in _iter_matching_suggestions(
                        sub, bundled_entries, explicit_tab=True, suppress_shortcuts=False
                    ):
                        yield Completion(
                            name,
                            start_position=start_pos,
                            display=name,
                            display_meta=meta,
                        )
                yield from path_completer.get_completions(document, complete_event)
                return

            matches = _iter_matching_suggestions(
                raw,
                bundled_entries,
                explicit_tab=explicit_tab,
                suppress_shortcuts=suppress_shortcuts,
            )
            for name, meta in matches:
                yield Completion(
                    name,
                    start_position=start_pos,
                    display=name,
                    display_meta=meta,
                )

            # Also include local directory files/subdirs (loxs PathCompleter behavior)
            if explicit_tab or len(raw) >= 1 and not (suppress_shortcuts and raw.isdigit()):
                yield from path_completer.get_completions(document, complete_event)

    return _WordlistAndPathCompleter()


def print_bundled_wordlists(no_color: bool = False) -> None:
    """Print categorized list of all bundled wordlists and cross-directory usage tips."""
    try:
        _print_bundled_wordlists_inner(no_color=no_color)
    except BrokenPipeError:
        pass


def _print_bundled_wordlists_inner(no_color: bool = False) -> None:
    cyn = "" if no_color else (Fore.CYAN + Style.BRIGHT)
    grn = "" if no_color else Fore.GREEN
    yel = "" if no_color else Fore.YELLOW
    dim = "" if no_color else Style.DIM
    rst = "" if no_color else Style.RESET_ALL

    wl_dir = find_wordlists_dir()
    files = list_bundled_wordlists()
    tqdm.write(divider("═", color=Fore.CYAN, no_color=no_color))
    tqdm.write(f"{cyn}  BUNDLED WORDLISTS ({len(files)} available){rst}")
    tqdm.write(f"  Location: {grn}{wl_dir}{rst}")
    tqdm.write(divider("─", color=Fore.CYAN, no_color=no_color))

    if not files:
        tqdm.write(f"{yel}  [!] No bundled wordlists found in {wl_dir}.{rst}")
        tqdm.write("      Pass a custom path via:  pathplunderer -m dir -u https://target.com -w /path/to/list.txt")
        tqdm.write(divider("═", color=Fore.CYAN, no_color=no_color))
        return

    grouped: Dict[str, List[Path]] = {}
    for item in files:
        cat = categorize_wordlist(item.name)
        grouped.setdefault(cat, []).append(item)

    cat_order = [
        "Directories & Files",
        "Subdomains & DNS",
        "Virtual Hosts",
        "APIs, GraphQL & Fuzzing",
        "CMS & Tech Stacks",
        "LFI & Windows",
        "Cloud",
    ]
    for cat in cat_order:
        items = grouped.get(cat)
        if not items:
            continue
        tqdm.write(f"\n{yel}  [{cat}]{rst}")
        for item in items:
            lines, sz_str = count_wordlist_stats(item)
            desc = _LIST_DESCRIPTIONS.get(item.name, "")
            desc_col = f"  {dim}# {desc}{rst}" if desc else ""
            tqdm.write(f"    {grn}{item.name:<44}{rst} {lines:>8,} entries  ({sz_str:>7}){desc_col}")

    tqdm.write("")
    tqdm.write(f"  {cyn}Quick usage from ANY directory:{rst}")
    tqdm.write("    pathplunderer -m dir -u https://target.com                    (auto-loads common.txt)")
    tqdm.write("    pathplunderer -m dir -u https://target.com -w big.txt         (use any bundled name directly)")
    tqdm.write("    pathplunderer -m dir -u https://target.com -w ?               (interactive chooser + Tab completions)")
    tqdm.write(divider("═", color=Fore.CYAN, no_color=no_color))


def _prompt_with_tab_completion(
    prompt_text: str,
    *,
    mode: str = "path",
    bundled_entries: Optional[List[Tuple[str, str]]] = None,
) -> str:
    """Prompt user with loxs-style prompt_toolkit Tab completion (falling back to readline/input)."""
    use_native_tui = sys.stdin.isatty() and builtins.input is _ORIG_BUILTIN_INPUT
    entries = bundled_entries or []
    all_names = [name for name, _ in entries]

    if use_native_tui:
        try:
            from prompt_toolkit import prompt as _pt_prompt

            completer = create_wordlist_completer(
                entries,
                suppress_shortcuts=(mode == "menu"),
            )
            return _pt_prompt(prompt_text, completer=completer)
        except Exception:
            pass

        try:
            import readline  # type: ignore[import-not-found]

            prev_completer = readline.get_completer()
            prev_delims = readline.get_completer_delims()

            def _complete(text: str, state: int) -> Optional[str]:
                matches: List[str] = []
                if not any(sep in text for sep in ("/", "\\", "~")):
                    if text == "":
                        matches.extend(all_names)
                    else:
                        low = text.lower()
                        matches.extend(w for w in all_names if low in w.lower())
                expanded = os.path.expanduser(text)
                for p in glob.glob(expanded + "*"):
                    if os.path.isdir(p) and not p.endswith(os.sep):
                        p += os.sep
                    if p not in matches:
                        matches.append(p)
                return matches[state] if state < len(matches) else None

            readline.set_completer_delims(" \t\n;")
            readline.set_completer(_complete)
            if "libedit" in (getattr(readline, "__doc__", "") or "").lower():
                readline.parse_and_bind("bind ^I rl_complete")
            else:
                readline.parse_and_bind("tab: complete")
            try:
                return input(prompt_text)
            finally:
                readline.set_completer(prev_completer)
                readline.set_completer_delims(prev_delims)
        except Exception:
            pass

    return input(prompt_text)


def _prompt_custom_wordlist_path(
    *,
    label: str = "wordlist",
    no_color: bool = False,
    bundled_entries: Optional[List[Tuple[str, str]]] = None,
    input_fn: Optional[Callable[[str], str]] = None,
) -> Optional[str]:
    """LOXS-inspired file path prompt with Tab completion (bundled wordlists + paths) and retry."""
    cyn = "" if no_color else Fore.CYAN
    yel = "" if no_color else Fore.YELLOW
    grn = "" if no_color else Fore.GREEN
    red = "" if no_color else Fore.RED
    rst = "" if no_color else Style.RESET_ALL

    while True:
        try:
            if input_fn is not None:
                raw = input_fn(f"  [?] Enter path to {label} (Tab for all wordlists/paths, empty to go back): ")
            else:
                raw = _prompt_with_tab_completion(
                    f"  [?] Enter path to {label} (Tab for all wordlists/paths, empty to go back): ",
                    mode="path",
                    bundled_entries=bundled_entries,
                )
        except (EOFError, KeyboardInterrupt):
            return None

        cleaned = raw.strip().strip('"').strip("'")
        if not cleaned:
            return ""
        if cleaned.lower() in ("q", "quit", "exit"):
            return None
        if cleaned == "-":
            return "-"

        resolved = resolve_wordlist_path(cleaned)
        if resolved.is_file():
            entries, sz = count_wordlist_stats(resolved)
            tqdm.write(f"{grn}  [✓] Selected {label}: {cyn}{resolved}{grn} ({entries:,} entries, {sz}){rst}")
            return str(resolved)

        tqdm.write(f"{red}  [!] File not found: {yel}{cleaned}{red} — check the path or press Enter to return.{rst}")


def choose_wordlist_interactive(
    mode: str,
    *,
    label: str = "wordlist",
    allow_empty_default: bool = True,
    no_color: bool = False,
    input_fn: Optional[Callable[[str], str]] = None,
    custom_path_fn: Optional[Callable[[], str]] = None,
) -> Optional[str]:
    """Present an interactive loxs-inspired CLI wordlist selector and return chosen path (or None on cancel)."""
    cyn = "" if no_color else (Fore.CYAN + Style.BRIGHT)
    cyn_n = "" if no_color else Fore.CYAN
    grn = "" if no_color else Fore.GREEN
    yel = "" if no_color else Fore.YELLOW
    red = "" if no_color else Fore.RED
    dim = "" if no_color else Style.DIM
    rst = "" if no_color else Style.RESET_ALL

    wl_dir = find_wordlists_dir()
    all_files = list_bundled_wordlists()
    by_name = {p.name.lower(): p for p in all_files}
    bundled_entries = build_wordlist_suggestions(mode, all_files)

    rec_names = _MODE_RECOMMENDED.get(mode, [])
    rec_files = [by_name[n.lower()] for n in rec_names if n.lower() in by_name]
    if not rec_files and all_files and mode != "xmlrpc":
        rec_files = all_files[:10]

    # When there are no bundled recommendations (e.g. xmlrpc passwords), still offer Tab-completing all lists/paths
    if not all_files or (mode == "xmlrpc" and not rec_files):
        tqdm.write(f"\n{cyn}  ╔══ WORDLIST SELECTOR ({mode} mode — {label}) ══╗{rst}")
        chosen = (
            custom_path_fn()
            if custom_path_fn is not None
            else _prompt_custom_wordlist_path(
                label=label,
                no_color=no_color,
                bundled_entries=bundled_entries,
                input_fn=input_fn,
            )
        )
        return None if not chosen else chosen

    showing_all = False
    filter_term = ""

    while True:
        if filter_term:
            displayed = [p for p in all_files if filter_term.lower() in p.name.lower()]
            section_title = f"Matching '{filter_term}' ({len(displayed)} result(s))"
        elif showing_all:
            displayed = all_files
            section_title = f"All Bundled Wordlists ({len(displayed)})"
        else:
            displayed = rec_files
            section_title = f"Recommended for {mode} mode"

        tqdm.write("")
        tqdm.write(divider("═", color=Fore.CYAN, no_color=no_color))
        tqdm.write(f"{cyn}  WORDLIST SELECTOR ({mode} mode — {label}){rst}")
        tqdm.write(f"  Bundled folder: {cyn_n}{wl_dir}{rst} ({len(all_files)} lists)")
        tqdm.write(f"  {yel}{section_title}:{rst}")
        tqdm.write(divider("─", color=Fore.CYAN, no_color=no_color))

        if not displayed:
            tqdm.write(f"{yel}  No bundled lists matched '{filter_term}'. Press 'a' for all or 'p' for custom path.{rst}")
        else:
            for idx, item in enumerate(displayed, start=1):
                entries, sz = count_wordlist_stats(item)
                tag = f" {grn}[recommended]{rst}" if (idx == 1 and not showing_all and not filter_term) else ""
                extra_desc = _LIST_DESCRIPTIONS.get(item.name, "")
                desc_str = f" {dim}— {extra_desc}{rst}" if (extra_desc and not showing_all) else ""
                tqdm.write(f"  {cyn}[{idx:>2}]{rst} {grn}{item.name:<36}{rst} {entries:>7,} words  ({sz:>7}){tag}{desc_str}")

        tqdm.write(divider("─", color=Fore.CYAN, no_color=no_color))
        tqdm.write(
            f"  {cyn_n}[Tab]{rst} Suggest all {len(all_files)} wordlists & paths  "
            f"{cyn_n}[a]{rst} List all  "
            f"{cyn_n}[/term]{rst} Filter  "
            f"{cyn_n}[p]{rst} Custom path  "
            f"{red}[q]{rst} Cancel"
        )
        default_hint = " (default: 1)" if (allow_empty_default and displayed) else ""
        prompt_str = f"  Select [1-{len(displayed) or 1} / Tab / a / p / path]{default_hint}: "

        try:
            if input_fn is not None:
                raw = input_fn(prompt_str)
            else:
                raw = _prompt_with_tab_completion(
                    prompt_str,
                    mode="menu",
                    bundled_entries=bundled_entries,
                )
        except (EOFError, KeyboardInterrupt):
            tqdm.write("")
            return None

        ans = raw.strip().strip('"').strip("'")
        low = ans.lower()

        if ans == "":
            if allow_empty_default and displayed:
                chosen = displayed[0]
                tqdm.write(f"{grn}  [✓] Using {chosen.name}{rst}")
                return str(chosen)
            continue

        if low in ("q", "quit", "exit"):
            return None

        if low in ("a", "all"):
            showing_all = True
            filter_term = ""
            continue

        if low in ("r", "rec", "recommended"):
            showing_all = False
            filter_term = ""
            continue

        if low in ("p", "path", "custom"):
            picked = (
                custom_path_fn()
                if custom_path_fn is not None
                else _prompt_custom_wordlist_path(
                    label=label,
                    no_color=no_color,
                    bundled_entries=bundled_entries,
                    input_fn=input_fn,
                )
            )
            if picked is None:
                return None
            if picked != "":
                return picked
            continue

        if ans.isdigit():
            idx_num = int(ans)
            if 1 <= idx_num <= len(displayed):
                chosen = displayed[idx_num - 1]
                tqdm.write(f"{grn}  [✓] Using {chosen.name}{rst}")
                return str(chosen)
            tqdm.write(f"{red}  [!] Choose a number between 1 and {len(displayed)}.{rst}")
            continue

        # Single '/keyword' search filter (while preserving real Unix absolute paths like '/tmp/words.txt')
        if ans.startswith("/") and "/" not in ans[1:] and "\\" not in ans and not Path(ans).is_file():
            filter_term = ans[1:].strip()
            showing_all = False
            continue

        # Direct path or bundled filename entered straight at prompt (loxs-style Tab pick)
        direct = resolve_wordlist_path(ans)
        if direct.is_file():
            entries, sz = count_wordlist_stats(direct)
            tqdm.write(f"{grn}  [✓] Using {label}: {direct} ({entries:,} entries, {sz}){rst}")
            return str(direct)

        tqdm.write(
            f"{red}  [!] Invalid option or file not found: {yel}{ans}{rst}\n"
            f"      Press Tab to browse all wordlists, enter 1-{len(displayed) or 1}, 'a', '/keyword', 'p', or 'q'."
        )
