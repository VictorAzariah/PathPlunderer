"""Interactive loxs-inspired CLI wordlist browser, path completer, and mode selector."""

from __future__ import annotations

import builtins
import glob
import os
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .config import find_wordlists_dir, list_bundled_wordlists, resolve_wordlist_path
from .output import Fore, Style, divider, tqdm

_ORIG_BUILTIN_INPUT = builtins.input

_MODE_RECOMMENDED: Dict[str, List[str]] = {
    "dir": [
        "common.txt",
        "small.txt",
        "directory-list-2.3-small.txt",
        "directory-list-2.3-medium.txt",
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
    lines = sum(1 for ln in data.splitlines() if ln.strip())
    return lines, _fmt_size(len(data))


def print_bundled_wordlists(no_color: bool = False) -> None:
    """Print categorized list of all bundled wordlists and cross-directory usage tips."""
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
    tqdm.write("    pathplunderer -m dir -u https://target.com -w ?               (interactive wordlist chooser)")
    tqdm.write(divider("═", color=Fore.CYAN, no_color=no_color))


def _prompt_with_tab_completion(
    prompt_text: str,
    *,
    mode: str = "path",
    extra_words: Optional[List[str]] = None,
) -> str:
    """Prompt user with optional prompt_toolkit PathCompleter or stdlib readline when interactive."""
    use_native_tui = sys.stdin.isatty() and builtins.input is _ORIG_BUILTIN_INPUT

    if use_native_tui:
        try:
            from prompt_toolkit import prompt as _pt_prompt  # type: ignore[import-not-found]
            from prompt_toolkit.completion import (  # type: ignore[import-not-found]
                FuzzyCompleter,
                PathCompleter,
                WordCompleter,
                merge_completers,
            )

            completer: object
            if mode == "path":
                completer = PathCompleter(expanduser=True)
            else:
                path_comp = PathCompleter(expanduser=True)
                word_comp = FuzzyCompleter(WordCompleter(extra_words or [], ignore_case=True))
                completer = merge_completers([word_comp, path_comp])
            return _pt_prompt(prompt_text, completer=completer)  # type: ignore[arg-type]
        except Exception:
            pass

        try:
            import readline  # type: ignore[import-not-found]

            prev_completer = readline.get_completer()
            prev_delims = readline.get_completer_delims()
            bundled = list(extra_words or [])

            def _complete(text: str, state: int) -> Optional[str]:
                matches: List[str] = []
                if mode == "menu" and text:
                    matches.extend(w for w in bundled if w.lower().startswith(text.lower()))
                expanded = os.path.expanduser(text)
                for p in glob.glob(expanded + "*"):
                    if os.path.isdir(p) and not p.endswith(os.sep):
                        p += os.sep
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
    input_fn: Optional[Callable[[str], str]] = None,
) -> Optional[str]:
    """LOXS-inspired custom file path prompt with validation and retry."""
    cyn = "" if no_color else Fore.CYAN
    yel = "" if no_color else Fore.YELLOW
    grn = "" if no_color else Fore.GREEN
    red = "" if no_color else Fore.RED
    rst = "" if no_color else Style.RESET_ALL

    while True:
        try:
            if input_fn is not None:
                raw = input_fn(f"  [?] Enter {label} path (or bundled name, empty to go back): ")
            else:
                raw = _prompt_with_tab_completion(
                    f"  [?] Enter {label} path (Tab to autocomplete, empty to go back): ",
                    mode="path",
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
    all_names = [p.name for p in all_files]

    rec_names = _MODE_RECOMMENDED.get(mode, [])
    rec_files = [by_name[n.lower()] for n in rec_names if n.lower() in by_name]
    if not rec_files and all_files and mode != "xmlrpc":
        rec_files = all_files[:10]

    # When there are no bundled recommendations (e.g. xmlrpc passwords), jump nicely with option info
    if not all_files or (mode == "xmlrpc" and not rec_files):
        tqdm.write(f"\n{cyn}  ╔══ WORDLIST SELECTOR ({mode} mode — {label}) ══╗{rst}")
        chosen = (
            custom_path_fn()
            if custom_path_fn is not None
            else _prompt_custom_wordlist_path(label=label, no_color=no_color, input_fn=input_fn)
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
            f"  {cyn_n}[a]{rst} Browse all {len(all_files)} lists  "
            f"{cyn_n}[/term]{rst} Filter (e.g. /raft)  "
            f"{cyn_n}[p]{rst} Custom path (Tab complete)  "
            f"{red}[q]{rst} Cancel"
        )
        default_hint = " (default: 1)" if (allow_empty_default and displayed) else ""
        prompt_str = f"  Select [1-{len(displayed) or 1} / a / /filter / p / path]{default_hint}: "

        try:
            if input_fn is not None:
                raw = input_fn(prompt_str)
            else:
                raw = _prompt_with_tab_completion(prompt_str, mode="menu", extra_words=all_names)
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
                else _prompt_custom_wordlist_path(label=label, no_color=no_color, input_fn=input_fn)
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

        # Direct path or bundled filename entered straight at prompt (loxs-style fast entry)
        direct = resolve_wordlist_path(ans)
        if direct.is_file():
            entries, sz = count_wordlist_stats(direct)
            tqdm.write(f"{grn}  [✓] Using {label}: {direct} ({entries:,} entries, {sz}){rst}")
            return str(direct)

        tqdm.write(
            f"{red}  [!] Invalid option or file not found: {yel}{ans}{rst}\n"
            f"      Enter 1-{len(displayed) or 1}, 'a' (all), '/keyword' to search, 'p' for custom path, or 'q' to cancel."
        )
