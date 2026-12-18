"""Version metadata and dual-mode safe self-update support for PathPlunderer."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional

APP_NAME = "PathPlunderer"
VERSION = "4.3.1"
AUTHOR = "VICTOR AZARIAH"
REPO_URL = "https://github.com/VictorAzariah/PathPlunderer"

LEGACY_UPDATE_URL = (
    "https://raw.githubusercontent.com/VictorAzariah/PathPlunderer/refs/heads/main/PathPlunderer.py"
)
RELEASE_API_URL = (
    "https://api.github.com/repos/VictorAzariah/PathPlunderer/releases/latest"
)
REMOTE_VERSION_URL = (
    "https://raw.githubusercontent.com/VictorAzariah/PathPlunderer/refs/heads/main/pathplunderer/version.py"
)
UPDATE_ARCHIVE_URL = (
    "https://github.com/VictorAzariah/PathPlunderer/archive/refs/heads/main.zip"
)


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    """Parse dotted numeric version strings such as '4.3' or 'v4.3.1'."""
    cleaned = ver.strip().lstrip("vV")
    parts: list[int] = []
    for piece in cleaned.split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        if digits:
            parts.append(int(digits))
    return tuple(parts)


def _extract_version_from_text(text: str) -> Optional[str]:
    """Extract VERSION assignment value from Python source text."""
    for line in text.splitlines()[:50]:
        stripped = line.strip()
        if stripped.startswith("VERSION") and "=" in stripped:
            rhs = stripped.split("=", 1)[1].strip()
            for quote_char in ('"', "'"):
                if quote_char in rhs:
                    parts = rhs.split(quote_char)
                    if len(parts) >= 2 and parts[1].strip():
                        return parts[1].strip()
    return None


def _find_package_root(extract_dir: Path) -> Optional[Path]:
    """Locate the directory containing both PathPlunderer.py and pathplunderer/."""
    candidates = [extract_dir] + [p for p in extract_dir.iterdir() if p.is_dir()]
    for cand in candidates:
        if (cand / "PathPlunderer.py").is_file() and (cand / "pathplunderer" / "__init__.py").is_file():
            return cand
    return None


def _is_pip_installed(pkg_dir: Path, install_root: Optional[Path] = None) -> bool:
    """Detect whether PathPlunderer is running as a non-editable pip/setup.py site-packages install."""
    if install_root is not None:
        return False
    parts_low = {p.lower() for p in pkg_dir.parts}
    if "site-packages" in parts_low or "dist-packages" in parts_low:
        return not (pkg_dir.parent / "PathPlunderer.py").is_file()
    return not (pkg_dir.parent / "PathPlunderer.py").is_file()


def _fetch_remote_version(
    version_url: str,
    release_api_url: str = RELEASE_API_URL,
    legacy_url: str = LEGACY_UPDATE_URL,
) -> tuple[Optional[str], bool]:
    """Fetch remote version string and whether remote is legacy single-file."""
    try:
        with urllib.request.urlopen(version_url, timeout=15) as resp:
            if resp.status == 200:
                text = resp.read().decode("utf-8", errors="replace")
                ver = _extract_version_from_text(text)
                if ver:
                    return ver, False
    except Exception:
        pass

    try:
        with urllib.request.urlopen(release_api_url, timeout=15) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                tag = payload.get("tag_name") or ""
                if tag:
                    return tag.lstrip("vV"), False
    except Exception:
        pass

    # Fallback probe against legacy single-file PathPlunderer.py so v4.2 isn't fetched as a 40MB zip
    if legacy_url:
        try:
            with urllib.request.urlopen(legacy_url, timeout=15) as resp:
                if resp.status == 200:
                    head = resp.read(4096).decode("utf-8", errors="replace")
                    ver = _extract_version_from_text(head)
                    if ver:
                        return ver, True
        except Exception:
            pass

    return None, False


def _try_git_update(root: Path) -> Optional[bool]:
    """Update via `git pull --ff-only` if `root` is a clean git repository."""
    if not (root / ".git").exists():
        return None
    git_bin = shutil.which("git")
    if not git_bin:
        return None
    try:
        status_proc = subprocess.run(
            [git_bin, "-C", str(root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if status_proc.returncode == 0 and status_proc.stdout.strip():
            print(
                "  [UPDATE] Local git working tree has uncommitted modifications — "
                "refusing to overwrite. Commit or stash changes before updating."
            )
            return False

        pull_proc = subprocess.run(
            [git_bin, "-C", str(root), "pull", "--ff-only"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if pull_proc.returncode == 0:
            out = (pull_proc.stdout or "").strip()
            if "Already up to date" in out:
                print("  [UPDATE] Already up to date.")
            else:
                print(f"  [UPDATE] ✓ Updated via git pull — restart PathPlunderer.")
            return True
    except Exception:
        return None
    return None


def _update_pip_installation(src_root: Path, remote_ver: Optional[str]) -> bool:
    """Upgrade a setup.py/pip-installed PathPlunderer environment from an extracted archive."""
    if not ((src_root / "setup.py").is_file() or (src_root / "pyproject.toml").is_file()):
        print("  [UPDATE] Update archive lacks setup.py/pyproject.toml — cannot upgrade package install.")
        return False

    base_flags: list[str] = ["--break-system-packages"] if sys.platform.startswith("linux") else []

    def _run_pip(extra_flags: list[str]) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, "-m", "pip", "install", "--upgrade", *extra_flags, str(src_root)]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=180)

    proc = _run_pip([*base_flags, "--no-build-isolation"])
    if proc.returncode != 0:
        err_low = ((proc.stderr or "") + "\n" + (proc.stdout or "")).lower()
        retry_flags = list(base_flags)
        if "no such option: --break-system-packages" in err_low and "--break-system-packages" in retry_flags:
            retry_flags.remove("--break-system-packages")
        elif ("externally-managed-environment" in err_low or "break-system-packages" in err_low) and "--break-system-packages" not in retry_flags:
            retry_flags.append("--break-system-packages")
        if "permission" in err_low or "access is denied" in err_low:
            retry_flags.append("--user")
        proc = _run_pip(retry_flags)

    if proc.returncode == 0:
        ver_label = remote_ver or "latest"
        print(f"  [UPDATE] ✓ Updated installed package to v{ver_label} — restart PathPlunderer.")
        return True

    stderr_txt = (proc.stderr or proc.stdout or "").strip()
    if "winerror 5" in stderr_txt.lower() or "being used by another process" in stderr_txt.lower():
        print(
            "  [UPDATE] Windows locked the running pathplunderer.exe executable during self-upgrade.\n"
            f"           Run instead:  \"{sys.executable}\" -m pathplunderer --update"
        )
    else:
        print(f"  [UPDATE] pip upgrade failed:\n{stderr_txt[:400]}")
    return False


def _do_self_update(
    install_root: Optional[Path] = None,
    archive_url: str = UPDATE_ARCHIVE_URL,
    version_url: str = REMOTE_VERSION_URL,
    release_api_url: str = RELEASE_API_URL,
    legacy_url: str = LEGACY_UPDATE_URL,
) -> bool:
    """Safely update PathPlunderer for both direct source checkouts and setup.py/pip installs.

    - Checks remote version first (no unnecessary archive download when up to date).
    - Refuses legacy single-file payloads without corrupting modular files.
    - Supports direct source folders (`PathPlunderer.py` + `pathplunderer/`), git repos,
      and `setup.py`/`pip`-installed environments.
    """
    pkg_dir = Path(__file__).resolve().parent
    is_pkg_install = _is_pip_installed(pkg_dir, install_root=install_root)
    root = (install_root or pkg_dir.parent).resolve()
    print("  [UPDATE] Checking for updates from GitHub...")

    remote_ver, is_legacy = _fetch_remote_version(
        version_url=version_url,
        release_api_url=release_api_url,
        legacy_url=legacy_url,
    )

    if remote_ver is not None:
        print(f"  [UPDATE] Local: v{VERSION}  →  Remote: v{remote_ver}")
        local_t = _parse_version_tuple(VERSION)
        remote_t = _parse_version_tuple(remote_ver)
        if remote_ver == VERSION or (local_t and remote_t and remote_t <= local_t):
            print("  [UPDATE] Already up to date.")
            return True
        if is_legacy:
            print(
                "  [UPDATE] Refused legacy single-file update: v4.3 uses a modular "
                "package layout and overwriting PathPlunderer.py alone would corrupt "
                "the installation."
            )
            return False

    # Direct git clone update (when install_root not overridden and .git exists)
    if not is_pkg_install and install_root is None:
        git_result = _try_git_update(root)
        if git_result is not None:
            return git_result

    try:
        with urllib.request.urlopen(archive_url, timeout=30) as resp:
            if resp.status != 200:
                print(f"  [UPDATE] HTTP {resp.status} — could not fetch modular update archive.")
                return False
            content = resp.read()
    except Exception as exc:
        print(f"  [UPDATE] Failed to fetch update archive: {exc}")
        return False

    if not zipfile.is_zipfile(io.BytesIO(content)):
        legacy_ver = _extract_version_from_text(content.decode("utf-8", errors="replace"))
        if legacy_ver is not None or b"PathPlunderer" in content[:4096]:
            print(
                "  [UPDATE] Refused legacy single-file update: v4.3 uses a modular "
                "package layout and overwriting PathPlunderer.py alone would corrupt "
                "the installation. Use 'git pull' or download the full v4.3+ release archive."
            )
        else:
            print("  [UPDATE] Downloaded payload is not a valid release zip archive — aborting.")
        return False

    with tempfile.TemporaryDirectory(prefix="pp_update_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        extract_dir = tmp_dir / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            for member in zf.infolist():
                target_path = (extract_dir / member.filename).resolve()
                if not str(target_path).startswith(str(extract_dir.resolve())):
                    print("  [UPDATE] Aborted: unsafe path detected inside update archive.")
                    return False
            zf.extractall(extract_dir)

        src_root = _find_package_root(extract_dir)
        if src_root is None:
            print(
                "  [UPDATE] Refused update: archive does not contain a complete modular "
                "PathPlunderer layout (PathPlunderer.py + pathplunderer/)."
            )
            return False

        pkg_ver_file = src_root / "pathplunderer" / "version.py"
        if pkg_ver_file.is_file():
            archive_ver = _extract_version_from_text(
                pkg_ver_file.read_text(encoding="utf-8", errors="replace")
            )
            if archive_ver:
                remote_ver = archive_ver
                local_t = _parse_version_tuple(VERSION)
                remote_t = _parse_version_tuple(remote_ver)
                if remote_ver == VERSION or (local_t and remote_t and remote_t <= local_t):
                    print(f"  [UPDATE] Local: v{VERSION}  →  Remote: v{remote_ver}")
                    print("  [UPDATE] Already up to date.")
                    return True

        if is_pkg_install:
            return _update_pip_installation(src_root, remote_ver)

        backup_dir = tmp_dir / "rollback"
        backup_dir.mkdir(parents=True, exist_ok=True)
        launcher_dst = root / "PathPlunderer.py"
        pkg_dst = root / "pathplunderer"
        if launcher_dst.exists():
            shutil.copy2(launcher_dst, backup_dir / "PathPlunderer.py")
        if pkg_dst.exists():
            shutil.copytree(pkg_dst, backup_dir / "pathplunderer")

        try:
            shutil.copy2(src_root / "PathPlunderer.py", launcher_dst)
            if pkg_dst.exists():
                shutil.rmtree(pkg_dst)
            shutil.copytree(src_root / "pathplunderer", pkg_dst)
            for optional_file in ("setup.py", "pyproject.toml", "MANIFEST.in", "requirements.txt", "README.md", "CHANGELOG.md"):
                opt_src = src_root / optional_file
                if opt_src.is_file():
                    shutil.copy2(opt_src, root / optional_file)
            wl_src = src_root / "Wordlists"
            if wl_src.is_dir():
                wl_dst = root / "Wordlists"
                wl_dst.mkdir(parents=True, exist_ok=True)
                for wl_file in wl_src.iterdir():
                    if wl_file.is_file():
                        shutil.copy2(wl_file, wl_dst / wl_file.name)
        except Exception as exc:
            print(f"  [UPDATE] Error applying update ({exc}); rolling back...")
            if (backup_dir / "PathPlunderer.py").exists():
                shutil.copy2(backup_dir / "PathPlunderer.py", launcher_dst)
            if (backup_dir / "pathplunderer").exists():
                if pkg_dst.exists():
                    shutil.rmtree(pkg_dst)
                shutil.copytree(backup_dir / "pathplunderer", pkg_dst)
            return False

    ver_label = remote_ver or "latest"
    print(f"  [UPDATE] ✓ Updated to v{ver_label} — restart PathPlunderer.")
    return True
