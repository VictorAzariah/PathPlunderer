"""Setuptools packaging configuration for PathPlunderer."""

from __future__ import annotations

import shutil
from pathlib import Path
from setuptools import find_packages, setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent


class BuildPyWithWordlists(build_py):
    """Copy bundled Wordlists/ inside pathplunderer/ during build so installed runs work from any directory."""

    def run(self) -> None:
        super().run()
        src_wl = ROOT / "Wordlists"
        if src_wl.is_dir():
            dst_wl = Path(self.build_lib) / "pathplunderer" / "Wordlists"
            dst_wl.mkdir(parents=True, exist_ok=True)
            for item in src_wl.iterdir():
                if item.is_file():
                    shutil.copy2(item, dst_wl / item.name)
README = (ROOT / "README.md").read_text(encoding="utf-8", errors="replace") if (ROOT / "README.md").is_file() else ""

# Read VERSION cleanly without importing runtime dependencies
VERSION = "4.4.0"
ver_file = ROOT / "pathplunderer" / "version.py"
if ver_file.is_file():
    for line in ver_file.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip().startswith("VERSION") and "=" in line:
            VERSION = line.split("=", 1)[1].strip().strip("\"'")
            break

# Include Wordlists/*.txt in data_files so pip / setup.py installs find default wordlists on Linux & Windows
wordlist_files = sorted(
    str(p.relative_to(ROOT).as_posix())
    for p in (ROOT / "Wordlists").glob("*")
    if p.is_file()
) if (ROOT / "Wordlists").is_dir() else []

requirements = [
    line.strip()
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.strip().startswith("#")
] if (ROOT / "requirements.txt").is_file() else [
    "colorama>=0.4.6",
    "requests>=2.28",
    "tqdm>=4.64",
    "dnspython>=2.3",
    "urllib3>=1.26.16",
    "prompt_toolkit>=3.0",
]

setup(
    name="pathplunderer",
    version=VERSION,
    author="Victor Azariah",
    description="Multi-mode web security & recon CLI for directory brute-forcing, live crawling, headless browser Sources & source-map discovery, secrets scanning, passive vuln-param audit, JS version detection, subdomain/vhost enum, fuzzing, 403 bypass, and cloud testing",
    keywords=[
        "web-security",
        "reconnaissance",
        "directory-bruteforce",
        "web-crawler",
        "secret-scanning",
        "vulnerability-scanner",
        "parameter-discovery",
        "js-version-detection",
        "headless-browser",
        "chrome-devtools-protocol",
        "source-maps",
        "subdomain-enumeration",
        "vhost",
        "fuzzing",
        "403-bypass",
        "cloud-security",
        "bug-bounty",
        "penetration-testing",
    ],
    long_description=README,
    long_description_content_type="text/markdown",
    url="https://github.com/VictorAzariah/PathPlunderer",
    license="Apache-2.0",
    packages=find_packages(include=["pathplunderer", "pathplunderer.*"]),
    include_package_data=True,
    cmdclass={"build_py": BuildPyWithWordlists},
    data_files=[("share/pathplunderer/Wordlists", wordlist_files)] if wordlist_files else [],
    install_requires=requirements,
    extras_require={
        "tui": ["prompt_toolkit>=3.0"],
        "browser": ["playwright>=1.40"],
    },
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "pathplunderer=pathplunderer.cli:main",
        ],
    },
    classifiers=[
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: Apache Software License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Topic :: Security",
    ],
)
