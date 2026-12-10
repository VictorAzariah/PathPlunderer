"""Setuptools packaging configuration for PathPlunderer."""

from __future__ import annotations

from pathlib import Path
from setuptools import find_packages, setup

ROOT = Path(__file__).resolve().parent
README = (ROOT / "README.md").read_text(encoding="utf-8", errors="replace") if (ROOT / "README.md").is_file() else ""

# Read VERSION cleanly without importing runtime dependencies
VERSION = "4.3"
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
]

setup(
    name="pathplunderer",
    version=VERSION,
    author="Victor Azariah",
    description="Web directory & file recon, live recursive crawler, subdomain, vhost, fuzz, cloud & xmlrpc scanner",
    long_description=README,
    long_description_content_type="text/markdown",
    url="https://github.com/VictorAzariah/PathPlunderer",
    license="Apache-2.0",
    packages=find_packages(include=["pathplunderer", "pathplunderer.*"]),
    include_package_data=True,
    data_files=[("share/pathplunderer/Wordlists", wordlist_files)] if wordlist_files else [],
    install_requires=requirements,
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
