"""Passive JavaScript library and framework version detection.

Detects versions of common frontend libraries/frameworks (jQuery, Angular, AngularJS,
React, React DOM, Next.js, Nuxt, Vue, Bootstrap, Lodash, Moment.js, Axios, Popper.js,
D3.js, Chart.js, Handlebars, DOMPurify, CryptoJS, Socket.IO, Three.js, Underscore,
Backbone, Ember, Svelte, Solid, Alpine.js, HTMX, DataTables, TinyMCE, CKEditor,
Select2, Slick, Swiper, Marked, Highlight.js, PDF.js, Leaflet, Modernizr, Zepto, etc.)
from already-fetched responses, HTML markers, CDN URLs, banners, runtime version
properties, package.json, and source-map paths/content.

Zero extra HTTP requests. Tracks exact source file, 1-based line number, and method.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

_SEMVER = r"(\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?)"
_MAX_BODY_BYTES = 1_500_000

# (display_name, compiled_regex) for JS/CSS banner & runtime-property signatures
_BANNER_AND_PROP_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str, str], ...] = (
    # jQuery ecosystem
    ("jQuery UI", re.compile(rf"(?i)jQuery\s+UI(?:\s*-\s*|\s+)v?{_SEMVER}"), "banner", "high"),
    ("jQuery Migrate", re.compile(rf"(?i)jQuery\s+Migrate(?:\s*-\s*|\s+)v?{_SEMVER}"), "banner", "high"),
    ("jQuery", re.compile(rf"(?i)jQuery\s+(?:JavaScript\s+Library\s+)?v{_SEMVER}"), "banner", "high"),
    ("jQuery", re.compile(rf"""(?i)(?:jquery|fn\.jquery)\s*[:=]\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    # Angular / AngularJS
    ("AngularJS", re.compile(rf"(?i)AngularJS\s+v?{_SEMVER}"), "banner", "high"),
    ("AngularJS", re.compile(rf"""(?i)angular\.version\s*=\s*\{{[^}}]{{0,120}}\bfull\s*:\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    ("Angular", re.compile(rf"""(?i)@angular/core\s*@\s*{_SEMVER}"""), "banner", "high"),
    ("Angular", re.compile(rf"""new\s+Version\(\s*["']{_SEMVER}["']\s*\)"""), "runtime_prop", "medium"),
    # React / React DOM
    ("React DOM", re.compile(rf"(?i)react-dom(?:\.production\.min\.js|\.development\.js)?\s+v?{_SEMVER}"), "banner", "high"),
    ("React", re.compile(rf"(?i)\bReact(?:\.production\.min\.js|\.development\.js)?\s+v{_SEMVER}"), "banner", "high"),
    ("React", re.compile(rf"""reconcilerVersion\s*[:=]\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    # Next.js / Nuxt
    ("Next.js", re.compile(rf"""(?i)(?:window\.next|self\.next)\s*=\s*\{{[^}}]{{0,80}}\bversion\s*:\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    ("Next.js", re.compile(rf"""(?i)next\.js\s+v?{_SEMVER}"""), "banner", "high"),
    ("Nuxt.js", re.compile(rf"""(?i)nuxt(?:\.js)?\s+v?{_SEMVER}"""), "banner", "high"),
    # Vue.js
    ("Vue.js", re.compile(rf"(?i)Vue\.js\s+v{_SEMVER}"), "banner", "high"),
    ("Vue.js", re.compile(rf"""(?i)\bVue\.version\s*=\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    # UI / Utility libraries
    ("Bootstrap", re.compile(rf"(?i)Bootstrap\s+(?:v|version\s+){_SEMVER}"), "banner", "high"),
    ("Lodash", re.compile(rf"(?i)Lodash\s+(?:<[^>]+>\s*)?(?:version\s+)?v?{_SEMVER}"), "banner", "high"),
    ("Moment.js", re.compile(rf"(?i)moment\.js\s+(?:version\s*:?\s*)?v?{_SEMVER}"), "banner", "high"),
    ("Moment.js", re.compile(rf"""(?i)\bmoment\.version\s*=\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    ("Axios", re.compile(rf"(?i)\baxios\s+v{_SEMVER}"), "banner", "high"),
    ("Popper.js", re.compile(rf"(?i)@popperjs/core\s*@\s*v?{_SEMVER}"), "banner", "high"),
    ("D3.js", re.compile(rf"(?i)\bd3(?:\.js)?\s+v{_SEMVER}"), "banner", "high"),
    ("Chart.js", re.compile(rf"(?i)Chart\.js\s+v?{_SEMVER}"), "banner", "high"),
    ("Handlebars", re.compile(rf"(?i)handlebars\s+v{_SEMVER}"), "banner", "high"),
    ("Handlebars", re.compile(rf"""(?i)Handlebars\.VERSION\s*=\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    ("DOMPurify", re.compile(rf"(?i)DOMPurify\s+v?{_SEMVER}"), "banner", "high"),
    ("DOMPurify", re.compile(rf"""(?i)DOMPurify\.version\s*=\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    ("CryptoJS", re.compile(rf"(?i)CryptoJS\s+v{_SEMVER}"), "banner", "high"),
    ("Socket.IO", re.compile(rf"(?i)Socket\.IO\s+v{_SEMVER}"), "banner", "high"),
    ("Three.js", re.compile(rf"(?i)three\.js\s+r?{_SEMVER}"), "banner", "high"),
    ("Underscore.js", re.compile(rf"(?i)Underscore\.js\s+v?{_SEMVER}"), "banner", "high"),
    ("Backbone.js", re.compile(rf"(?i)Backbone\.js\s+v?{_SEMVER}"), "banner", "high"),
    ("Ember.js", re.compile(rf"(?i)Ember\.js\s+v?{_SEMVER}"), "banner", "high"),
    ("Alpine.js", re.compile(rf"(?i)Alpine\.js\s+v?{_SEMVER}"), "banner", "high"),
    ("HTMX", re.compile(rf"""(?i)htmx\.version\s*=\s*["']{_SEMVER}["']"""), "runtime_prop", "high"),
    ("DataTables", re.compile(rf"(?i)DataTables\s+v?{_SEMVER}"), "banner", "high"),
    ("TinyMCE", re.compile(rf"(?i)TinyMCE\s+(?:version\s+)?v?{_SEMVER}"), "banner", "high"),
    ("CKEditor", re.compile(rf"(?i)CKEditor\s*(?:\d+\s+)?v?{_SEMVER}"), "banner", "high"),
    ("Select2", re.compile(rf"(?i)Select2\s+v?{_SEMVER}"), "banner", "high"),
    ("Slick", re.compile(rf"(?i)slick\s+v?{_SEMVER}"), "banner", "medium"),
    ("Swiper", re.compile(rf"(?i)Swiper\s+v?{_SEMVER}"), "banner", "high"),
    ("Marked", re.compile(rf"(?i)marked\s+v{_SEMVER}"), "banner", "high"),
    ("Highlight.js", re.compile(rf"(?i)Highlight\.js\s+v?{_SEMVER}"), "banner", "high"),
    ("PDF.js", re.compile(rf"(?i)pdf\.js\s+v?{_SEMVER}"), "banner", "high"),
    ("Leaflet", re.compile(rf"(?i)Leaflet\s+v?{_SEMVER}"), "banner", "high"),
    ("Modernizr", re.compile(rf"(?i)Modernizr\s+v?{_SEMVER}"), "banner", "high"),
    ("Zepto", re.compile(rf"(?i)Zepto\s+v?{_SEMVER}"), "banner", "high"),
    ("Svelte", re.compile(rf"(?i)svelte\s+v{_SEMVER}"), "banner", "high"),
    ("Core-js", re.compile(rf"(?i)core-js\s+v?{_SEMVER}"), "banner", "high"),
    ("Prototype", re.compile(rf"(?i)Prototype\s+JavaScript\s+framework,\s+version\s+{_SEMVER}"), "banner", "high"),
    ("MooTools", re.compile(rf"(?i)MooTools\s+(?:Core\s+)?v?{_SEMVER}"), "banner", "high"),
    ("YUI", re.compile(rf"(?i)\bYUI\s+{_SEMVER}"), "banner", "high"),
    ("Dojo", re.compile(rf"(?i)Dojo\s+Toolkit\s+v?{_SEMVER}"), "banner", "high"),
    ("SweetAlert2", re.compile(rf"(?i)sweetalert2\s+v?{_SEMVER}"), "banner", "high"),
    ("Tailwind CSS", re.compile(rf"(?i)tailwindcss\s+v{_SEMVER}"), "banner", "high"),
)

# Filename / CDN path / npm-scoped package mapping
_PACKAGE_DISPLAY_MAP: Dict[str, str] = {
    "jquery": "jQuery",
    "jquery-ui": "jQuery UI",
    "jquery-migrate": "jQuery Migrate",
    "angular": "AngularJS",
    "angularjs": "AngularJS",
    "@angular/core": "Angular",
    "react": "React",
    "react-dom": "React DOM",
    "next": "Next.js",
    "nuxt": "Nuxt.js",
    "vue": "Vue.js",
    "bootstrap": "Bootstrap",
    "lodash": "Lodash",
    "moment": "Moment.js",
    "axios": "Axios",
    "popper.js": "Popper.js",
    "@popperjs/core": "Popper.js",
    "d3": "D3.js",
    "chart.js": "Chart.js",
    "chartjs": "Chart.js",
    "handlebars": "Handlebars",
    "dompurify": "DOMPurify",
    "crypto-js": "CryptoJS",
    "socket.io": "Socket.IO",
    "socket.io-client": "Socket.IO",
    "three": "Three.js",
    "underscore": "Underscore.js",
    "backbone": "Backbone.js",
    "ember": "Ember.js",
    "alpinejs": "Alpine.js",
    "htmx.org": "HTMX",
    "htmx": "HTMX",
    "datatables": "DataTables",
    "datatables.net": "DataTables",
    "tinymce": "TinyMCE",
    "ckeditor": "CKEditor",
    "select2": "Select2",
    "slick-carousel": "Slick",
    "swiper": "Swiper",
    "marked": "Marked",
    "highlight.js": "Highlight.js",
    "pdfjs-dist": "PDF.js",
    "leaflet": "Leaflet",
    "modernizr": "Modernizr",
    "zepto": "Zepto",
    "svelte": "Svelte",
    "solid-js": "SolidJS",
    "core-js": "Core-js",
    "sweetalert2": "SweetAlert2",
    "tailwindcss": "Tailwind CSS",
}

_FILENAME_LIB_NAMES = "|".join(
    sorted(
        (re.escape(k.replace("@", "").replace("/", "-")) for k in _PACKAGE_DISPLAY_MAP if "/" not in k),
        key=len,
        reverse=True,
    )
)
_URL_PKG_VERSION_RE = re.compile(
    rf"(?i)(?:(?P<pkg>@(?:angular|popperjs)/[a-z0-9.\-]+)|(?<![a-z0-9])(?P<name>{_FILENAME_LIB_NAMES}))(?:[@/\-]|(?:\.min)?[-@])v?{_SEMVER}(?=$|[/?#&\"'\s).,;:])"
)
_HTML_NG_VERSION_RE = re.compile(rf"""(?i)\bng-version\s*=\s*["']{_SEMVER}["']""")
_HTML_META_GEN_RE = re.compile(
    r"""(?i)<meta\b[^>]{0,300}\bname\s*=\s*["']generator["'][^>]{0,300}\bcontent\s*=\s*["'](?P<content>[^"']{1,120})["']"""
)
_HTML_ASSET_URL_RE = re.compile(
    r"""(?i)\b(?:src|href)\s*=\s*["'](?P<url>[^"'\r\n]{1,400}\.(?:js|mjs|cjs|css)(?:\?[^"'\r\n]*)?)["']"""
)
_META_LIB_RE = re.compile(rf"(?i)\b(Next\.js|Nuxt(?:\.js)?|Angular|Vue\.js|Svelte|WordPress|React|Bootstrap)\s+v?{_SEMVER}")
_SOURCEMAP_NODE_MOD_RE = re.compile(
    rf"(?i)node_modules/(?P<pkg>(?:@[a-z0-9\-_.]+/)?[a-z0-9\-_.]+)@{_SEMVER}"
)
_NEXT_BUILD_VER_RE = re.compile(rf"""(?i)"buildId"\s*:\s*"[^"]+"[^}}]{{0,400}}"next"\s*:\s*"{_SEMVER}" """)
_NEXT_VER_KV_RE = re.compile(rf"""(?i)"next"\s*:\s*["']\^?~?{_SEMVER}["']""")
_REACT_EXPORTS_VER_RE = re.compile(rf"""(?i)\bexports\.version\s*=\s*["']{_SEMVER}["']""")


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _clean_version(ver: str) -> Optional[str]:
    v = ver.strip().lstrip("v^~")
    if not v or v in ("0.0.0", "0.0"):
        return None
    parts = v.split("-")[0].split(".")
    if len(parts) < 2:
        return None
    if not all(p.isdigit() and len(p) <= 5 for p in parts[:3]):
        return None
    # Reject calendar dates accidentally matched like 2024.01.15
    if int(parts[0]) >= 1990:
        return None
    return v


def _display_name(raw_pkg: str) -> Optional[str]:
    low = raw_pkg.lower().strip()
    if low in _PACKAGE_DISPLAY_MAP:
        return _PACKAGE_DISPLAY_MAP[low]
    if low.endswith(".js") and low[:-3] in _PACKAGE_DISPLAY_MAP:
        return _PACKAGE_DISPLAY_MAP[low[:-3]]
    return None


def _source_provenance(
    source_url: str,
    provenance_map: Optional[Dict[str, Dict[str, Any]]],
) -> Tuple[bool, str, str]:
    prov = (provenance_map or {}).get(source_url, {})
    from_sm = bool(prov.get("from_source_map"))
    orig_path = str(prov.get("original_source_path") or "")
    if not from_sm and " -> " in source_url:
        _map_part, _, orig_part = source_url.partition(" -> ")
        if orig_part.strip():
            from_sm = True
            orig_path = orig_part.strip()
    src_file = orig_path if orig_path else (urlparse(source_url).path.rsplit("/", 1)[-1] or source_url)
    return from_sm, orig_path, src_file


def _make_entry(
    *,
    library: str,
    version: str,
    source_url: str,
    line: int,
    method: str,
    confidence: str,
    provenance_map: Optional[Dict[str, Dict[str, Any]]],
) -> Dict[str, Any]:
    from_sm, orig_path, src_file = _source_provenance(source_url, provenance_map)
    return {
        "library": library,
        "version": version,
        "url": source_url,
        "source_file": src_file,
        "line": max(1, int(line)),
        "detection_method": method,
        "confidence": confidence,
        "from_source_map": from_sm,
        "original_source_path": orig_path,
    }


def detect_js_library_versions(
    source_url: str,
    body: str = "",
    *,
    secret_provenance: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Detect JS library & framework versions in one URL/file body, preserving exact file & line."""
    findings: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str]] = set()
    _, _, src_file = _source_provenance(source_url, secret_provenance)

    def _add(lib: str, raw_ver: str, line: int, method: str, conf: str) -> None:
        ver = _clean_version(raw_ver)
        if not ver:
            return
        # Guard Angular vs AngularJS version confusion (Angular 1.x is AngularJS; 2+ is Angular)
        if lib == "Angular" and ver.startswith("1."):
            lib = "AngularJS"
        key = (lib.lower(), ver, src_file.lower())
        if key in seen:
            return
        seen.add(key)
        findings.append(
            _make_entry(
                library=lib,
                version=ver,
                source_url=source_url,
                line=line,
                method=method,
                confidence=conf,
                provenance_map=secret_provenance,
            )
        )

    # 1. URL / filename itself (e.g. /assets/jquery-3.6.0.min.js or /npm/react@18.2.0/...)
    url_to_check = source_url.split(" -> ", 1)[1] if " -> " in source_url else source_url
    for m in _URL_PKG_VERSION_RE.finditer(url_to_check):
        raw_name = m.group("pkg") or m.group("name") or ""
        lib = _display_name(raw_name)
        if lib:
            _add(lib, m.group(3), 1, "filename", "high")

    if not body or not isinstance(body, str):
        return findings

    text = body[:_MAX_BODY_BYTES]
    low_head = text.lstrip()[:120].lower()

    # 2. HTML attributes, meta generator & CDN script/stylesheet references (checked before banners for exact method)
    if "<" in text and ("ng-version" in text.lower() or "<meta" in text.lower() or "<script" in text.lower() or "<link" in text.lower()):
        for m in _HTML_NG_VERSION_RE.finditer(text):
            _add("Angular", m.group(1), _line_number(text, m.start()), "html_attr", "high")

        for mm in _HTML_META_GEN_RE.finditer(text):
            gen_txt = mm.group("content")
            for lm in _META_LIB_RE.finditer(gen_txt):
                raw_lib = lm.group(1)
                if raw_lib.lower() == "wordpress":
                    continue  # Handled separately by --wp-detect
                disp = _display_name(raw_lib) or raw_lib
                _add(disp, lm.group(2), _line_number(text, mm.start()), "meta_generator", "high")

        for am in _HTML_ASSET_URL_RE.finditer(text):
            asset_url = am.group("url")
            ln = _line_number(text, am.start())
            for um in _URL_PKG_VERSION_RE.finditer(asset_url):
                raw_name = um.group("pkg") or um.group("name") or ""
                lib = _display_name(raw_name)
                if lib:
                    _add(lib, um.group(3), ln, "cdn_url", "high")

    # 3. Banner comments & runtime version properties (high confidence)
    for lib, pat, method, conf in _BANNER_AND_PROP_PATTERNS:
        for m in pat.finditer(text):
            _add(lib, m.group(1), _line_number(text, m.start()), method, conf)

    # 4. Context-gated React/ReactDOM exports.version (only when React markers appear nearby)
    if "react" in text.lower() and ("reactelement" in text.lower() or "createelement" in text.lower() or "__secret_internals_do_not_use" in text.lower()):
        for m in _REACT_EXPORTS_VER_RE.finditer(text):
            win = text[max(0, m.start() - 300) : min(len(text), m.end() + 300)].lower()
            if "react" in win or "reconciler" in win:
                lib = "React DOM" if "react-dom" in src_file.lower() or "reactdom" in win else "React"
                _add(lib, m.group(1), _line_number(text, m.start()), "runtime_prop", "medium")

    # 5. package.json / package-lock.json dependency manifests
    if low_head.startswith("{") and ('"dependencies"' in text or '"devdependencies"' in text.lower() or '"name"' in text):
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, dict):
            pkg_name = data.get("name")
            pkg_ver = data.get("version")
            if isinstance(pkg_name, str) and isinstance(pkg_ver, str):
                disp = _display_name(pkg_name)
                if disp:
                    km = re.search(rf'"version"\s*:\s*"{re.escape(pkg_ver)}"', text)
                    _add(disp, pkg_ver, _line_number(text, km.start()) if km else 1, "package_json", "high")
            for sec in ("dependencies", "devDependencies", "peerDependencies"):
                deps = data.get(sec)
                if not isinstance(deps, dict):
                    continue
                for dep_name, dep_val in deps.items():
                    disp = _display_name(str(dep_name))
                    if not disp:
                        continue
                    ver_str = dep_val if isinstance(dep_val, str) else (dep_val.get("version") if isinstance(dep_val, dict) else None)
                    if isinstance(ver_str, str):
                        km = re.search(rf'"{re.escape(str(dep_name))}"\s*:', text)
                        _add(disp, ver_str, _line_number(text, km.start()) if km else 1, "package_json", "high")

    return findings


def detect_js_versions_from_sourcemap_paths(
    map_url: str,
    sources: Iterable[str],
) -> List[Dict[str, Any]]:
    """Infer JS package versions from source-map ``sources`` paths like ``node_modules/react@18.2.0/...``."""
    findings: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    prov = {map_url: {"from_source_map": True, "original_source_path": ""}}
    for sp in sources:
        if not sp or not isinstance(sp, str):
            continue
        for m in _SOURCEMAP_NODE_MOD_RE.finditer(sp):
            lib = _display_name(m.group("pkg"))
            ver = _clean_version(m.group(2))
            if not lib or not ver:
                continue
            if lib == "Angular" and ver.startswith("1."):
                lib = "AngularJS"
            key = (lib.lower(), ver)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _make_entry(
                    library=lib,
                    version=ver,
                    source_url=f"{map_url} -> {sp}",
                    line=1,
                    method="sourcemap_path",
                    confidence="high",
                    provenance_map=prov,
                )
            )
    return findings


def summarize_js_versions(findings: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize unique JS libraries/versions for the [JS Library Versions] block."""
    by_lib: Counter[str] = Counter()
    unique_pairs: Set[Tuple[str, str]] = set()
    total = 0
    for f in findings:
        total += 1
        lib = str(f.get("library") or "")
        ver = str(f.get("version") or "")
        if lib and ver:
            unique_pairs.add((lib, ver))
            by_lib[lib] += 1
    return {
        "total_occurrences": total,
        "unique_library_versions": len(unique_pairs),
        "by_library": dict(sorted(by_lib.items())),
    }
