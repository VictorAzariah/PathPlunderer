"""Passive vulnerable-parameter discovery and heuristic risk classification.

Strictly passive: inspects already-collected URLs, HTML forms, JavaScript/TypeScript
HTTP calls, OpenAPI/Swagger documents, and recovered source-map content (plus any
parameters found by ``--param-mine``) to flag candidate parameter names by HTTP
method and potential vulnerability class. Never sends exploit payloads or extra
HTTP requests.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse

from ...core.url_utils import same_origin

MAX_PARAM_AUDIT_BODY_BYTES = 1_500_000

# Ordered display categories for summaries and output
VULN_PARAM_CATEGORIES: Tuple[str, ...] = (
    "XSS",
    "SQLi",
    "SSRF",
    "LFI/Path Traversal",
    "Open Redirect",
    "IDOR/BOLA",
    "CMDi",
    "SSTI",
    "Auth/Privilege",
)

# Exact normalized parameter names (high/medium specificity)
_CATEGORY_EXACT: Dict[str, Tuple[frozenset[str], frozenset[str]]] = {
    # category: (strong_exact, secondary_exact)
    "XSS": (
        frozenset({
            "q", "query", "search", "keyword", "keywords", "term", "msg", "message",
            "comment", "comments", "html", "markup", "callback", "jsonp", "error",
            "err", "notice", "alert", "bio", "review", "feedback", "nickname",
            "display_name", "displayname", "subject", "title", "greeting",
        }),
        frozenset({
            "s", "text", "body", "content", "label", "desc", "description", "note",
            "notes", "name", "nick", "username", "tab", "section", "preview",
        }),
    ),
    "SQLi": (
        frozenset({
            "id", "uid", "pid", "cid", "oid", "gid", "user_id", "userid", "account_id",
            "item_id", "product_id", "order_id", "post_id", "article_id", "category_id",
            "cat", "sort", "sort_by", "sortby", "order_by", "orderby", "group_by",
            "groupby", "where", "select", "column", "col", "table", "query", "filter",
            "limit", "offset",
        }),
        frozenset({
            "q", "search", "order", "dir", "category", "field", "row", "rows", "num",
            "page", "email", "user", "username", "login", "report", "sku", "code", "ref",
        }),
    ),
    "SSRF": (
        frozenset({
            "url", "uri", "webhook", "webhook_url", "callback_url", "callback_uri",
            "proxy", "proxy_url", "fetch", "fetch_url", "feed", "rss", "image_url",
            "img_url", "avatar_url", "icon_url", "import_url", "api_url", "base_url",
            "endpoint", "target_url", "dest_url", "destination_url", "remote", "remote_url",
            "redirect_uri",
        }),
        frozenset({
            "link", "href", "src", "source", "dest", "destination", "target", "host",
            "hostname", "domain", "site", "origin", "load", "download_url", "pdf_url",
        }),
    ),
    "LFI/Path Traversal": (
        frozenset({
            "file", "filename", "file_name", "filepath", "file_path", "path", "doc",
            "document", "include", "inc", "template", "tpl", "tmpl", "download",
            "attachment", "report_file", "log", "logfile", "config", "conf", "cfg",
            "folder", "directory",
        }),
        frozenset({
            "dir", "page", "theme", "skin", "lang", "language", "locale", "layout",
            "module", "mod", "export", "read", "load", "view", "asset", "resource",
            "root", "img", "image", "pdf",
        }),
    ),
    "Open Redirect": (
        frozenset({
            "redirect", "redirect_url", "redirect_uri", "return", "return_to",
            "return_url", "returnto", "next", "next_url", "goto", "continue",
            "continue_url", "continue_to", "redir", "rurl", "back_url", "checkout_url",
            "login_url", "logout_url", "success_url", "cancel_url", "forward",
        }),
        frozenset({
            "url", "go", "dest", "destination", "target", "out", "back", "from",
            "callback", "ref", "location",
        }),
    ),
    "IDOR/BOLA": (
        frozenset({
            "user_id", "userid", "account_id", "acct_id", "profile_id", "member_id",
            "org_id", "tenant_id", "company_id", "customer_id", "client_id",
            "order_id", "invoice_id", "payment_id", "doc_id", "file_id", "ticket_id",
            "project_id", "team_id", "group_id", "role_id", "message_id", "comment_id",
            "record_id", "obj_id", "object_id", "resource_id", "owner_id", "uuid", "guid",
        }),
        frozenset({
            "id", "uid", "pid", "cid", "oid", "gid", "email", "username",
        }),
    ),
    "CMDi": (
        frozenset({
            "cmd", "command", "exec", "execute", "shell", "sh", "bash", "cli",
            "ping", "nslookup", "dig", "traceroute", "whois", "daemon", "script",
            "system", "eval", "code_exec", "query_cmd",
        }),
        frozenset({
            "run", "host", "hostname", "ip", "addr", "domain", "trace", "arg", "args",
            "proc", "process", "bin", "tool", "code", "filename",
        }),
    ),
    "SSTI": (
        frozenset({
            "template", "tpl", "tmpl", "render", "expr", "expression", "formula",
            "eval", "calc", "email_body", "greeting",
        }),
        frozenset({
            "layout", "view", "theme", "format", "fmt", "msg", "message", "subject",
            "preview", "body", "header", "footer",
        }),
    ),
    "Auth/Privilege": (
        frozenset({
            "role", "roles", "admin", "is_admin", "isadmin", "priv", "privilege",
            "permission", "permissions", "perm", "scope", "scopes", "impersonate",
            "act_as", "sudo", "reset_token", "otp", "mfa", "api_key", "apikey",
            "password", "passwd", "pwd", "secret", "jwt",
        }),
        frozenset({
            "group", "tier", "plan", "access", "level", "auth", "token", "session",
            "debug", "test", "bypass", "code",
        }),
    ),
}

# Token suffixes / substrings for compound names like `billingAddressId`, `avatarUrl`, `searchTerm`
_TOKEN_CATEGORY_RULES: Tuple[Tuple[str, frozenset[str], bool], ...] = (
    # (category, tokens, is_strong)
    ("IDOR/BOLA", frozenset({"uuid", "guid"}), True),
    ("SSRF", frozenset({"webhook", "proxy", "url", "uri", "endpoint", "feed"}), True),
    ("Open Redirect", frozenset({"redirect", "redir", "returnto", "goto", "continue"}), True),
    ("LFI/Path Traversal", frozenset({"filepath", "filename", "path", "file", "template", "tpl", "include", "folder", "dir"}), True),
    ("CMDi", frozenset({"cmd", "command", "exec", "shell", "ping", "traceroute", "nslookup"}), True),
    ("SSTI", frozenset({"template", "tmpl", "tpl", "expr", "expression", "formula", "render"}), True),
    ("SQLi", frozenset({"orderby", "sortby", "groupby", "sort", "filter", "where", "sql", "query", "column", "table"}), True),
    ("XSS", frozenset({"search", "query", "keyword", "comment", "message", "msg", "html", "markup", "callback", "jsonp", "feedback"}), True),
    ("Auth/Privilege", frozenset({"admin", "role", "roles", "privilege", "permission", "scope", "impersonate", "sudo", "otp", "mfa", "password", "passwd", "secret", "token", "jwt"}), True),
)

_IGNORED_PARAMS: frozenset[str] = frozenset({
    "__cb", "csrf", "csrf_token", "_token", "authenticity_token", "nonce",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid",
    "cachebust", "_", "v", "ver", "ts",
})

_CONF_RANK: Dict[str, int] = {"low": 1, "medium": 2, "high": 3}

# Regexes (bounded character classes to avoid catastrophic backtracking)
_FORM_RE = re.compile(
    r"<form\b(?P<attrs>[^>{}]{0,1200})>(?P<body>.*?)</form>",
    re.IGNORECASE | re.DOTALL,
)
_ATTR_RE = re.compile(
    r"""\b(?P<name>[a-zA-Z_:][\w:\-]*)\s*=\s*(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<uq>[^\s"'=<>`]+))"""
)
_FIELD_RE = re.compile(
    r"<(?P<tag>input|textarea|select|button)\b(?P<attrs>[^>{}]{0,1000})>",
    re.IGNORECASE,
)

_FETCH_RE = re.compile(
    r"""\bfetch\s*\(\s*(?P<urlq>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=urlq)(?:\s*,\s*\{)?""",
    re.IGNORECASE,
)
_METHOD_OPT_RE = re.compile(
    r"""\b(?:method|type)\s*:\s*["'](?P<m>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']""",
    re.IGNORECASE,
)
_OBJ_KEY_RE = re.compile(
    r"""(?:^|[\s,{])["']?(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{0,48})["']?\s*:"""
)
_JSON_STRINGIFY_RE = re.compile(
    r"""\bJSON\.stringify\s*\(\s*\{(?P<obj>[^}]{0,800})\}""",
    re.DOTALL,
)
_URLSEARCHPARAMS_OBJ_RE = re.compile(
    r"""\bURLSearchParams\s*\(\s*\{(?P<obj>[^}]{0,800})\}""",
    re.DOTALL,
)
_URLSEARCHPARAMS_STR_RE = re.compile(
    r"""\bURLSearchParams\s*\(\s*["'](?P<qs>[^"'\r\n]{1,500})["']\s*\)"""
)
_FORMDATA_APPEND_RE = re.compile(
    r"""\.append\s*\(\s*["'](?P<key>[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,48})["']\s*,"""
)
_AXIOS_METHOD_RE = re.compile(
    r"""\baxios\s*\.\s*(?P<m>get|post|put|patch|delete|head|options)\s*\(\s*(?P<q>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=q)(?:\s*,\s*\{)?""",
    re.IGNORECASE,
)
_AXIOS_CFG_RE = re.compile(r"""\baxios\s*\(\s*\{""")
_JQ_AJAX_RE = re.compile(r"""(?:\$|jQuery)\s*\.\s*ajax\s*\(\s*\{""")
_JQ_SHORT_RE = re.compile(
    r"""(?:\$|jQuery)\s*\.\s*(?P<m>get|post)\s*\(\s*(?P<q>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=q)(?:\s*,\s*\{)?""",
    re.IGNORECASE,
)
_CFG_URL_RE = re.compile(r"""\burl\s*:\s*["'`](?P<url>[^"'`\r\n]{1,300})["'`]""", re.IGNORECASE)
_CFG_BLOCK_RE = re.compile(r"""\b(?P<k>data|params|body)\s*:\s*\{(?P<obj>[^}]{0,800})\}""", re.DOTALL)
_XHR_OPEN_RE = re.compile(
    r"""\.open\s*\(\s*["'](?P<m>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*(?P<q>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=q)""",
    re.IGNORECASE,
)
_XHR_SEND_STR_RE = re.compile(r"""\.send\s*\(\s*["'](?P<data>[^"'\r\n]{1,500})["']\s*\)""")
_XHR_SEND_JSON_RE = re.compile(r"""\.send\s*\(\s*JSON\.stringify\s*\(\s*\{(?P<obj>[^}]{0,800})\}""", re.DOTALL)
_URL_QUERY_LIT_RE = re.compile(
    r"""["'`](?P<url>(?:https?://[^\s"'`<>\\]{1,240}|/(?!/)[A-Za-z0-9._\-/%]{0,200})\?[^"'`<>\\\s#]{1,240})["'`]"""
)

_IGNORED_OBJ_KEYS: frozenset[str] = frozenset({
    "method", "type", "headers", "header", "credentials", "mode", "cache",
    "redirect", "referrer", "referrerpolicy", "integrity", "keepalive",
    "signal", "body", "params", "data", "url", "baseurl", "timeout",
    "datatype", "contenttype", "processdata", "async", "success", "error",
    "complete", "beforesend", "crossdomain", "withcredentials", "responsetype",
    "true", "false", "null", "undefined", "this", "self", "window", "document",
})

_HEADER_RISK_MAP: Dict[str, Tuple[str, ...]] = {
    "x-original-url": ("Auth/Privilege", "SSRF"),
    "x-rewrite-url": ("Auth/Privilege", "SSRF"),
    "x-forwarded-host": ("Open Redirect", "SSRF", "XSS"),
    "x-forwarded-for": ("Auth/Privilege", "SQLi"),
    "x-real-ip": ("Auth/Privilege",),
    "x-http-method-override": ("Auth/Privilege",),
    "referer": ("XSS", "Open Redirect", "SQLi"),
    "origin": ("SSRF", "Auth/Privilege"),
    "user-agent": ("XSS", "SQLi"),
}


def _split_tokens(name: str) -> List[str]:
    """Split camelCase, snake_case, kebab-case, and dot/bracket param names into lowercase tokens."""
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", expanded) if tok]


def classify_parameter(param_name: str, *, method: str = "GET") -> Tuple[List[str], str]:
    """Return ``(categories, confidence)`` for a parameter name, or ``([], 'low')`` if uninteresting."""
    raw = param_name.strip().strip("[]")
    if not raw or len(raw) > 64:
        return [], "low"
    low = raw.lower()
    if low in _IGNORED_PARAMS or low.startswith(("utm_", "data-")):
        return [], "low"

    norm = re.sub(r"[\-.]+", "_", low).strip("_")
    # Handle bracketed names like user[id] or filter[role]
    bracket_parts = [p for p in re.split(r"[\[\]]+", norm) if p]
    check_names = list(dict.fromkeys([norm] + bracket_parts))
    tokens = _split_tokens(raw)

    # Special header handling for --param-mine header discoveries
    if method.upper() == "HEADER":
        h_cats = _HEADER_RISK_MAP.get(low)
        if h_cats:
            return list(h_cats), "medium"
        return [], "low"

    categories: List[str] = []
    best_strength = 0  # 3=high, 2=medium, 1=low

    for cat in VULN_PARAM_CATEGORIES:
        strong_set, secondary_set = _CATEGORY_EXACT[cat]
        if any(cn in strong_set for cn in check_names):
            categories.append(cat)
            best_strength = max(best_strength, 3)
        elif any(cn in secondary_set for cn in check_names):
            categories.append(cat)
            best_strength = max(best_strength, 2)

    # Compound token matching (e.g., billing_id, avatarUrl, searchTerm, templateName)
    tok_set = set(tokens)
    for cat, rule_toks, is_strong in _TOKEN_CATEGORY_RULES:
        if cat in categories:
            continue
        if tok_set & rule_toks:
            categories.append(cat)
            best_strength = max(best_strength, 2 if is_strong else 1)

    # Any *_id compound name implies IDOR/BOLA and SQLi
    if tokens and tokens[-1] == "id" and len(tokens) >= 2:
        for cat in ("IDOR/BOLA", "SQLi"):
            if cat not in categories:
                categories.append(cat)
        best_strength = max(best_strength, 3)

    if not categories:
        return [], "low"

    m_up = method.upper()
    if m_up == "UNKNOWN" and best_strength == 3:
        best_strength = 2
    conf = "high" if best_strength >= 3 else ("medium" if best_strength == 2 else "low")
    return categories, conf


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _strip_query_and_frag(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}{path}"
    return path


def _safe_resolve(base_url: str, ref: str, target_url: str) -> Optional[str]:
    clean = ref.strip()
    if not clean or clean.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    if "${" in clean or "{{" in clean:
        # Preserve template path without failing urlparse
        clean = re.sub(r"\$\{[^}]+\}", "{param}", clean)
    try:
        resolved = urljoin(base_url, clean)
    except Exception:
        return None
    parsed = urlparse(resolved)
    if parsed.scheme not in ("http", "https"):
        return None
    if target_url and not same_origin(resolved, target_url):
        return None
    return resolved


def _extract_balanced_brace(text: str, open_idx: int, max_len: int = 2000) -> str:
    """Extract content inside a balanced ``{...}`` starting at ``open_idx``, ignoring string literals."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return ""
    depth = 0
    in_quote: Optional[str] = None
    escaped = False
    limit = min(len(text), open_idx + max_len)
    for idx in range(open_idx, limit):
        ch = text[idx]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx]
    return text[open_idx + 1 : limit]


def _extract_obj_keys(obj_text: str) -> List[str]:
    """Extract top-level object property names, including ES6 shorthand like ``{ cmd, is_admin: false }``."""
    keys: List[str] = []
    seen: Set[str] = set()
    # Split top-level comma entries respecting nesting and quoted strings
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    in_quote: Optional[str] = None
    escaped = False
    for ch in obj_text:
        if in_quote:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            buf.append(ch)
        elif ch in ("{", "[", "("):
            depth += 1
            buf.append(ch)
        elif ch in ("}", "]", ")"):
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))

    for part in parts:
        entry = part.strip()
        if not entry or entry.startswith("..."):
            continue
        if ":" in entry:
            km = re.match(r"""^["']?([A-Za-z_][A-Za-z0-9_.\-]{0,48})["']?\s*:""", entry)
        else:
            km = re.fullmatch(r"""([A-Za-z_][A-Za-z0-9_]{0,48})""", entry)
        if km:
            key = km.group(1).strip()
            low = key.lower()
            if low not in _IGNORED_OBJ_KEYS and low not in seen:
                seen.add(low)
                keys.append(key)
    return keys


def _extract_query_params(url_str: str) -> List[str]:
    qs = urlparse(url_str).query
    if not qs:
        return []
    return [k for k, _ in parse_qsl(qs, keep_blank_values=True) if k]


def _extract_openapi_candidates(
    doc_url: str,
    body: str,
    target_url: str,
) -> List[Tuple[str, str, str, str, int]]:
    """Extract (method, endpoint, param, source, line) from OpenAPI/Swagger JSON documents."""
    stripped = body.lstrip()
    if not stripped.startswith("{") or ("\"paths\"" not in body and "'paths'" not in body):
        return []
    try:
        data = json.loads(body)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    if not ("openapi" in data or "swagger" in data):
        return []
    paths = data.get("paths")
    if not isinstance(paths, dict):
        return []

    out: List[Tuple[str, str, str, str, int]] = []
    base_prefix = ""
    if isinstance(data.get("basePath"), str):
        base_prefix = data["basePath"].rstrip("/")
    elif isinstance(data.get("servers"), list) and data["servers"]:
        srv = data["servers"][0]
        if isinstance(srv, dict) and isinstance(srv.get("url"), str):
            resolved_srv = _safe_resolve(doc_url, srv["url"], target_url)
            if resolved_srv:
                base_prefix = urlparse(resolved_srv).path.rstrip("/")

    for path_key, path_item in paths.items():
        if not isinstance(path_key, str) or not isinstance(path_item, dict):
            continue
        full_ep = _safe_resolve(doc_url, f"{base_prefix}{path_key}", target_url) or path_key
        shared_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for method_key, op in path_item.items():
            m_up = method_key.upper()
            if m_up not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                continue
            if not isinstance(op, dict):
                continue
            op_params = list(shared_params)
            if isinstance(op.get("parameters"), list):
                op_params.extend(op["parameters"])
            for p_obj in op_params:
                if isinstance(p_obj, dict) and isinstance(p_obj.get("name"), str):
                    out.append((m_up, full_ep, p_obj["name"], "openapi", 1))
            req_body = op.get("requestBody")
            if isinstance(req_body, dict) and isinstance(req_body.get("content"), dict):
                for media_obj in req_body["content"].values():
                    if not isinstance(media_obj, dict):
                        continue
                    schema = media_obj.get("schema")
                    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                        for prop_name in schema["properties"].keys():
                            if isinstance(prop_name, str):
                                out.append((m_up, full_ep, prop_name, "openapi", 1))
    return out


def audit_vulnerable_parameters(
    *,
    target_url: str,
    results: Sequence[Any] = (),
    page_bodies: Iterable[Tuple[str, str]] = (),
    secret_provenance: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Passively extract and classify potentially vulnerable parameters across HTTP methods."""
    provenance_map = secret_provenance or {}
    merged: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def _record(
        *,
        method: str,
        endpoint: str,
        param: str,
        source: str,
        source_url: str,
        line: int,
    ) -> None:
        p_clean = param.strip()
        if not p_clean or p_clean.lower() in _IGNORED_PARAMS:
            return
        m_up = method.upper() if method else "UNKNOWN"
        ep_clean = _strip_query_and_frag(endpoint) if endpoint else _strip_query_and_frag(source_url)
        cats, conf = classify_parameter(p_clean, method=m_up)
        if not cats:
            return

        dedup_key = (m_up, ep_clean.lower(), p_clean.lower())
        prov = provenance_map.get(source_url, {})
        from_sm = bool(prov.get("from_source_map"))
        orig_path = str(prov.get("original_source_path") or "")
        # Static crawler formats source-map entries as "<map_url> -> <original_source_path>"
        if not from_sm and " -> " in source_url:
            _map_part, _, orig_part = source_url.partition(" -> ")
            if orig_part.strip():
                from_sm = True
                orig_path = orig_part.strip()
        src_file = orig_path if orig_path else (urlparse(source_url).path.rsplit("/", 1)[-1] or source_url)

        existing = merged.get(dedup_key)
        if existing is not None:
            for c in cats:
                if c not in existing["categories"]:
                    existing["categories"].append(c)
            if source not in existing["sources"]:
                existing["sources"].append(source)
            if _CONF_RANK.get(conf, 0) > _CONF_RANK.get(existing["confidence"], 0):
                existing["confidence"] = conf
            if existing["line"] <= 1 and line > 1:
                existing["line"] = line
            return

        merged[dedup_key] = {
            "parameter": p_clean,
            "method": m_up,
            "endpoint": ep_clean,
            "categories": list(cats),
            "confidence": conf,
            "sources": [source],
            "source_url": source_url,
            "source_file": src_file,
            "line": max(1, int(line)),
            "from_source_map": from_sm,
            "original_source_path": orig_path,
            "passive": True,
        }

    # 1. Inspect discovered URLs and --param-mine findings already in results
    for res in results:
        r_url = getattr(res, "url", "") or ""
        r_method = (getattr(res, "method", "") or "GET").upper()
        if r_method in ("CDP", ""):
            r_method = "GET"
        r_note = getattr(res, "note", "") or ""
        disc_src = getattr(res, "discovery_source", "") or ""

        if disc_src == "param_mine" and r_note.startswith("PARAM"):
            prefix, _, rest = r_note.partition(":")
            p_name = rest.split()[0].strip() if rest else ""
            if prefix == "PARAM-POST":
                pm = "POST"
            elif prefix == "PARAM-JSON":
                pm = "POST"
            elif prefix == "PARAM-HDR":
                pm = "HEADER"
            else:
                pm = "GET"
            _record(
                method=pm,
                endpoint=getattr(res, "source_page", "") or r_url,
                param=p_name,
                source="param_mine",
                source_url=r_url,
                line=1,
            )
            continue

        if "?" in r_url and same_origin(r_url, target_url):
            for q_param in _extract_query_params(r_url):
                _record(
                    method=r_method,
                    endpoint=r_url,
                    param=q_param,
                    source="query",
                    source_url=r_url,
                    line=1,
                )

    # 2. Inspect collected page bodies, JS/TS bundles, OpenAPI docs, and source-map contents
    seen_bodies: Set[Tuple[str, int]] = set()
    for doc_url, raw_body in page_bodies:
        if not raw_body or not isinstance(raw_body, str):
            continue
        body_key = (doc_url, len(raw_body))
        if body_key in seen_bodies:
            continue
        seen_bodies.add(body_key)
        doc_base = doc_url.split(" -> ", 1)[0].strip() if " -> " in doc_url else doc_url
        body = raw_body[:MAX_PARAM_AUDIT_BODY_BYTES]

        # 2a. OpenAPI / Swagger specs
        for m_up, full_ep, p_name, src, ln in _extract_openapi_candidates(doc_base, body, target_url):
            _record(method=m_up, endpoint=full_ep, param=p_name, source=src, source_url=doc_url, line=ln)

        # 2b. HTML <form> elements
        for fm in _FORM_RE.finditer(body):
            f_attrs = {
                am.group("name").lower(): (am.group("dq") if am.group("dq") is not None else (am.group("sq") if am.group("sq") is not None else (am.group("uq") or "")))
                for am in _ATTR_RE.finditer(fm.group("attrs"))
            }
            form_method = (f_attrs.get("method") or "GET").upper()
            if form_method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                form_method = "GET"
            action_raw = f_attrs.get("action") or doc_base
            form_ep = _safe_resolve(doc_base, action_raw, target_url)
            if not form_ep:
                continue
            for q_param in _extract_query_params(form_ep):
                _record(
                    method="GET",
                    endpoint=form_ep,
                    param=q_param,
                    source="html_form_action",
                    source_url=doc_url,
                    line=_line_number(body, fm.start()),
                )
            for flm in _FIELD_RE.finditer(fm.group("body")):
                field_attrs = {
                    am.group("name").lower(): (am.group("dq") if am.group("dq") is not None else (am.group("sq") if am.group("sq") is not None else (am.group("uq") or "")))
                    for am in _ATTR_RE.finditer(flm.group("attrs"))
                }
                tag = flm.group("tag").lower()
                ftype = (field_attrs.get("type") or "").lower()
                if tag == "button" or (tag == "input" and ftype in ("submit", "reset", "button", "image")):
                    continue
                fname = field_attrs.get("name") or ""
                if not fname:
                    continue
                eff_method = (field_attrs.get("formmethod") or form_method).upper()
                eff_ep = form_ep
                if field_attrs.get("formaction"):
                    eff_ep = _safe_resolve(doc_base, field_attrs["formaction"], target_url) or form_ep
                _record(
                    method=eff_method,
                    endpoint=eff_ep,
                    param=fname,
                    source="html_form",
                    source_url=doc_url,
                    line=_line_number(body, fm.start("body") + flm.start()),
                )

        # 2c. fetch(url, { method, body }) — brace-balanced so nested headers/JSON don't truncate method
        for fm in _FETCH_RE.finditer(body):
            raw_u = fm.group("url")
            opts = _extract_balanced_brace(body, fm.end() - 1) if body[fm.end() - 1 : fm.end()] == "{" else ""
            ep = _safe_resolve(doc_base, raw_u, target_url)
            if not ep:
                continue
            mm = _METHOD_OPT_RE.search(opts)
            m_up = mm.group("m").upper() if mm else "GET"
            ln = _line_number(body, fm.start())
            for q_param in _extract_query_params(ep):
                _record(method="GET" if m_up == "GET" else m_up, endpoint=ep, param=q_param, source="js_fetch", source_url=doc_url, line=ln)
            for jm in _JSON_STRINGIFY_RE.finditer(opts):
                for key in _extract_obj_keys(jm.group("obj")):
                    _record(method=m_up, endpoint=ep, param=key, source="js_fetch", source_url=doc_url, line=ln)
            for um in _URLSEARCHPARAMS_OBJ_RE.finditer(opts):
                for key in _extract_obj_keys(um.group("obj")):
                    _record(method=m_up, endpoint=ep, param=key, source="js_fetch", source_url=doc_url, line=ln)
            for usm in _URLSEARCHPARAMS_STR_RE.finditer(opts):
                for key, _ in parse_qsl(usm.group("qs"), keep_blank_values=True):
                    _record(method=m_up, endpoint=ep, param=key, source="js_fetch", source_url=doc_url, line=ln)
            if "body" in opts.lower():
                win = body[max(0, fm.start() - 500) : fm.start()]
                for fam in _FORMDATA_APPEND_RE.finditer(win):
                    _record(method=m_up, endpoint=ep, param=fam.group("key"), source="js_fetch", source_url=doc_url, line=ln)

        # 2d. axios.<method>(url, ...) and axios({ url, method, data, params })
        for am in _AXIOS_METHOD_RE.finditer(body):
            m_up = am.group("m").upper()
            ep = _safe_resolve(doc_base, am.group("url"), target_url)
            if not ep:
                continue
            opts = _extract_balanced_brace(body, am.end() - 1) if body[am.end() - 1 : am.end()] == "{" else ""
            ln = _line_number(body, am.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_axios", source_url=doc_url, line=ln)
            if opts:
                if re.search(r"\b(?:params|data)\s*:\s*\{", opts):
                    for bm in _CFG_BLOCK_RE.finditer(opts):
                        for key in _extract_obj_keys(bm.group("obj")):
                            _record(method=m_up, endpoint=ep, param=key, source="js_axios", source_url=doc_url, line=ln)
                else:
                    for key in _extract_obj_keys(opts):
                        _record(method=m_up, endpoint=ep, param=key, source="js_axios", source_url=doc_url, line=ln)

        for acm in _AXIOS_CFG_RE.finditer(body):
            opts = _extract_balanced_brace(body, acm.end() - 1)
            um = _CFG_URL_RE.search(opts)
            if not um:
                continue
            ep = _safe_resolve(doc_base, um.group("url"), target_url)
            if not ep:
                continue
            mm = _METHOD_OPT_RE.search(opts)
            m_up = mm.group("m").upper() if mm else "GET"
            ln = _line_number(body, acm.start())
            for bm in _CFG_BLOCK_RE.finditer(opts):
                for key in _extract_obj_keys(bm.group("obj")):
                    _record(method=m_up, endpoint=ep, param=key, source="js_axios", source_url=doc_url, line=ln)

        # 2e. jQuery $.ajax / $.get / $.post
        for jm in _JQ_AJAX_RE.finditer(body):
            opts = _extract_balanced_brace(body, jm.end() - 1)
            um = _CFG_URL_RE.search(opts)
            if not um:
                continue
            ep = _safe_resolve(doc_base, um.group("url"), target_url)
            if not ep:
                continue
            mm = _METHOD_OPT_RE.search(opts)
            m_up = mm.group("m").upper() if mm else "GET"
            ln = _line_number(body, jm.start())
            for bm in _CFG_BLOCK_RE.finditer(opts):
                for key in _extract_obj_keys(bm.group("obj")):
                    _record(method=m_up, endpoint=ep, param=key, source="js_jquery", source_url=doc_url, line=ln)

        for jsm in _JQ_SHORT_RE.finditer(body):
            m_up = jsm.group("m").upper()
            ep = _safe_resolve(doc_base, jsm.group("url"), target_url)
            if not ep:
                continue
            ln = _line_number(body, jsm.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_jquery", source_url=doc_url, line=ln)
            obj_txt = _extract_balanced_brace(body, jsm.end() - 1) if body[jsm.end() - 1 : jsm.end()] == "{" else ""
            for key in _extract_obj_keys(obj_txt):
                _record(method=m_up, endpoint=ep, param=key, source="js_jquery", source_url=doc_url, line=ln)

        # 2f. XMLHttpRequest.open() + nearby .send()
        for xm in _XHR_OPEN_RE.finditer(body):
            m_up = xm.group("m").upper()
            ep = _safe_resolve(doc_base, xm.group("url"), target_url)
            if not ep:
                continue
            ln = _line_number(body, xm.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_xhr", source_url=doc_url, line=ln)
            win = body[xm.end() : min(len(body), xm.end() + 400)]
            sm = _XHR_SEND_STR_RE.search(win)
            if sm:
                raw_data = sm.group("data").strip()
                if raw_data.startswith("{"):
                    for key in _extract_obj_keys(raw_data):
                        _record(method=m_up, endpoint=ep, param=key, source="js_xhr", source_url=doc_url, line=ln)
                elif "=" in raw_data:
                    for key, _ in parse_qsl(raw_data, keep_blank_values=True):
                        _record(method=m_up, endpoint=ep, param=key, source="js_xhr", source_url=doc_url, line=ln)
            sjm = _XHR_SEND_JSON_RE.search(win)
            if sjm:
                for key in _extract_obj_keys(sjm.group("obj")):
                    _record(method=m_up, endpoint=ep, param=key, source="js_xhr", source_url=doc_url, line=ln)

        # 2g. Same-origin URL literals containing query strings (fallback GET/UNKNOWN candidates)
        for lm in _URL_QUERY_LIT_RE.finditer(body):
            ep = _safe_resolve(doc_base, lm.group("url"), target_url)
            if not ep:
                continue
            ln = _line_number(body, lm.start())
            for q_param in _extract_query_params(ep):
                _record(method="GET", endpoint=ep, param=q_param, source="url_literal", source_url=doc_url, line=ln)

    findings = list(merged.values())
    findings.sort(
        key=lambda item: (
            -_CONF_RANK.get(item["confidence"], 0),
            item["endpoint"],
            item["method"],
            item["parameter"].lower(),
        )
    )
    return findings


def summarize_vuln_params(findings: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute category and HTTP-method counts for the [Potential Vulnerable Parameters] summary."""
    cat_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    total = 0
    for f in findings:
        total += 1
        method_counts[str(f.get("method") or "UNKNOWN")] += 1
        for cat in f.get("categories") or ():
            cat_counts[str(cat)] += 1
    return {
        "total": total,
        "by_category": {cat: int(cat_counts.get(cat, 0)) for cat in VULN_PARAM_CATEGORIES},
        "by_method": dict(sorted(method_counts.items())),
    }
