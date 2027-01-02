"""Passive parameter discovery and heuristic vulnerable-parameter classification.

Strictly passive: inspects already-collected URLs, HTML forms/links/htmx attributes,
JavaScript/TypeScript HTTP calls (fetch, Request, axios, Angular HttpClient, ky,
jQuery, XMLHttpRequest, URLSearchParams, GraphQL variables), OpenAPI/Swagger JSON
(including ``$ref`` and ``allOf``/``oneOf``/``anyOf``), browser-loaded Sources, and
recovered source-map content (plus any ``--param-mine`` active discoveries).

Never sends exploit payloads or extra HTTP requests.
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
    "XXE",
    "Auth/Privilege",
)

_STATIC_EXTS: frozenset[str] = frozenset({
    ".css", ".less", ".scss", ".sass",
    ".js", ".mjs", ".cjs", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif", ".tiff",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".mkv", ".webm", ".ogg", ".wav", ".flac",
})

# Exact normalized parameter names: category -> (strong_exact, secondary_exact)
_CATEGORY_EXACT: Dict[str, Tuple[frozenset[str], frozenset[str]]] = {
    "XSS": (
        frozenset({
            "q", "query", "search", "keyword", "keywords", "term", "msg", "message",
            "error_msg", "err_msg", "status_msg", "success_msg", "flash", "toast",
            "comment", "comments", "html", "raw_html", "innerhtml", "outerhtml",
            "markup", "markdown", "rich_text", "callback", "jsonp", "error", "err",
            "notice", "alert", "bio", "review", "feedback", "nickname", "display_name",
            "displayname", "subject", "title", "greeting", "highlight", "caption",
        }),
        frozenset({
            "text", "body", "content", "description", "note", "notes", "name",
            "nick", "username", "preview", "label",
        }),
    ),
    "SQLi": (
        frozenset({
            "id", "uid", "pid", "cid", "oid", "gid", "user_id", "userid", "account_id",
            "item_id", "product_id", "order_id", "post_id", "article_id", "category_id",
            "cat", "sort", "sort_by", "sortby", "sort_dir", "sort_order", "sort_col",
            "sort_column", "order_by", "orderby", "order_dir", "group_by", "groupby",
            "having", "where", "select", "distinct", "column", "col", "col_name",
            "column_name", "field_name", "table", "table_name", "query", "filter",
            "filter_by", "search_by", "criteria", "limit", "offset",
        }),
        frozenset({
            "q", "search", "order", "dir", "direction", "category", "field", "page",
            "email", "user", "username", "login", "report", "date_from", "date_to",
            "start_date", "end_date", "code", "ref",
        }),
    ),
    "SSRF": (
        frozenset({
            "url", "uri", "webhook", "webhook_url", "callback_url", "callback_uri",
            "proxy", "proxy_url", "fetch", "fetch_url", "feed", "feed_url", "rss",
            "rss_url", "image_url", "img_url", "avatar_url", "logo_url", "icon_url",
            "thumbnail_url", "media_url", "import_url", "export_url", "api_url",
            "api_endpoint", "base_url", "endpoint", "endpoint_url", "target_url",
            "dest_url", "destination_url", "source_url", "origin_url", "download_url",
            "upload_url", "pdf_url", "preview_url", "metadata_url", "discovery_url",
            "jwks_uri", "service_url", "server_url", "remote", "remote_url",
            "redirect_uri", "ssrf",
        }),
        frozenset({
            "link", "href", "src", "source", "dest", "destination", "target", "host",
            "hostname", "domain", "subdomain", "site", "origin", "load",
        }),
    ),
    "LFI/Path Traversal": (
        frozenset({
            "file", "filename", "file_name", "filepath", "file_path", "rel_path",
            "relative_path", "abs_path", "local_path", "template_path", "view_path",
            "report_path", "log_path", "upload_path", "download_path", "doc_path",
            "backup_file", "config_file", "include_file", "path", "doc", "document",
            "include", "inc", "template", "tpl", "tmpl", "download", "attachment",
            "report_file", "log", "logfile", "config", "conf", "cfg", "folder",
            "directory", "subdir", "page_name",
        }),
        frozenset({
            "dir", "page", "theme", "skin", "lang", "language", "locale", "layout",
            "module", "mod", "export", "read", "load", "view", "asset", "resource",
            "root", "img", "image", "pdf",
        }),
    ),
    "Open Redirect": (
        frozenset({
            "redirect", "redirect_to", "redirect_url", "redirect_uri", "redirect_path",
            "return", "return_to", "return_url", "returnto", "return_path", "next",
            "next_url", "next_path", "goto", "go_to", "continue", "continue_url",
            "continue_to", "redir", "redir_url", "rurl", "back_url", "back_to",
            "checkout_url", "login_url", "logout_url", "success_url", "cancel_url",
            "failure_url", "error_url", "forward", "forward_url", "relay_state",
            "relaystate", "post_login_redirect", "post_logout_redirect_uri",
            "logout_redirect", "login_redirect", "from_url", "out_url",
        }),
        frozenset({
            "url", "go", "dest", "destination", "target", "target_url", "callback",
            "callback_url", "location", "u",
        }),
    ),
    "IDOR/BOLA": (
        frozenset({
            "user_id", "userid", "account_id", "acct_id", "profile_id", "member_id",
            "org_id", "tenant_id", "company_id", "customer_id", "client_id",
            "order_id", "invoice_id", "payment_id", "doc_id", "file_id", "ticket_id",
            "project_id", "team_id", "group_id", "role_id", "message_id", "comment_id",
            "record_id", "obj_id", "object_id", "resource_id", "owner_id", "author_id",
            "subscriber_id", "patient_id", "employee_id", "student_id", "vendor_id",
            "booking_id", "shipment_id", "wallet_id", "card_id", "bank_id",
            "subscription_id", "address_id", "cart_id", "coupon_id", "folder_id",
            "note_id", "report_id", "export_id", "job_id", "task_id", "workspace_id",
            "channel_id", "thread_id", "conversation_id", "notification_id",
            "webhook_id", "api_id", "app_id", "key_id", "secret_id", "uuid", "guid",
        }),
        frozenset({
            "id", "uid", "pid", "cid", "oid", "gid", "owner", "tenant", "email",
            "username",
        }),
    ),
    "CMDi": (
        frozenset({
            "cmd", "command", "exec", "execute", "shell", "sh", "bash", "powershell",
            "cli", "cli_args", "ping", "ping_host", "nslookup", "dig", "traceroute",
            "whois", "daemon", "script", "script_name", "job_cmd", "hook_cmd",
            "system", "eval", "code_exec", "query_cmd", "ffmpeg", "imagemagick",
            "repo_url", "git_ref",
        }),
        frozenset({
            "run", "host", "hostname", "ip", "ip_addr", "target_ip", "target_host",
            "addr", "domain", "trace", "arg", "args", "argv", "proc", "process",
            "bin", "tool", "code", "filename", "branch",
        }),
    ),
    "SSTI": (
        frozenset({
            "template", "template_name", "template_id", "template_body", "tpl", "tmpl",
            "render", "email_template", "sms_template", "pdf_template",
            "subject_template", "expr", "expression", "formula", "eval", "calc",
            "mustache", "jinja", "twig", "freemarker", "velocity", "handlebars",
            "email_body", "greeting",
        }),
        frozenset({
            "layout", "view", "theme", "format", "fmt", "msg", "message", "subject",
            "preview", "body",
        }),
    ),
    "XXE": (
        frozenset({
            "xml", "xml_data", "xmldata", "xml_body", "xml_payload", "xslt", "xsl",
            "dtd", "saml", "samlresponse", "saml_response", "soap", "soap_body",
        }),
        frozenset({
            "svg", "rss", "atom", "feed",
        }),
    ),
    "Auth/Privilege": (
        frozenset({
            "role", "roles", "role_name", "user_role", "admin", "is_admin", "isadmin",
            "is_staff", "is_superuser", "superuser", "staff", "priv", "privilege",
            "privileges", "permission", "permissions", "perm", "perms", "scope",
            "scopes", "grant", "grants", "impersonate", "impersonate_user", "act_as",
            "sudo", "reset_token", "verify_token", "verification_code", "otp", "totp",
            "mfa", "mfa_code", "2fa_code", "api_key", "apikey", "access_token",
            "refresh_token", "id_token", "auth_token", "password", "new_password",
            "old_password", "confirm_password", "passwd", "pwd", "secret",
            "client_secret", "jwt", "session_id", "skip_auth", "bypass", "is_verified",
            "verified", "is_approved", "approved", "is_paid", "paid",
        }),
        frozenset({
            "access", "auth", "token", "session", "debug", "bearer", "pin", "code",
            "price", "discount", "balance", "credit",
        }),
    ),
}

# Compound token matching for camelCase / snake_case / kebab-case names
_TOKEN_CATEGORY_RULES: Tuple[Tuple[str, frozenset[str], bool], ...] = (
    ("IDOR/BOLA", frozenset({"uuid", "guid"}), True),
    ("SSRF", frozenset({"webhook", "proxy", "url", "uri", "endpoint", "feed"}), True),
    ("Open Redirect", frozenset({"redirect", "redir", "returnto", "goto", "relaystate"}), True),
    ("LFI/Path Traversal", frozenset({"filepath", "filename", "path", "file", "template", "tpl", "include", "folder"}), True),
    ("CMDi", frozenset({"cmd", "command", "exec", "shell", "ping", "traceroute", "nslookup", "powershell"}), True),
    ("SSTI", frozenset({"template", "tmpl", "tpl", "expr", "expression", "formula", "render", "jinja", "twig", "mustache"}), True),
    ("XXE", frozenset({"xml", "xslt", "xsl", "dtd", "saml", "samlresponse", "soap"}), True),
    ("SQLi", frozenset({"orderby", "sortby", "groupby", "sort", "filter", "where", "sql", "query", "column", "table"}), True),
    ("XSS", frozenset({"search", "query", "keyword", "comment", "message", "msg", "html", "markup", "callback", "jsonp", "feedback"}), True),
    ("Auth/Privilege", frozenset({"admin", "superuser", "role", "roles", "privilege", "permission", "scope", "impersonate", "sudo", "otp", "totp", "mfa", "password", "passwd", "secret", "jwt", "apikey"}), True),
)

_IGNORED_PARAMS: frozenset[str] = frozenset({
    "__cb", "cb", "bust", "cachebust", "rnd", "rand", "timestamp", "mtime", "hash",
    "rev", "build", "version", "ver", "v", "ts", "_", "sri", "integrity", "checksum",
    "csrf", "csrf_token", "_csrf", "csrfmiddlewaretoken", "_token",
    "authenticity_token", "xsrf", "_xsrf", "xsrf_token", "x-csrf-token",
    "x-xsrf-token", "requestverificationtoken", "__requestverificationtoken",
    "__viewstate", "__viewstategenerator", "__eventvalidation", "__eventtarget",
    "__eventargument", "nonce",
    "g-recaptcha-response", "h-captcha-response", "cf-turnstile-response",
    "recaptcha", "captcha_response",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "ga", "_ga", "_gid",
    "ref_src", "igshid", "si", "feature", "spm",
    "submit", "reset", "button",
})

_IGNORED_OBJ_KEYS: frozenset[str] = frozenset({
    "method", "type", "headers", "header", "credentials", "mode", "cache",
    "redirect", "referrer", "referrerpolicy", "integrity", "keepalive",
    "signal", "body", "params", "data", "json", "searchparams", "url", "baseurl",
    "timeout", "datatype", "contenttype", "processdata", "async", "success",
    "error", "complete", "beforesend", "crossdomain", "withcredentials",
    "responsetype", "accept", "authorization", "pragma", "expires", "response",
    "status", "statustext", "ok", "validatestatus", "transformrequest",
    "transformresponse", "paramsserializer", "adapter", "maxcontentlength",
    "maxbodylength", "maxredirects", "proxy", "httpagent", "httpsagent",
    "canceltoken", "onuploadprogress", "ondownloadprogress", "xsrfcookiename",
    "xsrfheadername", "abort", "aborted", "retry", "retries", "delay",
    "next", "revalidate", "tags",  # Next.js fetch cache options (avoids FP)
    "true", "false", "null", "undefined", "this", "self", "window", "document",
})

_HEADER_RISK_MAP: Dict[str, Tuple[str, ...]] = {
    "x-original-url": ("Auth/Privilege", "SSRF"),
    "x-rewrite-url": ("Auth/Privilege", "SSRF"),
    "x-forwarded-host": ("Open Redirect", "SSRF", "XSS"),
    "x-forwarded-for": ("Auth/Privilege", "SQLi"),
    "x-real-ip": ("Auth/Privilege",),
    "x-http-method-override": ("Auth/Privilege",),
    "x-method-override": ("Auth/Privilege",),
    "referer": ("XSS", "Open Redirect", "SQLi"),
    "origin": ("SSRF", "Auth/Privilege"),
    "user-agent": ("XSS", "SQLi"),
}

_CONF_RANK: Dict[str, int] = {"low": 1, "medium": 2, "high": 3}

# Bounded extraction regexes (comment-masked input prevents comment FPs while preserving line numbers)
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
_HTMX_TAG_RE = re.compile(
    r"<[a-zA-Z][\w\-]*\b(?P<attrs>[^>]{0,1200}\bhx-(?:get|post|put|patch|delete)\s*=[^>]{0,1200})>",
    re.IGNORECASE,
)
_HTML_UNQUOTED_QS_RE = re.compile(
    r"""\b(?:href|src|action|data-url|formaction)\s*=\s*(?P<url>/(?!/)[A-Za-z0-9._\-/%]{0,200}\?[^\s"'<>#]{1,240})""",
    re.IGNORECASE,
)

# HTTP call patterns (trailing (?:\s*,\s*\{)? lets us hand off to _extract_balanced_brace)
_FETCH_RE = re.compile(
    r"""\b(?:fetch|new\s+Request)\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\+\s*)?(?P<urlq>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=urlq)(?:\s*,\s*\{)?""",
    re.IGNORECASE,
)
_METHOD_OPT_RE = re.compile(
    r"""\b(?:method|type)\s*:\s*["'](?P<m>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']""",
    re.IGNORECASE,
)
_BODY_VAR_RE = re.compile(r"""\bbody\s*:\s*(?P<var>[A-Za-z_$][A-Za-z0-9_$]*)\b""")
_BODY_STR_RE = re.compile(r"""\bbody\s*:\s*["'](?P<data>[^"'\r\n]{1,500})["']""")
_JSON_STRINGIFY_RE = re.compile(r"""\bJSON\.stringify\s*\(\s*\{""")
_URLSEARCHPARAMS_OBJ_RE = re.compile(r"""\bURLSearchParams\s*\(\s*\{""")
_URLSEARCHPARAMS_STR_RE = re.compile(r"""\bURLSearchParams\s*\(\s*["'](?P<qs>[^"'\r\n]{1,500})["']\s*\)""")
_AXIOS_METHOD_RE = re.compile(
    r"""\baxios\s*\.\s*(?P<m>get|post|put|patch|delete|head|options)\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\+\s*)?(?P<q>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=q)""",
    re.IGNORECASE,
)
_AXIOS_CFG_RE = re.compile(r"""\baxios\s*\(\s*\{""")
_NG_HTTP_RE = re.compile(
    r"""\b(?:this\.)?http\s*\.\s*(?P<m>get|post|put|patch|delete|head|options)\s*(?:<[^>]{0,80}>)?\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\+\s*)?(?P<q>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=q)""",
    re.IGNORECASE,
)
_KY_METHOD_RE = re.compile(
    r"""\bky\s*\.\s*(?P<m>get|post|put|patch|delete|head)\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\+\s*)?(?P<q>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=q)""",
    re.IGNORECASE,
)
_JQ_AJAX_RE = re.compile(r"""(?:\$|jQuery)\s*\.\s*ajax\s*\(\s*\{""")
_JQ_SHORT_RE = re.compile(
    r"""(?:\$|jQuery)\s*\.\s*(?P<m>get|post)\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\+\s*)?(?P<q>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=q)""",
    re.IGNORECASE,
)
_CFG_URL_RE = re.compile(r"""\burl\s*:\s*["'`](?P<url>[^"'`\r\n]{1,300})["'`]""", re.IGNORECASE)
_CFG_BLOCK_KEY_RE = re.compile(r"""\b(?P<k>data|params|body|json|searchParams)\s*:\s*\{""")
_XHR_OPEN_RE = re.compile(
    r"""\.open\s*\(\s*["'](?P<m>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*(?:[A-Za-z_$][\w$.]*\s*\+\s*)?(?P<q>["'`])(?P<url>[^"'`\r\n]{1,300})(?P=q)""",
    re.IGNORECASE,
)
_XHR_SEND_STR_RE = re.compile(r"""\.send\s*\(\s*["'](?P<data>[^"'\r\n]{1,500})["']\s*\)""")
_XHR_SEND_JSON_RE = re.compile(r"""\.send\s*\(\s*JSON\.stringify\s*\(\s*\{""")
_SEARCHPARAMS_MUT_RE = re.compile(
    r"""\bsearchParams\s*\.\s*(?:append|set)\s*\(\s*["'](?P<key>[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,48})["']\s*,""",
    re.IGNORECASE,
)
_GRAPHQL_OP_RE = re.compile(
    r"""\b(?:query|mutation)\s*(?:[A-Za-z_][A-Za-z0-9_]*)?\s*\((?P<vars>[^)]{1,600})\)""",
    re.DOTALL,
)
_GRAPHQL_VAR_RE = re.compile(r"""\$(?P<name>[A-Za-z_][A-Za-z0-9_]{0,48})\s*:""")
_URL_QUERY_LIT_RE = re.compile(
    r"""["'`](?P<url>(?:https?://[^\s"'`<>\\]{1,240}|/(?!/)[A-Za-z0-9._\-/%]{0,200})\?[^"'`<>\\\s#]{1,240})["'`]"""
)


def _split_tokens(name: str) -> List[str]:
    """Split camelCase, snake_case, kebab-case, dot, and bracket names into lowercase tokens."""
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [tok.lower() for tok in re.split(r"[^A-Za-z0-9]+", expanded) if tok]


def _is_static_asset_url(url_str: str) -> bool:
    path = (urlparse(url_str).path or "").lower()
    if "." not in path.rsplit("/", 1)[-1]:
        return False
    ext = "." + path.rsplit(".", 1)[-1]
    return ext in _STATIC_EXTS


def _mask_comments_preserving_lines(text: str, *, is_html: bool = False) -> str:
    """Replace HTML or JS/TS comments with spaces while preserving strings and newlines."""
    if not text:
        return text
    if is_html:
        return re.sub(
            r"<!--.*?-->",
            lambda m: "".join("\n" if ch == "\n" else " " for ch in m.group(0)),
            text,
            flags=re.DOTALL,
        )

    out: List[str] = []
    n = len(text)
    i = 0
    in_quote: Optional[str] = None
    escaped = False
    while i < n:
        ch = text[i]
        if in_quote:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                out.append("  ")
                i += 2
                while i < n and text[i] != "\n":
                    out.append(" ")
                    i += 1
                continue
            if nxt == "*":
                out.append("  ")
                i += 2
                while i < n:
                    if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                        out.append("  ")
                        i += 2
                        break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def classify_parameter(param_name: str, *, method: str = "GET") -> Tuple[List[str], str]:
    """Return ``(categories, confidence)`` for a parameter name, or ``([], 'low')`` if low-signal."""
    raw = param_name.strip().strip("[]")
    if not raw or len(raw) > 64:
        return [], "low"
    low = raw.lower()
    if low in _IGNORED_PARAMS or low.startswith(("utm_", "data-", "aria-")):
        return [], "low"

    norm = re.sub(r"[\-.]+", "_", low).strip("_")
    bracket_parts = [p for p in re.split(r"[\[\]]+", norm) if p]
    check_names = list(dict.fromkeys([norm] + bracket_parts))
    tokens = _split_tokens(raw)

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

    tok_set = set(tokens)
    for cat, rule_toks, is_strong in _TOKEN_CATEGORY_RULES:
        if cat in categories:
            continue
        if tok_set & rule_toks:
            categories.append(cat)
            best_strength = max(best_strength, 2 if is_strong else 1)

    # Compound *_id / *_ids / *_uuid / *_guid names imply IDOR/BOLA and SQLi
    if tokens and tokens[-1] in ("id", "ids") and len(tokens) >= 2 and tokens[0] not in ("session",):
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


_SCRIPT_BLOCK_RE = re.compile(
    r"<script\b[^>]*>(?P<js>.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)


def _mask_html_with_js_comments(html_text: str) -> Tuple[str, str]:
    """Return ``(html_masked, js_masked_with_preserved_lines)`` without HTML apostrophe corruption."""
    html_masked = _mask_comments_preserving_lines(html_text, is_html=True)
    # Build a same-length line-aligned JS buffer containing ONLY inline <script> bodies
    chars = ["\n" if ch == "\n" else " " for ch in html_masked]
    has_js = False
    for sm in _SCRIPT_BLOCK_RE.finditer(html_masked):
        raw_js = sm.group("js")
        if not raw_js.strip():
            continue
        has_js = True
        masked_js = _mask_comments_preserving_lines(raw_js, is_html=False)
        s_lo, s_hi = sm.start("js"), sm.end("js")
        chars[s_lo:s_hi] = list(masked_js)
    return html_masked, ("".join(chars) if has_js else "")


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
        clean = re.sub(r"\$\{[^}]+\}", "{param}", clean)
        clean = re.sub(r"\{\{[^}]+\}\}", "{param}", clean)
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


def _extract_balanced_brace(text: str, open_idx: int, max_len: int = 2500) -> Tuple[str, int]:
    """Return ``(inner_content, close_idx)`` for a balanced ``{...}`` ignoring quoted strings."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return "", open_idx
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
                return text[open_idx + 1 : idx], idx
    return text[open_idx + 1 : limit], limit


def _split_top_level_args(text: str, start_idx: int, max_len: int = 3000) -> List[str]:
    """Extract top-level comma-separated JS call arguments starting right after ``(``."""
    args: List[str] = []
    buf: List[str] = []
    depth_brace = 0
    depth_bracket = 0
    depth_paren = 0
    in_quote: Optional[str] = None
    escaped = False
    limit = min(len(text), start_idx + max_len)
    for idx in range(start_idx, limit):
        ch = text[idx]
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
        elif ch == "{":
            depth_brace += 1
            buf.append(ch)
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
            buf.append(ch)
        elif ch == "[":
            depth_bracket += 1
            buf.append(ch)
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
            buf.append(ch)
        elif ch == "(":
            depth_paren += 1
            buf.append(ch)
        elif ch == ")":
            if depth_brace == 0 and depth_bracket == 0 and depth_paren == 0:
                tail = "".join(buf).strip()
                if tail:
                    args.append(tail)
                return args
            depth_paren = max(0, depth_paren - 1)
            buf.append(ch)
        elif ch == "," and depth_brace == 0 and depth_bracket == 0 and depth_paren == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _extract_obj_keys(obj_text: str, *, _depth: int = 0, _prefix: str = "") -> List[str]:
    """Extract property names from JS object literals (incl. ES6 shorthand & nested objects up to depth 2)."""
    keys: List[str] = []
    seen: Set[str] = set()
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
            km = re.match(r"""^["']?([A-Za-z_][A-Za-z0-9_.\-]{0,48})["']?\s*:\s*(.*)$""", entry, re.DOTALL)
            if not km:
                continue
            key = km.group(1).strip()
            val = km.group(2).strip()
            low = key.lower()
            if low in _IGNORED_OBJ_KEYS:
                continue
            full_key = f"{_prefix}.{key}" if _prefix else key
            if val.startswith("{") and _depth < 1:
                inner, _ = _extract_balanced_brace(val, 0)
                sub_keys = _extract_obj_keys(inner, _depth=_depth + 1, _prefix=key)
                for sk in sub_keys:
                    sk_low = sk.lower()
                    if sk_low not in seen:
                        seen.add(sk_low)
                        keys.append(sk)
                # Also keep leaf key itself if nested object is empty or interesting
                if not sub_keys and low not in seen:
                    seen.add(low)
                    keys.append(full_key)
            else:
                if full_key.lower() not in seen:
                    seen.add(full_key.lower())
                    keys.append(full_key)
        else:
            km = re.fullmatch(r"""([A-Za-z_][A-Za-z0-9_]{0,48})""", entry)
            if km:
                key = km.group(1).strip()
                low = key.lower()
                if low not in _IGNORED_OBJ_KEYS and low not in seen:
                    full_key = f"{_prefix}.{key}" if _prefix else key
                    seen.add(low)
                    keys.append(full_key)
    return keys


def _extract_query_params(url_str: str) -> List[str]:
    qs = urlparse(url_str).query
    if not qs:
        return []
    return [k for k, _ in parse_qsl(qs, keep_blank_values=True) if k]


def _resolve_json_ref(root: Dict[str, Any], ref: str) -> Optional[Dict[str, Any]]:
    if not ref.startswith("#/"):
        return None
    cur: Any = root
    for seg in ref[2:].split("/"):
        seg = seg.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        else:
            return None
    return cur if isinstance(cur, dict) else None


def _collect_schema_properties(
    root: Dict[str, Any],
    schema: Any,
    *,
    _seen_refs: Optional[Set[str]] = None,
    _depth: int = 0,
) -> List[str]:
    if not isinstance(schema, dict) or _depth > 4:
        return []
    seen_refs = _seen_refs if _seen_refs is not None else set()
    if "$ref" in schema and isinstance(schema["$ref"], str):
        ref = schema["$ref"]
        if ref in seen_refs:
            return []
        seen_refs.add(ref)
        target = _resolve_json_ref(root, ref)
        return _collect_schema_properties(root, target, _seen_refs=seen_refs, _depth=_depth + 1)

    props: List[str] = []
    if isinstance(schema.get("properties"), dict):
        props.extend(k for k in schema["properties"].keys() if isinstance(k, str))
    for comb in ("allOf", "oneOf", "anyOf"):
        items = schema.get(comb)
        if isinstance(items, list):
            for sub in items:
                props.extend(_collect_schema_properties(root, sub, _seen_refs=seen_refs, _depth=_depth + 1))
    return props


def _find_json_key_line(body: str, key: str) -> int:
    m = re.search(rf'"name"\s*:\s*"{re.escape(key)}"', body)
    if not m:
        m = re.search(rf'"{re.escape(key)}"\s*:', body)
    return _line_number(body, m.start()) if m else 1


def _extract_openapi_candidates(
    doc_url: str,
    body: str,
    target_url: str,
) -> List[Tuple[str, str, str, str, int]]:
    """Extract (method, endpoint, param, source, line) from OpenAPI/Swagger JSON (with $ref & allOf)."""
    stripped = body.lstrip()
    if not stripped.startswith("{") or '"paths"' not in body:
        return []
    try:
        data = json.loads(body)
    except Exception:
        return []
    if not isinstance(data, dict) or not ("openapi" in data or "swagger" in data):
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
                if not isinstance(p_obj, dict):
                    continue
                if "$ref" in p_obj and isinstance(p_obj["$ref"], str):
                    p_obj = _resolve_json_ref(data, p_obj["$ref"]) or {}
                p_name = p_obj.get("name")
                if isinstance(p_name, str) and p_name:
                    p_in = str(p_obj.get("in") or "").lower()
                    eff_method = "HEADER" if p_in == "header" else m_up
                    out.append((eff_method, full_ep, p_name, "openapi", _find_json_key_line(body, p_name)))
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                if "$ref" in req_body and isinstance(req_body["$ref"], str):
                    req_body = _resolve_json_ref(data, req_body["$ref"]) or {}
                if isinstance(req_body.get("content"), dict):
                    for media_obj in req_body["content"].values():
                        if not isinstance(media_obj, dict):
                            continue
                        for prop_name in _collect_schema_properties(data, media_obj.get("schema")):
                            out.append((m_up, full_ep, prop_name, "openapi", _find_json_key_line(body, prop_name)))
    return out


def _source_provenance(
    source_url: str,
    provenance_map: Dict[str, Dict[str, Any]],
) -> Tuple[bool, str, str]:
    """Return ``(from_source_map, original_source_path, display_source_file)``."""
    prov = provenance_map.get(source_url, {})
    from_sm = bool(prov.get("from_source_map"))
    orig_path = str(prov.get("original_source_path") or "")
    if not from_sm and " -> " in source_url:
        _map_part, _, orig_part = source_url.partition(" -> ")
        if orig_part.strip():
            from_sm = True
            orig_path = orig_part.strip()
    src_file = orig_path if orig_path else (urlparse(source_url).path.rsplit("/", 1)[-1] or source_url)
    return from_sm, orig_path, src_file


def extract_all_parameters(
    *,
    target_url: str,
    results: Sequence[Any] = (),
    page_bodies: Iterable[Tuple[str, str]] = (),
    secret_provenance: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Collect ALL discovered parameters across ALL HTTP methods with exact file & line metadata."""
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
        if not p_clean or len(p_clean) > 64:
            return
        if p_clean.lower() in _IGNORED_PARAMS or p_clean.lower().startswith(("utm_", "data-", "aria-")):
            return
        m_up = method.upper() if method else "GET"
        ep_clean = _strip_query_and_frag(endpoint) if endpoint else _strip_query_and_frag(source_url)
        dedup_key = (m_up, ep_clean.lower(), p_clean.lower())
        from_sm, orig_path, src_file = _source_provenance(source_url, provenance_map)

        existing = merged.get(dedup_key)
        if existing is not None:
            if source not in existing["sources"]:
                existing["sources"].append(source)
            if existing["line"] <= 1 and line > 1:
                existing["line"] = line
            if from_sm and not existing["from_source_map"]:
                existing["from_source_map"] = True
                existing["original_source_path"] = orig_path
                existing["source_file"] = src_file
            return

        merged[dedup_key] = {
            "parameter": p_clean,
            "method": m_up,
            "endpoint": ep_clean,
            "sources": [source],
            "source_url": source_url,
            "source_file": src_file,
            "line": max(1, int(line)),
            "from_source_map": from_sm,
            "original_source_path": orig_path,
        }

    # 1. Discovered URLs & any existing --param-mine active findings
    for res in results:
        r_url = getattr(res, "url", "") or ""
        r_method = (getattr(res, "method", "") or "GET").upper()
        if r_method in ("CDP", ""):
            r_method = "GET"
        r_note = getattr(res, "note", "") or ""
        disc_src = getattr(res, "discovery_source", "") or ""

        if disc_src == "param_mine_observed":
            # Already collected directly from URLs/bodies with exact file & line metadata
            continue

        if disc_src == "param_mine" and r_note.startswith("PARAM"):
            prefix, _, rest = r_note.partition(":")
            p_name = rest.split()[0].strip() if rest else ""
            if prefix in ("PARAM-POST", "PARAM-JSON"):
                pm = "POST"
            elif prefix == "PARAM-HDR":
                pm = "HEADER"
            elif prefix == "PARAM-PUT":
                pm = "PUT"
            elif prefix == "PARAM-PATCH":
                pm = "PATCH"
            elif prefix == "PARAM-DELETE":
                pm = "DELETE"
            elif prefix == "PARAM-HEAD":
                pm = "HEAD"
            elif prefix == "PARAM-OPTIONS":
                pm = "OPTIONS"
            else:
                pm = "GET"
            _record(
                method=pm,
                endpoint=r_url,
                param=p_name,
                source="param_mine",
                source_url=getattr(res, "source_page", "") or r_url,
                line=1,
            )
            continue

        if "?" in r_url and same_origin(r_url, target_url) and not _is_static_asset_url(r_url):
            for q_param in _extract_query_params(r_url):
                _record(method=r_method, endpoint=r_url, param=q_param, source="query", source_url=r_url, line=1)

    # 2. Collected pages, JS/TS/JSX/TSX bundles, browser Sources, OpenAPI specs & source-map contents
    seen_bodies: Set[Tuple[str, int]] = set()
    for doc_url, raw_body in page_bodies:
        if not raw_body or not isinstance(raw_body, str):
            continue
        body_key = (doc_url, len(raw_body))
        if body_key in seen_bodies:
            continue
        seen_bodies.add(body_key)

        doc_base = doc_url.split(" -> ", 1)[0].strip() if " -> " in doc_url else doc_url
        raw_slice = raw_body[:MAX_PARAM_AUDIT_BODY_BYTES]
        low_head = raw_slice.lstrip()[:200].lower()
        is_json = low_head.startswith(("{", "["))
        is_html = "<html" in low_head or "<!doctype" in low_head or "<form" in raw_slice.lower() or "hx-" in raw_slice.lower()

        # 2a. OpenAPI / Swagger JSON
        if is_json:
            for m_up, full_ep, p_name, src, ln in _extract_openapi_candidates(doc_base, raw_slice, target_url):
                _record(method=m_up, endpoint=full_ep, param=p_name, source=src, source_url=doc_url, line=ln)

        # Mask comments while keeping every '\n' intact so line numbers match original source
        if is_html:
            html_body, js_body = _mask_html_with_js_comments(raw_slice)
        else:
            html_body = ""
            js_body = _mask_comments_preserving_lines(raw_slice, is_html=False) if not is_json else ""

        # 2b. HTML <form>, htmx attributes, and unquoted query links
        if html_body:
            for fm in _FORM_RE.finditer(html_body):
                f_attrs = {
                    am.group("name").lower(): (
                        am.group("dq") if am.group("dq") is not None else (am.group("sq") if am.group("sq") is not None else (am.group("uq") or ""))
                    )
                    for am in _ATTR_RE.finditer(fm.group("attrs"))
                }
                form_method = (f_attrs.get("method") or "GET").upper()
                if form_method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                    form_method = "GET"
                form_ep = _safe_resolve(doc_base, f_attrs.get("action") or doc_base, target_url)
                if not form_ep:
                    continue
                for q_param in _extract_query_params(form_ep):
                    _record(
                        method="GET",
                        endpoint=form_ep,
                        param=q_param,
                        source="html_form_action",
                        source_url=doc_url,
                        line=_line_number(html_body, fm.start()),
                    )
                for flm in _FIELD_RE.finditer(fm.group("body")):
                    field_attrs = {
                        am.group("name").lower(): (
                            am.group("dq") if am.group("dq") is not None else (am.group("sq") if am.group("sq") is not None else (am.group("uq") or ""))
                        )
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
                    eff_ep = _safe_resolve(doc_base, field_attrs["formaction"], target_url) if field_attrs.get("formaction") else form_ep
                    if eff_ep:
                        _record(
                            method=eff_method,
                            endpoint=eff_ep,
                            param=fname,
                            source="html_form",
                            source_url=doc_url,
                            line=_line_number(html_body, fm.start("body") + flm.start()),
                        )

            for hm in _HTMX_TAG_RE.finditer(html_body):
                attrs = {
                    am.group("name").lower(): (
                        am.group("dq") if am.group("dq") is not None else (am.group("sq") if am.group("sq") is not None else (am.group("uq") or ""))
                    )
                    for am in _ATTR_RE.finditer(hm.group("attrs"))
                }
                ln = _line_number(html_body, hm.start())
                for hx_m in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    hx_url = attrs.get(f"hx-{hx_m.lower()}")
                    if not hx_url:
                        continue
                    ep = _safe_resolve(doc_base, hx_url, target_url)
                    if not ep:
                        continue
                    for q_param in _extract_query_params(ep):
                        _record(method=hx_m, endpoint=ep, param=q_param, source="htmx", source_url=doc_url, line=ln)
                    hx_vals = attrs.get("hx-vals") or ""
                    if hx_vals.strip().startswith("{"):
                        for key in _extract_obj_keys(hx_vals.strip()[1:-1]):
                            _record(method=hx_m, endpoint=ep, param=key, source="htmx", source_url=doc_url, line=ln)

            for uqm in _HTML_UNQUOTED_QS_RE.finditer(html_body):
                ep = _safe_resolve(doc_base, uqm.group("url"), target_url)
                if ep and not _is_static_asset_url(ep):
                    ln = _line_number(html_body, uqm.start())
                    for q_param in _extract_query_params(ep):
                        _record(method="GET", endpoint=ep, param=q_param, source="html_link", source_url=doc_url, line=ln)

        # 2c. fetch(url, { method, body }) & new Request(url, { method, body })
        for fm in _FETCH_RE.finditer(js_body):
            raw_u = fm.group("url")
            ep = _safe_resolve(doc_base, raw_u, target_url)
            if not ep:
                continue
            opts = _extract_balanced_brace(js_body, fm.end() - 1)[0] if js_body[fm.end() - 1 : fm.end()] == "{" else ""
            mm = _METHOD_OPT_RE.search(opts)
            m_up = mm.group("m").upper() if mm else "GET"
            ln = _line_number(js_body, fm.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_fetch", source_url=doc_url, line=ln)
            for jm in _JSON_STRINGIFY_RE.finditer(opts):
                inner, _ = _extract_balanced_brace(opts, jm.end() - 1)
                for key in _extract_obj_keys(inner):
                    _record(method=m_up, endpoint=ep, param=key, source="js_fetch", source_url=doc_url, line=ln)
            for um in _URLSEARCHPARAMS_OBJ_RE.finditer(opts):
                inner, _ = _extract_balanced_brace(opts, um.end() - 1)
                for key in _extract_obj_keys(inner):
                    _record(method=m_up, endpoint=ep, param=key, source="js_fetch", source_url=doc_url, line=ln)
            for usm in _URLSEARCHPARAMS_STR_RE.finditer(opts):
                for key, _ in parse_qsl(usm.group("qs"), keep_blank_values=True):
                    _record(method=m_up, endpoint=ep, param=key, source="js_fetch", source_url=doc_url, line=ln)
            for bsm in _BODY_STR_RE.finditer(opts):
                raw_data = bsm.group("data").strip()
                if raw_data.startswith("{"):
                    for key in _extract_obj_keys(raw_data[1:-1] if raw_data.endswith("}") else raw_data[1:]):
                        _record(method=m_up, endpoint=ep, param=key, source="js_fetch", source_url=doc_url, line=ln)
                elif "=" in raw_data:
                    for key, _ in parse_qsl(raw_data, keep_blank_values=True):
                        _record(method=m_up, endpoint=ep, param=key, source="js_fetch", source_url=doc_url, line=ln)
            # Variable-scoped FormData / URLSearchParams .append/.set (eliminates cross-fetch bleed!)
            bvm = _BODY_VAR_RE.search(opts)
            if bvm:
                var_name = bvm.group("var")
                if var_name.lower() not in ("null", "undefined", "headers", "json"):
                    win = js_body[max(0, fm.start() - 1200) : fm.start()]
                    var_re = re.compile(
                        rf"""\b{re.escape(var_name)}\s*\.\s*(?:append|set)\s*\(\s*["'](?P<key>[A-Za-z_][A-Za-z0-9_.\-\[\]]{{0,48}})["']\s*,""",
                    )
                    for fam in var_re.finditer(win):
                        _record(method=m_up, endpoint=ep, param=fam.group("key"), source="js_fetch", source_url=doc_url, line=ln)

        # 2d. axios.<method>(url, arg2, arg3) — inspects BOTH body and 3rd-arg config.params!
        for am in _AXIOS_METHOD_RE.finditer(js_body):
            m_up = am.group("m").upper()
            ep = _safe_resolve(doc_base, am.group("url"), target_url)
            if not ep:
                continue
            ln = _line_number(js_body, am.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_axios", source_url=doc_url, line=ln)
            call_open = js_body.find("(", am.start())
            args = _split_top_level_args(js_body, call_open + 1) if call_open != -1 else []
            for arg_idx, arg_txt in enumerate(args[1:3], start=1):
                if not arg_txt.startswith("{"):
                    continue
                inner, _ = _extract_balanced_brace(arg_txt, 0)
                if re.search(r"\b(?:params|data)\s*:\s*\{", inner):
                    for bm in _CFG_BLOCK_KEY_RE.finditer(inner):
                        blk, _ = _extract_balanced_brace(inner, bm.end() - 1)
                        for key in _extract_obj_keys(blk):
                            _record(method=m_up, endpoint=ep, param=key, source="js_axios", source_url=doc_url, line=ln)
                elif arg_idx == 1 and m_up in ("POST", "PUT", "PATCH"):
                    for key in _extract_obj_keys(inner):
                        _record(method=m_up, endpoint=ep, param=key, source="js_axios", source_url=doc_url, line=ln)

        for acm in _AXIOS_CFG_RE.finditer(js_body):
            opts, _ = _extract_balanced_brace(js_body, acm.end() - 1)
            um = _CFG_URL_RE.search(opts)
            if not um:
                continue
            ep = _safe_resolve(doc_base, um.group("url"), target_url)
            if not ep:
                continue
            mm = _METHOD_OPT_RE.search(opts)
            m_up = mm.group("m").upper() if mm else "GET"
            ln = _line_number(js_body, acm.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_axios", source_url=doc_url, line=ln)
            for bm in _CFG_BLOCK_KEY_RE.finditer(opts):
                blk, _ = _extract_balanced_brace(opts, bm.end() - 1)
                for key in _extract_obj_keys(blk):
                    _record(method=m_up, endpoint=ep, param=key, source="js_axios", source_url=doc_url, line=ln)

        # 2e. Angular HttpClient (this.http.<method>) & ky.<method>
        for nm in _NG_HTTP_RE.finditer(js_body):
            m_up = nm.group("m").upper()
            ep = _safe_resolve(doc_base, nm.group("url"), target_url)
            if not ep:
                continue
            ln = _line_number(js_body, nm.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_http", source_url=doc_url, line=ln)
            call_open = js_body.find("(", nm.start())
            args = _split_top_level_args(js_body, call_open + 1) if call_open != -1 else []
            for arg_idx, arg_txt in enumerate(args[1:3], start=1):
                if not arg_txt.startswith("{"):
                    continue
                inner, _ = _extract_balanced_brace(arg_txt, 0)
                if re.search(r"\b(?:params|body|data)\s*:\s*\{", inner):
                    for bm in _CFG_BLOCK_KEY_RE.finditer(inner):
                        blk, _ = _extract_balanced_brace(inner, bm.end() - 1)
                        for key in _extract_obj_keys(blk):
                            _record(method=m_up, endpoint=ep, param=key, source="js_http", source_url=doc_url, line=ln)
                elif arg_idx == 1 and m_up in ("POST", "PUT", "PATCH"):
                    for key in _extract_obj_keys(inner):
                        _record(method=m_up, endpoint=ep, param=key, source="js_http", source_url=doc_url, line=ln)

        for km in _KY_METHOD_RE.finditer(js_body):
            m_up = km.group("m").upper()
            ep = _safe_resolve(doc_base, km.group("url"), target_url)
            if not ep:
                continue
            ln = _line_number(js_body, km.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_ky", source_url=doc_url, line=ln)
            call_open = js_body.find("(", km.start())
            args = _split_top_level_args(js_body, call_open + 1) if call_open != -1 else []
            if len(args) >= 2 and args[1].startswith("{"):
                opts, _ = _extract_balanced_brace(args[1], 0)
                for bm in _CFG_BLOCK_KEY_RE.finditer(opts):
                    blk, _ = _extract_balanced_brace(opts, bm.end() - 1)
                    for key in _extract_obj_keys(blk):
                        _record(method=m_up, endpoint=ep, param=key, source="js_ky", source_url=doc_url, line=ln)

        # 2f. jQuery $.ajax / $.get / $.post
        for jm in _JQ_AJAX_RE.finditer(js_body):
            opts, _ = _extract_balanced_brace(js_body, jm.end() - 1)
            um = _CFG_URL_RE.search(opts)
            if not um:
                continue
            ep = _safe_resolve(doc_base, um.group("url"), target_url)
            if not ep:
                continue
            mm = _METHOD_OPT_RE.search(opts)
            m_up = mm.group("m").upper() if mm else "GET"
            ln = _line_number(js_body, jm.start())
            for bm in _CFG_BLOCK_KEY_RE.finditer(opts):
                blk, _ = _extract_balanced_brace(opts, bm.end() - 1)
                for key in _extract_obj_keys(blk):
                    _record(method=m_up, endpoint=ep, param=key, source="js_jquery", source_url=doc_url, line=ln)

        for jsm in _JQ_SHORT_RE.finditer(js_body):
            m_up = jsm.group("m").upper()
            ep = _safe_resolve(doc_base, jsm.group("url"), target_url)
            if not ep:
                continue
            ln = _line_number(js_body, jsm.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_jquery", source_url=doc_url, line=ln)
            call_open = js_body.find("(", jsm.start())
            args = _split_top_level_args(js_body, call_open + 1) if call_open != -1 else []
            if len(args) >= 2 and args[1].startswith("{"):
                inner, _ = _extract_balanced_brace(args[1], 0)
                for key in _extract_obj_keys(inner):
                    _record(method=m_up, endpoint=ep, param=key, source="js_jquery", source_url=doc_url, line=ln)

        # 2g. XMLHttpRequest.open() + nearby .send()
        for xm in _XHR_OPEN_RE.finditer(js_body):
            m_up = xm.group("m").upper()
            ep = _safe_resolve(doc_base, xm.group("url"), target_url)
            if not ep:
                continue
            ln = _line_number(js_body, xm.start())
            for q_param in _extract_query_params(ep):
                _record(method=m_up, endpoint=ep, param=q_param, source="js_xhr", source_url=doc_url, line=ln)
            win = js_body[xm.end() : min(len(js_body), xm.end() + 400)]
            sm = _XHR_SEND_STR_RE.search(win)
            if sm:
                raw_data = sm.group("data").strip()
                if raw_data.startswith("{"):
                    for key in _extract_obj_keys(raw_data[1:-1] if raw_data.endswith("}") else raw_data[1:]):
                        _record(method=m_up, endpoint=ep, param=key, source="js_xhr", source_url=doc_url, line=ln)
                elif "=" in raw_data:
                    for key, _ in parse_qsl(raw_data, keep_blank_values=True):
                        _record(method=m_up, endpoint=ep, param=key, source="js_xhr", source_url=doc_url, line=ln)
            sjm = _XHR_SEND_JSON_RE.search(win)
            if sjm:
                inner, _ = _extract_balanced_brace(win, sjm.end() - 1)
                for key in _extract_obj_keys(inner):
                    _record(method=m_up, endpoint=ep, param=key, source="js_xhr", source_url=doc_url, line=ln)

        # 2h. URL.searchParams.set/append()
        for spm in _SEARCHPARAMS_MUT_RE.finditer(js_body):
            _record(
                method="GET",
                endpoint=doc_base,
                param=spm.group("key"),
                source="js_searchparams",
                source_url=doc_url,
                line=_line_number(js_body, spm.start()),
            )

        # 2i. GraphQL query/mutation variable declarations
        if "graphql" in js_body.lower() or "mutation" in js_body or "query(" in js_body.replace(" ", ""):
            gql_ep = _safe_resolve(doc_base, "/graphql", target_url) or doc_base
            for gom in _GRAPHQL_OP_RE.finditer(js_body):
                vars_txt = gom.group("vars")
                # Require GraphQL type syntax ($var: Type) to avoid matching ordinary JS calls
                gql_vars = list(_GRAPHQL_VAR_RE.finditer(vars_txt))
                if not gql_vars:
                    continue
                ln = _line_number(js_body, gom.start())
                for gvm in gql_vars:
                    _record(method="POST", endpoint=gql_ep, param=gvm.group("name"), source="graphql", source_url=doc_url, line=ln)

        # 2j. Same-origin non-static URL query literals (skips .js?v=1, .png?s=64, .jpg?q=80, etc.)
        # Run on HTML (outside comments) AND JS (outside comments) so neither hides the other
        for lit_body in ((html_body, js_body) if is_html else (js_body,)):
            if not lit_body:
                continue
            for lm in _URL_QUERY_LIT_RE.finditer(lit_body):
                ep = _safe_resolve(doc_base, lm.group("url"), target_url)
                if not ep or _is_static_asset_url(ep):
                    continue
                ln = _line_number(lit_body, lm.start())
                for q_param in _extract_query_params(ep):
                    _record(method="GET", endpoint=ep, param=q_param, source="url_literal", source_url=doc_url, line=ln)

    all_params = list(merged.values())
    all_params.sort(key=lambda item: (item["endpoint"], item["method"], item["parameter"].lower(), item["line"]))
    return all_params


def audit_vulnerable_parameters(
    *,
    target_url: str,
    results: Sequence[Any] = (),
    page_bodies: Iterable[Tuple[str, str]] = (),
    secret_provenance: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Passively extract and classify potentially vulnerable parameters across HTTP methods."""
    findings: List[Dict[str, Any]] = []
    for item in extract_all_parameters(
        target_url=target_url,
        results=results,
        page_bodies=page_bodies,
        secret_provenance=secret_provenance,
    ):
        cats, conf = classify_parameter(item["parameter"], method=item["method"])
        if not cats:
            continue
        enriched = dict(item)
        enriched["categories"] = list(cats)
        enriched["confidence"] = conf
        enriched["passive"] = True
        findings.append(enriched)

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
