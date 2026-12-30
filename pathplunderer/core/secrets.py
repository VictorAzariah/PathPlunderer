"""Enhanced passive secrets, cloud config, AES key/IV, and Base64 detection engine.

All checks are strictly passive / static text analysis — discovered keys or
credentials are never validated against external services or used in requests.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from bisect import bisect_right
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from ..constants import SECRET_PATTERNS

# Safety bounds for regex & Base64 inspection
_MAX_SCAN_BYTES = 2 * 1024 * 1024
_MIN_B64_LEN = 16
_MAX_B64_LEN = 4096
_MAX_B64_CANDIDATES = 400
_MAX_CRYPTO_SCOPE_CHARS = 6000

_CONFIDENCE_RANK = {"high": 4, "medium": 3, "low": 2, "info": 1}

# Specificity priority when two rules match the exact same (file, line, value)
_SPECIFICITY_BONUS: Dict[str, int] = {
    "Google Gemini API Key": 30,
    "Google Maps API Key": 30,
    "Firebase Web API Key (Client Config)": 25,
    "Firebase Service Account": 35,
    "Firebase Server Key": 35,
    "Firebase Credential": 30,
    "Firebase Client Configuration": 10,
    "Google OAuth Client Secret": 30,
    "Hardcoded AES Key": 40,
    "Hardcoded AES IV": 40,
    "Hardcoded Password": 20,
    "Hardcoded Username": 16,
    "Encryption Key": 25,
    "Encryption Secret": 25,
    "Application Secret": 20,
    "Salt Value": 18,
}

# Placeholder / non-secret values rejected for password & generic secret heuristics
_PLACEHOLDER_EXACT: frozenset[str] = frozenset({
    "password", "passwd", "pwd", "pass", "secret", "mysecret", "changeme",
    "change_me", "change-me", "placeholder", "example", "examplepassword",
    "sample", "dummy", "default", "null", "none", "nil", "undefined",
    "true", "false", "nan", "empty", "blank", "required", "optional",
    "invalid", "incorrect", "missing", "unknown", "redacted", "masked",
    "hidden", "removed", "obfuscated", "todo", "fixme", "tbd", "n/a",
    "na", "yourpassword", "your_password", "your-password", "yoursecret",
    "your_secret", "your-secret", "your_api_key", "your-api-key",
    "yourapikey", "replace_me", "replaceme", "insert_here", "enter_password",
    "enterpassword", "newpassword", "oldpassword", "confirmpassword",
    "repeatpassword", "currentpassword", "testpassword", "fakepassword",
    "password123", "passw0rd", "qwerty", "qwertyuiop", "abcdefgh",
    "12345678", "123456789", "1234567890", "00000000", "xxxxxxxx",
    "********", "........", "--------", "test", "testing", "demo", "admin",
    "string", "value", "text", "secretvalue", "env_secret", "my_password",
    "my-password", "secret_key", "app_secret", "client_secret", "api_secret",
    "encryption_key", "salt", "random", "foo", "bar", "baz",
})

_PLACEHOLDER_SUBSTRINGS: Tuple[str, ...] = (
    "your_password", "your-password", "your_secret", "your-secret",
    "your_api", "your-api", "your_key", "your-key", "replace_me",
    "replace-me", "change_me", "change-me", "changeme", "insert_",
    "enter your", "enter password", "must be at least", "please enter",
    "forgot password", "reset password", "confirm password", "invalid password",
    "incorrect password", "example_", "example-", "sample_", "sample-",
    "dummy_", "dummy-", "placeholder", "todo_", "todo-", "fixme",
    "xxxx", "****", "process.env", "os.environ", "os.getenv", "getenv(",
    "env[", "env.", "localstorage", "sessionstorage", "document.", "window.",
    "this.", "props.", "state.", "config.", "settings.", "options.", "params.",
    "form.", "formdata", "req.body", "req.query", "args.", "request.",
    "{{", "}}", "${", "<%", "%>", "%(", "REDACTED", "MASKED",
)

_IGNORED_EMAIL_DOMAINS: frozenset[str] = frozenset({
    "example.com", "example.org", "example.net", "example.edu",
    "test.com", "test.org", "test.local", "domain.com", "mydomain.com",
    "yourdomain.com", "email.com", "mail.com", "yoursite.com",
    "company.com", "mycompany.com", "placeholder.com", "localhost",
    "sentry.io", "wixpress.com", "w3.org", "schema.org", "npmjs.org",
    "github.com", "githubusercontent.com", "opensource.org", "apache.org",
    "noreply.github.com", "users.noreply.github.com", "invalid", "local",
})

_NON_EMAIL_TLDS: frozenset[str] = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "avif",
    "css", "scss", "less", "js", "mjs", "cjs", "ts", "tsx", "jsx", "map",
    "json", "xml", "woff", "woff2", "ttf", "eot", "otf", "mp4", "mp3",
    "pdf", "zip", "gz", "tar", "wasm", "min",
})

_STRONG_PASSWORD_KEYS: frozenset[str] = frozenset({
    "db_password", "db_pass", "dbpassword", "dbpass", "database_password",
    "mysql_password", "mysql_pass", "postgres_password", "postgresql_password",
    "pg_password", "redis_password", "mongo_password", "mongodb_password",
    "admin_password", "admin_pass", "root_password", "smtp_password",
    "smtp_pass", "mail_password", "email_password", "ldap_password",
    "client_secret", "clientsecret", "oauth_client_secret", "app_secret",
    "appsecret", "auth_secret", "api_secret", "apisecret", "jwt_secret",
    "session_secret", "signing_secret", "webhook_secret", "hmac_secret",
    "store_password", "keystore_password", "truststore_password", "passphrase",
    "master_password", "private_key_password", "ssh_passphrase",
})

# Regexes for enhanced detection
_GOOGLE_API_KEY_RE = re.compile(r"AIza[0-9A-Za-z\-_]{35}")
_FIREBASE_OBJECT_RE = re.compile(r"\{[^{}]{20,2000}\}", re.DOTALL)
_FIREBASE_FIELD_RE = re.compile(
    r'["\']?(apiKey|authDomain|databaseURL|projectId|storageBucket|'
    r'messagingSenderId|appId|measurementId)["\']?\s*[:=]\s*["\']([^"\'\r\n]{2,200})["\']'
)
_FIREBASE_CRED_KV_RE = re.compile(
    r'(?i)["\']?(firebase[_\-]?(?:secret|private[_\-]?key|admin[_\-]?key|token|auth[_\-]?secret)|'
    r'FIREBASE_(?:SECRET|PRIVATE_KEY|ADMIN_KEY|TOKEN))["\']?\s*[:=]\s*["\']([^"\'\r\n]{8,256})["\']'
)
_CRYPTO_KV_RE = re.compile(
    r'(?i)\b(?P<key>'
    r'encryption[_\-]?key|encrypt[_\-]?key|enc[_\-]?key|cipher[_\-]?key|'
    r'encryption[_\-]?secret|encrypt[_\-]?secret|enc[_\-]?secret|'
    r'aes[_\-]?key|aes[_\-]?secret|aes[_\-]?iv|cipher[_\-]?iv|enc(?:ryption)?[_\-]?iv|'
    r'secret[_\-]?key|signing[_\-]?key|master[_\-]?key|hmac[_\-]?key|'
    r'hmac[_\-]?secret|jwt[_\-]?secret|session[_\-]?secret|app[_\-]?secret|'
    r'crypto[_\-]?secret|auth[_\-]?secret|api[_\-]?secret|client[_\-]?secret|'
    r'hash[_\-]?salt|password[_\-]?salt|crypto[_\-]?salt|pbkdf2[_\-]?salt|app[_\-]?salt|salt'
    r')\b["\']?\s*(?:[:=])\s*(?:["\'](?P<qval>[^"\'\r\n]{4,256})["\']|(?P<uval>[A-Za-z0-9+/=_\-!@#$%^&*.]{8,128}))'
)
_PASSWORD_KV_RE = re.compile(
    r'(?i)(?:^|[\s,{;(\[])["\']?(?P<key>'
    r'db[_\-]?password|db[_\-]?pass|database[_\-]?password|'
    r'mysql[_\-]?password|mysql[_\-]?pass|postgres(?:ql)?[_\-]?password|pg[_\-]?password|'
    r'redis[_\-]?password|mongo(?:db)?[_\-]?password|'
    r'admin[_\-]?password|admin[_\-]?pass|root[_\-]?password|'
    r'smtp[_\-]?password|smtp[_\-]?pass|mail[_\-]?password|email[_\-]?password|'
    r'ldap[_\-]?password|store[_\-]?password|keystore[_\-]?password|truststore[_\-]?password|'
    r'client[_\-]?secret|oauth[_\-]?client[_\-]?secret|app[_\-]?secret|auth[_\-]?secret|'
    r'api[_\-]?secret|jwt[_\-]?secret|session[_\-]?secret|webhook[_\-]?secret|'
    r'master[_\-]?password|private[_\-]?key[_\-]?password|ssh[_\-]?passphrase|'
    r'passphrase|password|passwd|pwd|dbpass|appsecret|clientsecret'
    r')["\']?\s*(?P<op>[:=])\s*'
    r'(?:["\'](?P<qval>[^"\'\r\n]{4,128})["\']|(?P<uval>[^\s"\'<>{}\[\],;)]{6,128}))',
    re.MULTILINE,
)

_STRONG_USERNAME_KEYS: frozenset[str] = frozenset({
    "db_user", "db_username", "database_user", "database_username",
    "mysql_user", "mysql_username", "postgres_user", "postgres_username",
    "postgresql_user", "pg_user", "pguser", "mongo_user", "mongodb_user",
    "redis_user", "smtp_user", "smtp_username", "mail_user", "mail_username",
    "email_user", "ftp_user", "ftp_username", "ssh_user", "ssh_username",
    "ldap_user", "ldap_username", "bind_dn", "admin_user", "admin_username",
    "root_user", "root_username", "service_user", "service_account_user",
    "api_user", "api_username", "auth_user", "auth_username",
    "basic_auth_user", "login_user", "login_username", "client_user",
    "keystore_user", "jdbc_username", "datasource_username",
    "spring_datasource_username",
})

_USERNAME_PLACEHOLDER_EXACT: frozenset[str] = frozenset({
    "username", "user_name", "user-name", "user", "users", "usr", "uname",
    "login", "account", "profile", "member", "author", "owner", "viewer",
    "editor", "name", "firstname", "lastname", "fullname", "displayname",
    "text", "string", "email", "number", "hidden", "input", "field", "label",
    "value", "required", "optional", "invalid", "incorrect", "missing",
    "unknown", "default", "example", "sample", "dummy", "placeholder",
    "test", "testing", "demo", "guest", "anonymous", "none", "null", "nil",
    "undefined", "true", "false", "nan", "todo", "fixme", "changeme",
    "change_me", "your_username", "your-username", "your_user", "youremail",
    "john", "jane", "johndoe", "john.doe", "janedoe", "alice", "bob",
    "foo", "bar", "baz", "user123", "username123", "empty", "blank",
    "current", "active", "system", "public", "private", "local", "global",
    "error", "success", "ok", "id", "key", "title", "info", "data", "item",
    "list", "all", "any", "new", "old", "password", "passwd", "pwd", "secret",
    "form-control", "text-muted", "n/a", "na", "tbd", "redacted", "masked",
})

_USERNAME_PLACEHOLDER_SUBSTRINGS: Tuple[str, ...] = (
    "your_user", "your-user", "your_name", "your-name", "enter ",
    "please ", "invalid ", "incorrect ", "must be ", "required",
    "placeholder", "example_", "example-", "sample_", "sample-",
    "dummy_", "dummy-", "todo_", "todo-", "fixme", "change_me",
    "change-me", "changeme", "xxxx", "****",
    "process.env", "os.environ", "os.getenv", "getenv(",
    "env[", "env.", "localstorage", "sessionstorage", "document.", "window.",
    "this.", "props.", "state.", "config.", "settings.", "options.", "params.",
    "form.", "formdata", "req.body", "req.query", "args.", "request.",
    "{{", "}}", "${", "<%", "%>", "%(", "redacted", "masked",
)

_USERNAME_KV_RE = re.compile(
    r'(?i)(?:^|[\s,{;(\[])["\']?(?P<key>'
    r'spring[._]datasource[._]username|jdbc[_\-]?username|datasource[_\-]?username|'
    r'db[_\-]?username|db[_\-]?user|database[_\-]?username|database[_\-]?user|'
    r'mysql[_\-]?username|mysql[_\-]?user|postgres(?:ql)?[_\-]?username|postgres(?:ql)?[_\-]?user|'
    r'pg[_\-]?user|pguser|mongo(?:db)?[_\-]?username|mongo(?:db)?[_\-]?user|redis[_\-]?user|'
    r'smtp[_\-]?username|smtp[_\-]?user|mail[_\-]?username|mail[_\-]?user|email[_\-]?user|'
    r'ftp[_\-]?username|ftp[_\-]?user|ssh[_\-]?username|ssh[_\-]?user|'
    r'ldap[_\-]?username|ldap[_\-]?user|bind[_\-]?dn|'
    r'admin[_\-]?username|admin[_\-]?user|root[_\-]?username|root[_\-]?user|'
    r'service[_\-]?account[_\-]?user|service[_\-]?user|'
    r'api[_\-]?username|api[_\-]?user|auth[_\-]?username|auth[_\-]?user|'
    r'basic[_\-]?auth[_\-]?user|login[_\-]?username|login[_\-]?user|'
    r'client[_\-]?user|keystore[_\-]?user|'
    r'username|user_name|user-name|uname|usr'
    r')["\']?\s*(?P<op>[:=])\s*'
    r'(?:["\'](?P<qval>[^"\'\r\n]{2,64})["\']|(?P<uval>[^\s"\'<>{}\[\],;)]{2,64}))',
    re.MULTILINE,
)

_CRED_NEARBY_RE = re.compile(
    r'(?i)(?:\b(?:password|passwd|pwd|client_secret|api_secret|db_pass(?:word)?|secret|token|apikey|api_key|passphrase|private_key)\b\s*[:=]'
    r'|\b(?:jdbc|mysql|postgres(?:ql)?|mongodb|redis|smtp|ldap|s?ftp)(?:://|_|\b)'
    r'|\b(?:host|hostname|server|port)\b\s*[:=])'
)

# CryptoJS & multi-language hardcoded AES key / IV detection
_CRYPTOJS_PARSE_ASSIGN_RE = re.compile(
    r'(?:(?:\b(?:let|const|var)\s+)|(?:,\s*)|(?:\b))'
    r'([A-Za-z_$][A-Za-z0-9_$]*)\s*[:=]\s*'
    r'(?:[A-Za-z_$][A-Za-z0-9_$.()\[\]\'\"]*?\.)?enc\.(Utf8|Hex|Base64|Latin1)\.parse\s*\(\s*'
    r'(?:"([^"\r\n]{4,128})"|\'([^\'\r\n]{4,128})\')\s*\)',
    re.DOTALL,
)
_CRYPTOJS_AES_CALL_RE = re.compile(
    r'(?:[A-Za-z_$][A-Za-z0-9_$.()\[\]\'\"]*?\.)?AES\.(encrypt|decrypt)\s*\(\s*'
    r'([^,()\r\n]{1,120})\s*,\s*'
    r'([^,{}\r\n]{1,200}?)'
    r'(?:\s*,\s*\{([^{}]{0,600})\})?\s*\)',
    re.DOTALL,
)
_CRYPTOJS_INLINE_PARSE_RE = re.compile(
    r'enc\.(Utf8|Hex|Base64|Latin1)\.parse\s*\(\s*(?:"([^"\r\n]{4,128})"|\'([^\'\r\n]{4,128})\')\s*\)'
)
_CRYPTOJS_IV_PROP_RE = re.compile(
    r'\biv\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*|[A-Za-z_$][A-Za-z0-9_$.()\[\]\'\"]*enc\.(?:Utf8|Hex|Base64|Latin1)\.parse\s*\([^)]+\)|"[^"\r\n]+"|\'[^\'\r\n]+\')'
)
_CRYPTOJS_MODE_RE = re.compile(r'\bmode\s*[:.]\s*(?:[A-Za-z0-9_$.()\[\]\'"]+\.mode\.)?(CBC|ECB|CTR|CFB|OFB|GCM)\b', re.IGNORECASE)
_CRYPTOJS_PAD_RE = re.compile(r'\bpadding\s*[:.]\s*(?:[A-Za-z0-9_$.()\[\]\'"]+\.pad\.)?(Pkcs7|NoPadding|ZeroPadding|Iso10126|AnsiX923|Iso97971)\b', re.IGNORECASE)
_CRYPTOJS_B64_OUT_RE = re.compile(r'enc\.Base64\.stringify\s*\(', re.IGNORECASE)

# Node crypto.createCipheriv / createDecipheriv
_NODE_CIPHER_VAR_RE = re.compile(
    r'(?:(?:\b(?:let|const|var)\s+)|(?:,\s*))'
    r'([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*'
    r'(?:Buffer\.from\s*\(\s*(?:"([^"\r\n]{4,128})"|\'([^\'\r\n]{4,128})\')\s*(?:,\s*["\'](utf8|utf-8|hex|base64|latin1)["\'])?\s*\)|'
    r'(?:"([^"\r\n]{8,128})"|\'([^\'\r\n]{8,128})\'))'
)
_NODE_CIPHER_CALL_RE = re.compile(
    r'create(?:De)?cipheriv\s*\(\s*["\'](aes-(?:128|192|256)-(?:cbc|ecb|gcm|ctr|cfb|ofb))["\']\s*,\s*'
    r'([^,)\r\n]{1,160})\s*,\s*([^,)\r\n]{1,160})\s*\)',
    re.IGNORECASE,
)

# Java / Kotlin Cipher & Spec
_JAVA_SPEC_RE = re.compile(
    r'new\s+(SecretKeySpec|IvParameterSpec)\s*\(\s*'
    r'(?:"([^"\r\n]{8,128})"\.getBytes\([^)]*\)|'
    r'Base64\.getDecoder\(\)\.decode\(\s*"([^"\r\n]{8,128})"\s*\))',
)
_JAVA_CIPHER_MODE_RE = re.compile(r'AES/(CBC|ECB|GCM|CTR|CFB|OFB)/(PKCS[57]Padding|NoPadding)', re.IGNORECASE)

# Python PyCryptodome AES.new(b"key", AES.MODE_CBC, b"iv")
_PY_AES_NEW_RE = re.compile(
    r'\bAES\.new\s*\(\s*'
    r'b?(?:"([^"\r\n]{8,64})"|\'([^\'\r\n]{8,64})\')\s*,\s*'
    r'(?:AES\.)?MODE_(CBC|ECB|GCM|CTR|CFB|OFB)\s*'
    r'(?:,\s*(?:iv\s*=\s*)?b?(?:"([^"\r\n]{8,64})"|\'([^\'\r\n]{8,64})\'))?',
)

# PHP openssl_encrypt / openssl_decrypt
_PHP_OPENSSL_RE = re.compile(
    r'openssl_(?:en|de)crypt\s*\([^,]+,\s*["\'](AES-(?:128|192|256)-(?:CBC|ECB|GCM|CTR|CFB|OFB))["\']\s*,\s*'
    r'["\']([^"\'\r\n]{8,64})["\']\s*(?:,[^,]+,\s*["\']([^"\'\r\n]{8,64})["\'])?',
    re.IGNORECASE,
)

# WebCrypto subtle.importKey("raw", ..., "AES-CBC", ...)
_WEBCRYPTO_AES_RE = re.compile(
    r'subtle\.(?:importKey|encrypt|decrypt)\s*\([^{;]{0,200}["\'](AES-(?:CBC|GCM|CTR))["\']',
    re.IGNORECASE,
)

# Explicit Base64 decoding calls
_B64_CALL_RE = re.compile(
    r'(?:atob|b64decode|urlsafe_b64decode|base64_decode|FromBase64String|Base64\.parse|enc\.Base64\.parse)\s*\(\s*'
    r'(?:"([A-Za-z0-9+/=_\-]{8,4096})"|\'([A-Za-z0-9+/=_\-]{8,4096})\')\s*\)'
)
_BUFFER_B64_RE = re.compile(
    r'Buffer\.from\s*\(\s*(?:"([A-Za-z0-9+/=_\-]{8,4096})"|\'([A-Za-z0-9+/=_\-]{8,4096})\')\s*,\s*["\']base64(?:url)?["\']\s*\)'
)
_B64_BASIC_AUTH_RE = re.compile(
    r'(?i)\bBasic\s+([A-Za-z0-9+/_\-]{8,1024}={0,2})(?![A-Za-z0-9+/=_\-])'
)
_B64_AUTH_SCHEME_RE = re.compile(
    r'(?i)\b(?:Authorization|Proxy-Authorization)\s*["\']?\s*[:=]\s*["\']?(?:Bearer|Token|ApiKey)\s+([A-Za-z0-9+/_\-]{12,2048}={0,2})(?![A-Za-z0-9+/=_\-])'
)
_B64_DATA_TEXT_URI_RE = re.compile(
    r'data:(?:text/[^;,]+|application/(?:json|xml|javascript|octet-stream|x-www-form-urlencoded))(?:;[^,]*)?;base64,([A-Za-z0-9+/=_\-]{8,4096})',
    re.IGNORECASE,
)
_B64_QUOTED_RE = re.compile(
    r'(?:"([A-Za-z0-9+/_\-]{12,4096}={0,2})"|\'([A-Za-z0-9+/_\-]{12,4096}={0,2})\')'
)
_B64_LITERAL_RE = re.compile(
    r'(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/_\-]{16,4096}={0,2})(?![A-Za-z0-9+/=_\-])'
)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,12}\b")
_CSS_AT_RULE_PREFIX = ("@media", "@keyframes", "@import", "@font-face", "@supports", "@charset", "@layer", "@page")
_DATA_IMAGE_RE = re.compile(r"data:(?:image|font|audio|video)/[^;]+;base64,", re.IGNORECASE)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")


def _build_line_index(text: str) -> List[int]:
    """Return sorted start offsets of each line (0-based offsets, index -> 1-based line = bisect_right)."""
    starts = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def _offset_to_line(line_starts: List[int], offset: int) -> int:
    if offset <= 0:
        return 1
    return bisect_right(line_starts, offset)


def _derive_source_file(url: str, source_file: Optional[str] = None) -> str:
    if source_file:
        return source_file
    if " -> " in url:
        return url.split(" -> ", 1)[1].strip()
    try:
        parsed = urlparse(url)
        return parsed.path or url
    except Exception:
        return url


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def redact_secret(value: str, classification: str = "") -> str:
    """Return a safely redacted preview of sensitive evidence for logs and console display."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if classification in ("public_config", "infrastructure"):
        return raw[:140]
    if classification == "identity":
        return raw[:120]
    if classification == "pii" and "@" in raw:
        return raw[:120]
    if len(raw) <= 8:
        return "*" * max(4, len(raw) - 2) + raw[-2:]
    if len(raw) <= 16:
        return f"{raw[:3]}***{raw[-2:]}"
    if "BEGIN " in raw and "KEY" in raw:
        return raw.splitlines()[0][:80]
    return f"{raw[:6]}...{raw[-4:]} (len={len(raw)})"


def _char_class_count(value: str) -> int:
    classes = 0
    if any(ch.islower() for ch in value):
        classes += 1
    if any(ch.isupper() for ch in value):
        classes += 1
    if any(ch.isdigit() for ch in value):
        classes += 1
    if any(not ch.isalnum() for ch in value):
        classes += 1
    return classes


def _is_placeholder_value(val: str) -> bool:
    cleaned = val.strip().strip("\"'`")
    if not cleaned or len(cleaned) < 4:
        return True
    low = cleaned.lower()
    if low in _PLACEHOLDER_EXACT:
        return True
    if any(sub in low for sub in _PLACEHOLDER_SUBSTRINGS):
        return True
    # Angle-bracket / square-bracket template placeholders like <PASSWORD> or [SECRET]
    if (cleaned.startswith("<") and cleaned.endswith(">")) or (
        cleaned.startswith("[") and cleaned.endswith("]")
    ):
        return True
    # Repeated single character (e.g. ******** or aaaaaaaa)
    if len(set(cleaned)) <= 2:
        return True
    # Simple ascending/descending numeric sequence
    if cleaned.isdigit() and cleaned in "01234567890123456789":
        return True
    if cleaned.isdigit() and cleaned in "98765432109876543210":
        return True
    # Looks like a URL path, MIME type, or CSS selector
    if cleaned.startswith("/") and " " not in cleaned and not cleaned.startswith("//"):
        if any(tok in low for tok in ("login", "reset", "auth", "forgot", "password", "api", "assets")):
            return True
    # Looks like i18n dotted key (e.g. auth.login.password)
    if re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}", cleaned):
        return True
    # Looks like prose / UI label (3+ alphabetic words with spaces)
    words = cleaned.split()
    if len(words) >= 3 and sum(1 for w in words if w.isalpha()) >= 3:
        return True
    return False


def _assess_password_confidence(key_name: str, val: str, is_quoted: bool) -> Optional[str]:
    """Return 'high', 'medium', 'low', or None (suppress false positive)."""
    cleaned = val.strip()
    if _is_placeholder_value(cleaned):
        return None
    # Unquoted bare identifier in JS/code (e.g. `password: userPassword`) is usually a variable reference
    if not is_quoted and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", cleaned):
        if not any(ch.isdigit() for ch in cleaned):
            return None
    # Unquoted function call or expression
    if not is_quoted and any(tok in cleaned for tok in ("(", ")", ";", "&&", "||", "===", "!==")):
        return None

    key_norm = key_name.lower().replace("-", "_")
    is_strong_key = key_norm in _STRONG_PASSWORD_KEYS
    min_len = 6 if is_strong_key else 8
    if len(cleaned) < min_len:
        return None

    # Ignore plain lowercase English dictionary-like single words on generic keys
    if not is_strong_key and cleaned.isalpha() and cleaned.islower() and len(cleaned) < 12:
        return None

    ent = _shannon_entropy(cleaned)
    classes = _char_class_count(cleaned)

    if is_strong_key and (ent >= 3.0 or classes >= 3 or len(cleaned) >= 14):
        return "high"
    if ent >= 3.3 and classes >= 3 and len(cleaned) >= 8:
        return "high"
    if is_strong_key and len(cleaned) >= 6:
        return "medium"
    if classes >= 2 and ent >= 2.6 and len(cleaned) >= 8:
        return "medium"
    if len(cleaned) >= 12 and ent >= 2.8:
        return "low"
    return None


def _assess_username_confidence(
    key_name: str,
    val: str,
    is_quoted: bool,
    body: str,
    match_start: int,
    match_end: int,
) -> Optional[str]:
    """Return 'high', 'medium', 'low', or None (suppress false positive) for a username assignment."""
    cleaned = val.strip()
    if len(cleaned) < 2 or len(cleaned) > 64:
        return None
    low = cleaned.lower()
    if low in _USERNAME_PLACEHOLDER_EXACT:
        return None
    if any(sub in low for sub in _USERNAME_PLACEHOLDER_SUBSTRINGS):
        return None
    if (cleaned.startswith("<") and cleaned.endswith(">")) or (
        cleaned.startswith("[") and cleaned.endswith("]")
    ):
        return None
    if len(set(cleaned)) <= 1:
        return None
    if cleaned.startswith("/") or "://" in cleaned:
        return None
    # Reject JS/code expressions or HTML/template markers
    if any(ch in cleaned for ch in ("(", ")", ";", "<", ">", "{", "}", "?", "&", "|")):
        return None
    # Reject dotted i18n keys like auth.login.username (allow single dot like ops.admin or email on strong key)
    if cleaned.count(".") >= 2 and "@" not in cleaned:
        return None
    # Reject multi-word prose / names like "John Doe" or "Enter your username"
    if " " in cleaned and not key_name.lower().replace("-", "_").endswith("bind_dn"):
        return None

    key_norm = key_name.lower().replace("-", "_").replace(".", "_")
    is_strong_key = key_norm in _STRONG_USERNAME_KEYS

    # Reject unquoted generic values unless it's an uppercase ENV-style config line (e.g. USERNAME=svc_app)
    if not is_quoted:
        line_lo = body.rfind("\n", 0, match_start) + 1
        line_hi = body.find("\n", match_end)
        if line_hi == -1:
            line_hi = len(body)
        line_txt = body[line_lo:line_hi].strip()
        is_env_line = bool(re.match(r"^[A-Z][A-Z0-9_.]*\s*=\s*\S", line_txt))
        if not is_strong_key and not is_env_line:
            return None
        # Reject camelCase JS identifiers assigned without quotes (e.g. `db_user: currentUser`)
        if not is_env_line and re.fullmatch(r"[a-z]+[A-Z][A-Za-z0-9]*", cleaned):
            return None

    # Allow valid email-form usernames on strong credential keys only (generic email is caught as Email Address)
    if "@" in cleaned and not is_strong_key:
        return None

    # Check credential/connection context inside the same brace block or bounded statement
    # (prevents unrelated nearby lines or words like "auth.login" from leaking into generic keys)
    ctx_window = _enclosing_block_window(body, match_start, match_end)
    self_lower = body[match_start:match_end].lower()
    ctx_without_self = ctx_window.replace(self_lower, " ", 1) if self_lower else ctx_window
    has_cred_context = bool(_CRED_NEARBY_RE.search(ctx_without_self))

    # Reject generic `username: "alice"` style strings without nearby password/auth/host context
    # unless it looks like a clear privileged/service handle
    looks_service_handle = (
        low in ("admin", "administrator", "root", "superuser", "postgres", "mysql", "sa", "sysadmin", "webmaster", "deploy")
        or bool(re.search(r"(?:^|[_\-.])(?:svc|service|admin|ops|prod|deploy|bot|app|db|api|smtp|ftp)(?:[_\-.]|$)", low))
    )
    if not is_strong_key and not has_cred_context and not looks_service_handle:
        return None

    if is_strong_key and has_cred_context:
        return "high"
    if is_strong_key or (has_cred_context and looks_service_handle):
        return "medium"
    return "low"


def _is_valid_email(addr: str, body: str, start: int) -> bool:
    """Filter placeholder domains, image @2x filenames, package versions, and CSS at-rules."""
    low = addr.lower()
    if any(body[max(0, start - 20):start].lower().endswith(pref) for pref in _CSS_AT_RULE_PREFIX):
        return False
    local, _, domain = low.partition("@")
    if not local or not domain or "." not in domain:
        return False
    if domain in _IGNORED_EMAIL_DOMAINS:
        return False
    if any(domain.endswith("." + d) for d in _IGNORED_EMAIL_DOMAINS):
        return False
    tld = domain.rsplit(".", 1)[-1]
    if tld in _NON_EMAIL_TLDS or not tld.isalpha() or len(tld) < 2:
        return False
    # Reject asset naming patterns like logo@2x.png or jquery@3.6.0.min
    if re.fullmatch(r"\d+x", domain.split(".", 1)[0]):
        return False
    if re.fullmatch(r"\d+\.\d+", domain):
        return False
    # Reject obvious test locals
    if local in ("user", "example", "test", "your", "name", "email", "someone", "john.doe", "jane.doe"):
        if domain.startswith(("example", "test", "domain", "company", "site")):
            return False
    return True


def _enclosing_block_window(body: str, start: int, end: int) -> str:
    """Return the enclosing brace block or bounded statement around [start, end] without bleeding across closed blocks."""
    # Walk backward to find an unmatched '{' (up to 600 chars)
    depth = 0
    lo = max(0, start - 600)
    block_lo = -1
    for idx in range(start - 1, lo - 1, -1):
        ch = body[idx]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                block_lo = idx
                break
            depth -= 1
    if block_lo != -1:
        depth = 0
        hi = min(len(body), end + 600)
        for idx in range(end, hi):
            ch = body[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                if depth == 0:
                    return body[block_lo: idx + 1].lower()
                depth -= 1
        return body[block_lo: min(len(body), end + 220)].lower()

    # Not inside braces: stop at nearest ';' or '}' behind and ';' or '{' ahead
    stmt_lo = max(body.rfind(";", max(0, start - 220), start), body.rfind("}", max(0, start - 220), start))
    lo_bound = (stmt_lo + 1) if stmt_lo != -1 else max(0, start - 100)
    semi_hi = body.find(";", end, min(len(body), end + 220))
    brace_hi = body.find("{", end, min(len(body), end + 220))
    hi_candidates = [pos for pos in (semi_hi, brace_hi) if pos != -1]
    hi_bound = min(hi_candidates) if hi_candidates else min(len(body), end + 100)
    return body[lo_bound:hi_bound].lower()


def _classify_google_api_key(body: str, start: int, end: int) -> Tuple[str, str, str, str]:
    """Return (type_name, classification, confidence, note) for an AIza... Google API key."""
    # Prefer the immediate line first so adjacent config entries do not bleed across lines
    line_lo = body.rfind("\n", 0, start) + 1
    line_hi = body.find("\n", end)
    if line_hi == -1:
        line_hi = len(body)
    same_line = body[line_lo:line_hi].lower()

    gemini_toks = ("gemini", "generativelanguage", "google_ai", "google-genai", "generativeai", "aiplatform", "vertexai", "palm")
    maps_toks = ("maps.googleapis", "googlemaps", "google_maps", "google-maps", "gmaps", "maps_api", "mapskey", "places", "geocod", "streetview", "mapid")
    fb_toks = ("authdomain", "storagebucket", "messagingsenderid", "firebaseconfig", "initializeapp", "firebaseapp.com", "firebaseio.com")

    def _classify_window(win: str, *, allow_nearest: bool = False) -> Optional[str]:
        if not allow_nearest:
            if any(tok in win for tok in gemini_toks):
                return "gemini"
            if any(tok in win for tok in maps_toks):
                return "maps"
            if any(tok in win for tok in fb_toks):
                return "firebase"
            return None

        best_label: Optional[str] = None
        best_dist = 10**9
        key_mid = len(win) // 2
        for label, toks in (("gemini", gemini_toks), ("maps", maps_toks), ("firebase", fb_toks)):
            for tok in toks:
                idx = win.find(tok)
                if idx != -1:
                    dist = abs(idx - key_mid)
                    if dist < best_dist:
                        best_dist = dist
                        best_label = label
        return best_label

    kind = _classify_window(same_line)
    if kind is None:
        block_win = _enclosing_block_window(body, start, end)
        kind = _classify_window(block_win, allow_nearest=True)

    if kind == "gemini":
        return (
            "Google Gemini API Key",
            "api_key",
            "high",
            "Exposed Google Gemini API key pattern (verify API restrictions; not tested externally).",
        )
    if kind == "maps":
        return (
            "Google Maps API Key",
            "api_key",
            "high",
            "Exposed Google Maps API key (check HTTP referrer & API restrictions; not tested externally).",
        )
    if kind == "firebase":
        return (
            "Firebase Web API Key (Client Config)",
            "public_config",
            "info",
            "Public Firebase client identifier; security depends on Firebase Security Rules & key restrictions.",
        )
    return (
        "Google API Key",
        "api_key",
        "medium",
        "Exposed Google API key pattern (verify scope/restrictions; not tested externally).",
    )


def _decoded_aes_length(raw_val: str, encoding: str) -> Optional[int]:
    """Return decoded byte length for a CryptoJS/Node literal given encoding."""
    enc = encoding.lower()
    if enc in ("utf8", "utf-8", "latin1"):
        return len(raw_val.encode("utf-8"))
    if enc == "hex":
        if re.fullmatch(r"[0-9a-fA-F]+", raw_val) and len(raw_val) % 2 == 0:
            return len(raw_val) // 2
        return None
    if enc == "base64":
        decoded = _safe_b64_decode_bytes(raw_val)
        return len(decoded) if decoded is not None else None
    return None


def _safe_b64_decode_bytes(token: str, max_bytes: int = 16384) -> Optional[bytes]:
    """Validate and decode standard or URL-safe Base64 without raising or exceeding max_bytes."""
    cleaned = token.strip()
    if not cleaned or len(cleaned) > _MAX_B64_LEN:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/=_\-]+", cleaned):
        return None
    # Normalize URL-safe alphabet and restore missing padding
    is_urlsafe = ("-" in cleaned or "_" in cleaned)
    norm = cleaned.replace("-", "+").replace("_", "/")
    unpadded = norm.rstrip("=")
    if len(unpadded) % 4 == 1:
        return None
    if not is_urlsafe and "=" in norm and len(norm) % 4 != 0:
        return None
    padded = unpadded + ("=" * ((4 - len(unpadded) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) > max_bytes:
        return None
    return raw


def _derive_file_extension(path_or_url: str) -> str:
    try:
        path = urlparse(path_or_url).path.lower()
    except Exception:
        path = path_or_url.lower()
    fname = path.rsplit("/", 1)[-1]
    if "." in fname and not fname.startswith("."):
        return "." + fname.rsplit(".", 1)[-1]
    if fname.startswith(".") and fname.count(".") > 1:
        return "." + fname.rsplit(".", 1)[-1]
    return ""


def _make_finding(
    *,
    secret_type: str,
    value: str,
    url: str,
    source_file: str,
    line: int,
    detection_method: str,
    confidence: str,
    classification: str,
    note: str = "",
    encoded_value: str = "",
    decoded_preview: str = "",
    crypto_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a normalized, JSON-serializable, backwards-compatible finding dict."""
    val_out = value[:300]
    from_sm = " -> " in url
    resource_url = url.split(" -> ", 1)[0].strip() if from_sm else url
    orig_path = source_file if from_sm else ""
    file_ext = _derive_file_extension(orig_path or source_file or resource_url)
    rec: Dict[str, Any] = {
        "type": secret_type,
        "value": val_out,
        "redacted_value": redact_secret(val_out, classification),
        "url": url,
        "resource_url": resource_url,
        "source_file": source_file,
        "file_extension": file_ext,
        "line": max(1, int(line or 1)),
        "detection_method": detection_method,
        "confidence": confidence,
        "classification": classification,
    }
    if orig_path:
        rec["original_source_path"] = orig_path
        rec["from_source_map"] = True
        rec["source_map_url"] = resource_url
    if note:
        rec["note"] = note
    if encoded_value:
        rec["encoded_value"] = encoded_value[:300]
    if decoded_preview:
        rec["decoded_preview"] = decoded_preview[:200]
    if crypto_context:
        rec["crypto_context"] = crypto_context
    return rec


def secret_dedup_key(secret: Dict[str, Any]) -> Tuple[str, int, str]:
    """Location-aware deduplication key: (normalized source_file/url, line, normalized value).

    Same secret on the SAME line in the SAME file is suppressed.
    Same secret on DIFFERENT lines or in DIFFERENT files is retained.
    """
    src = str(secret.get("source_file") or secret.get("url") or "").strip().lower()
    line_no = int(secret.get("line") or 0)
    raw_val = str(secret.get("encoded_value") or secret.get("value") or "")
    norm_val = re.sub(r"\s+", " ", raw_val.strip())
    return (src, line_no, norm_val)


def _finding_priority(secret: Dict[str, Any]) -> Tuple[int, int]:
    conf = _CONFIDENCE_RANK.get(str(secret.get("confidence") or "low").lower(), 1)
    spec = _SPECIFICITY_BONUS.get(str(secret.get("type") or ""), 0)
    if secret.get("crypto_context"):
        spec += 10
    return (spec, conf)


def deduplicate_secrets(secrets: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate findings using location-aware key while keeping the highest-specificity match."""
    winners: Dict[Tuple[str, int, str], int] = {}
    ordered: List[Dict[str, Any]] = []
    for item in secrets:
        key = secret_dedup_key(item)
        if key not in winners:
            winners[key] = len(ordered)
            ordered.append(item)
        else:
            idx = winners[key]
            if _finding_priority(item) > _finding_priority(ordered[idx]):
                ordered[idx] = item
    return ordered


def _detect_firebase_configs(
    body: str,
    url: str,
    source_file: str,
    line_starts: List[int],
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for obj_m in _FIREBASE_OBJECT_RE.finditer(body):
        block = obj_m.group(0)
        # Fast pre-filter before running field regex
        if "apiKey" not in block and "authDomain" not in block and "databaseURL" not in block and "projectId" not in block:
            continue
        fields: Dict[str, str] = {}
        for fm in _FIREBASE_FIELD_RE.finditer(block):
            fields[fm.group(1)] = fm.group(2)
        if len(fields) < 2:
            continue
        # Require at least one Firebase-specific key to avoid matching arbitrary config objects
        fb_specific = {"authDomain", "databaseURL", "storageBucket", "messagingSenderId", "appId", "measurementId"}
        if not (fb_specific & set(fields.keys())):
            continue
        line_no = _offset_to_line(line_starts, obj_m.start())
        summary = ", ".join(f"{k}={v}" for k, v in fields.items())
        # Distinguish client config from potentially sensitive databaseURL
        has_db_url = "databaseURL" in fields
        note = (
            "Firebase client config fields are normally public; review Firebase Security Rules & databaseURL exposure."
            if has_db_url
            else "Firebase client configuration (public identifiers, not a confirmed secret credential)."
        )
        findings.append(
            _make_finding(
                secret_type="Firebase Client Configuration",
                value=summary,
                url=url,
                source_file=source_file,
                line=line_no,
                detection_method="firebase_config",
                confidence="info",
                classification="public_config",
                note=note,
            )
        )

    for cm in _FIREBASE_CRED_KV_RE.finditer(body):
        key_name, val = cm.group(1), cm.group(2)
        if _is_placeholder_value(val):
            continue
        findings.append(
            _make_finding(
                secret_type="Firebase Credential",
                value=f"{key_name}={val}",
                url=url,
                source_file=source_file,
                line=_offset_to_line(line_starts, cm.start()),
                detection_method="firebase_config",
                confidence="high",
                classification="credential",
                note="Potential hardcoded Firebase credential/secret.",
            )
        )
    return findings


def _detect_aes_hardcoded(
    body: str,
    url: str,
    source_file: str,
    line_starts: List[int],
) -> List[Dict[str, Any]]:
    """Detect hardcoded AES keys and IVs in CryptoJS (including minified/obfuscated), Node, WebCrypto, Java, Python, PHP."""
    findings: List[Dict[str, Any]] = []
    emitted_offsets: Set[int] = set()

    # ── 1. CryptoJS (handles obfuscated wrappers like `n().enc.Utf8.parse(...)` & `n().AES.encrypt(...)`) ──
    parsed_vars: Dict[str, List[Dict[str, Any]]] = {}
    for pm in _CRYPTOJS_PARSE_ASSIGN_RE.finditer(body):
        var_name = pm.group(1)
        encoding = pm.group(2)
        literal = pm.group(3) if pm.group(3) is not None else pm.group(4)
        byte_len = _decoded_aes_length(literal, encoding)
        if byte_len in (16, 24, 32):
            rec = {
                "var": var_name,
                "encoding": encoding,
                "literal": literal,
                "byte_len": byte_len,
                "offset": pm.start(1),
                "line": _offset_to_line(line_starts, pm.start(1)),
                "used": False,
            }
            parsed_vars.setdefault(var_name, []).append(rec)

    def _nearest_var(var_name: str, call_offset: int) -> Optional[Dict[str, Any]]:
        cands = parsed_vars.get(var_name.strip())
        if not cands:
            return None
        prior = [c for c in cands if 0 <= (call_offset - c["offset"]) <= _MAX_CRYPTO_SCOPE_CHARS]
        if prior:
            return prior[-1]
        nearby = [c for c in cands if abs(call_offset - c["offset"]) <= _MAX_CRYPTO_SCOPE_CHARS]
        return nearby[0] if nearby else None

    for cm in _CRYPTOJS_AES_CALL_RE.finditer(body):
        op = cm.group(1).lower()
        key_expr = cm.group(3).strip()
        opts_expr = cm.group(4) or ""
        call_line = _offset_to_line(line_starts, cm.start())

        after_window = body[cm.end(): min(len(body), cm.end() + 400)]
        b64_out = bool(_CRYPTOJS_B64_OUT_RE.search(after_window))
        mode_m = _CRYPTOJS_MODE_RE.search(opts_expr)
        pad_m = _CRYPTOJS_PAD_RE.search(opts_expr)
        mode_str = mode_m.group(1).upper() if mode_m else ""
        pad_str = pad_m.group(1) if pad_m else ""

        # Resolve key (inline enc.*.parse("...") or variable reference)
        key_rec: Optional[Dict[str, Any]] = None
        inline_k = _CRYPTOJS_INLINE_PARSE_RE.search(key_expr)
        if inline_k:
            k_lit = inline_k.group(2) if inline_k.group(2) is not None else inline_k.group(3)
            k_len = _decoded_aes_length(k_lit, inline_k.group(1))
            if k_len in (16, 24, 32):
                key_rec = {
                    "var": "<inline>",
                    "encoding": inline_k.group(1),
                    "literal": k_lit,
                    "byte_len": k_len,
                    "offset": cm.start(3),
                    "line": _offset_to_line(line_starts, cm.start(3)),
                }
        elif re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", key_expr):
            key_rec = _nearest_var(key_expr, cm.start())
            if key_rec is not None:
                key_rec["used"] = True

        # Resolve IV (inline enc.*.parse("...") or variable reference inside { iv: ... })
        iv_rec: Optional[Dict[str, Any]] = None
        iv_prop_m = _CRYPTOJS_IV_PROP_RE.search(opts_expr)
        if iv_prop_m:
            iv_expr = iv_prop_m.group(1).strip()
            inline_iv = _CRYPTOJS_INLINE_PARSE_RE.search(iv_expr)
            if inline_iv:
                iv_lit = inline_iv.group(2) if inline_iv.group(2) is not None else inline_iv.group(3)
                iv_len = _decoded_aes_length(iv_lit, inline_iv.group(1))
                if iv_len == 16:
                    iv_rec = {
                        "var": "<inline>",
                        "encoding": inline_iv.group(1),
                        "literal": iv_lit,
                        "byte_len": iv_len,
                        "offset": cm.start(4) + iv_prop_m.start(),
                        "line": _offset_to_line(line_starts, cm.start(4) + iv_prop_m.start()),
                    }
            elif re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", iv_expr):
                iv_rec = _nearest_var(iv_expr, cm.start())
                if iv_rec is not None:
                    iv_rec["used"] = True

        if key_rec is None and iv_rec is None:
            continue

        algo_label = f"AES-{key_rec['byte_len'] * 8}" if key_rec else "AES"
        pair_id = f"{source_file}:{call_line}:aes_{op}"

        if key_rec is not None and key_rec["offset"] not in emitted_offsets:
            emitted_offsets.add(key_rec["offset"])
            ctx: Dict[str, Any] = {
                "algorithm": algo_label,
                "role": "key",
                "encoding": key_rec["encoding"],
                "key_bytes": key_rec["byte_len"],
                "operation": f"AES.{op}",
                "call_line": call_line,
                "context_id": pair_id,
            }
            if mode_str:
                ctx["mode"] = mode_str
            if pad_str:
                ctx["padding"] = pad_str
            if b64_out:
                ctx["ciphertext_encoding"] = "Base64"
            if iv_rec is not None:
                ctx["paired_with"] = "iv"
                ctx["paired_line"] = iv_rec["line"]
            desc_parts = [algo_label]
            if mode_str:
                desc_parts.append(mode_str)
            if pad_str:
                desc_parts.append(pad_str)
            desc_parts.append(f"enc.{key_rec['encoding']}.parse")
            if b64_out:
                desc_parts.append("Base64 output")
            findings.append(
                _make_finding(
                    secret_type="Hardcoded AES Key",
                    value=key_rec["literal"],
                    url=url,
                    source_file=source_file,
                    line=key_rec["line"],
                    detection_method="cryptojs_aes",
                    confidence="high",
                    classification="crypto_material",
                    note=f"Static AES key ({', '.join(desc_parts)}) used at line {call_line}.",
                    crypto_context=ctx,
                )
            )

        if iv_rec is not None and iv_rec["offset"] not in emitted_offsets:
            emitted_offsets.add(iv_rec["offset"])
            ctx_iv: Dict[str, Any] = {
                "algorithm": algo_label,
                "role": "iv",
                "encoding": iv_rec["encoding"],
                "iv_bytes": iv_rec["byte_len"],
                "operation": f"AES.{op}",
                "call_line": call_line,
                "context_id": pair_id,
            }
            if mode_str:
                ctx_iv["mode"] = mode_str
            if pad_str:
                ctx_iv["padding"] = pad_str
            if b64_out:
                ctx_iv["ciphertext_encoding"] = "Base64"
            if key_rec is not None:
                ctx_iv["paired_with"] = "key"
                ctx_iv["paired_line"] = key_rec["line"]
            desc_parts = [algo_label]
            if mode_str:
                desc_parts.append(mode_str)
            if pad_str:
                desc_parts.append(pad_str)
            desc_parts.append(f"enc.{iv_rec['encoding']}.parse")
            findings.append(
                _make_finding(
                    secret_type="Hardcoded AES IV",
                    value=iv_rec["literal"],
                    url=url,
                    source_file=source_file,
                    line=iv_rec["line"],
                    detection_method="cryptojs_aes",
                    confidence="high",
                    classification="crypto_material",
                    note=f"Static AES IV ({', '.join(desc_parts)}) used at line {call_line}.",
                    crypto_context=ctx_iv,
                )
            )

    # Fallback: enc.(Utf8|Hex|Base64|Latin1).parse(...) in files containing explicit AES context
    if "AES" in body or "aes" in body:
        all_unused = [
            rec
            for recs in parsed_vars.values()
            for rec in recs
            if not rec["used"] and rec["offset"] not in emitted_offsets
        ]
        for rec in all_unused:
            win = body[max(0, rec["offset"] - 600): min(len(body), rec["offset"] + 600)]
            if not re.search(r'\bAES\.(?:encrypt|decrypt)\b|AES/(?:CBC|ECB|GCM|CTR)', win, re.IGNORECASE):
                continue
            emitted_offsets.add(rec["offset"])
            is_iv_hint = rec["byte_len"] == 16 and re.search(r'\biv\b', rec["var"], re.IGNORECASE)
            sec_t = "Hardcoded AES IV" if is_iv_hint else "Hardcoded AES Key"
            findings.append(
                _make_finding(
                    secret_type=sec_t,
                    value=rec["literal"],
                    url=url,
                    source_file=source_file,
                    line=rec["line"],
                    detection_method="cryptojs_aes",
                    confidence="medium",
                    classification="crypto_material",
                    note=f"Static {rec['byte_len']}-byte enc.{rec['encoding']}.parse literal near AES usage.",
                    crypto_context={
                        "algorithm": "AES" if is_iv_hint else f"AES-{rec['byte_len'] * 8}",
                        "role": "iv" if is_iv_hint else "key",
                        "encoding": rec["encoding"],
                        "byte_len": rec["byte_len"],
                    },
                )
            )

    # ── 2. Node.js crypto.createCipheriv / createDecipheriv ──
    if "cipheriv" in body.lower():
        node_vars: Dict[str, List[Dict[str, Any]]] = {}
        for nm in _NODE_CIPHER_VAR_RE.finditer(body):
            vname = nm.group(1)
            lit = nm.group(2) or nm.group(3) or nm.group(5) or nm.group(6) or ""
            enc = nm.group(4) or "utf8"
            blen = _decoded_aes_length(lit, enc)
            if blen in (16, 24, 32):
                node_vars.setdefault(vname, []).append({
                    "literal": lit,
                    "encoding": enc,
                    "byte_len": blen,
                    "offset": nm.start(1),
                    "line": _offset_to_line(line_starts, nm.start(1)),
                })

        for nc in _NODE_CIPHER_CALL_RE.finditer(body):
            algo = nc.group(1).upper()
            k_expr = nc.group(2).strip()
            iv_expr = nc.group(3).strip()
            call_line = _offset_to_line(line_starts, nc.start())
            pair_id = f"{source_file}:{call_line}:{algo}"

            def _resolve_node_arg(expr: str) -> Optional[Dict[str, Any]]:
                bm = re.search(
                    r'Buffer\.from\s*\(\s*(?:"([^"\r\n]+)"|\'([^\'\r\n]+)\')\s*(?:,\s*["\'](utf8|utf-8|hex|base64|latin1)["\'])?\s*\)',
                    expr,
                )
                if bm:
                    lit = bm.group(1) or bm.group(2)
                    enc = bm.group(3) or "utf8"
                    blen = _decoded_aes_length(lit, enc)
                    if blen in (16, 24, 32):
                        return {"literal": lit, "encoding": enc, "byte_len": blen, "offset": nc.start(), "line": call_line}
                sm = re.fullmatch(r'(?:"([^"\r\n]+)"|\'([^\'\r\n]+)\')', expr)
                if sm:
                    lit = sm.group(1) or sm.group(2)
                    blen = _decoded_aes_length(lit, "utf8")
                    if blen in (16, 24, 32):
                        return {"literal": lit, "encoding": "utf8", "byte_len": blen, "offset": nc.start(), "line": call_line}
                if expr in node_vars:
                    cands = [c for c in node_vars[expr] if abs(nc.start() - c["offset"]) <= _MAX_CRYPTO_SCOPE_CHARS]
                    return cands[-1] if cands else None
                return None

            k_info = _resolve_node_arg(k_expr)
            iv_info = _resolve_node_arg(iv_expr)
            if k_info and k_info["offset"] not in emitted_offsets:
                emitted_offsets.add(k_info["offset"])
                findings.append(
                    _make_finding(
                        secret_type="Hardcoded AES Key",
                        value=k_info["literal"],
                        url=url,
                        source_file=source_file,
                        line=k_info["line"],
                        detection_method="node_crypto_aes",
                        confidence="high",
                        classification="crypto_material",
                        note=f"Static key passed to {algo} at line {call_line}.",
                        crypto_context={"algorithm": algo, "role": "key", "encoding": k_info["encoding"], "call_line": call_line, "context_id": pair_id},
                    )
                )
            if iv_info and iv_info["offset"] not in emitted_offsets:
                emitted_offsets.add(iv_info["offset"])
                findings.append(
                    _make_finding(
                        secret_type="Hardcoded AES IV",
                        value=iv_info["literal"],
                        url=url,
                        source_file=source_file,
                        line=iv_info["line"],
                        detection_method="node_crypto_aes",
                        confidence="high",
                        classification="crypto_material",
                        note=f"Static IV passed to {algo} at line {call_line}.",
                        crypto_context={"algorithm": algo, "role": "iv", "encoding": iv_info["encoding"], "call_line": call_line, "context_id": pair_id},
                    )
                )

    # ── 3. Java/Kotlin SecretKeySpec & IvParameterSpec ──
    if "SecretKeySpec" in body or "IvParameterSpec" in body:
        j_mode_m = _JAVA_CIPHER_MODE_RE.search(body)
        j_mode = j_mode_m.group(0) if j_mode_m else "AES"
        for jm in _JAVA_SPEC_RE.finditer(body):
            spec_kind = jm.group(1)
            lit = jm.group(2) or jm.group(3) or ""
            enc = "base64" if jm.group(3) else "utf8"
            blen = _decoded_aes_length(lit, enc)
            if blen in (16, 24, 32):
                is_iv = spec_kind == "IvParameterSpec"
                findings.append(
                    _make_finding(
                        secret_type="Hardcoded AES IV" if is_iv else "Hardcoded AES Key",
                        value=lit,
                        url=url,
                        source_file=source_file,
                        line=_offset_to_line(line_starts, jm.start()),
                        detection_method="java_cipher_aes",
                        confidence="high",
                        classification="crypto_material",
                        note=f"Static {spec_kind} ({j_mode}, {blen} bytes).",
                        crypto_context={"algorithm": j_mode, "role": "iv" if is_iv else "key", "encoding": enc, "byte_len": blen},
                    )
                )

    # ── 4. Python AES.new(...) ──
    if "AES.new" in body:
        for pm in _PY_AES_NEW_RE.finditer(body):
            key_lit = pm.group(1) or pm.group(2) or ""
            mode = pm.group(3).upper()
            iv_lit = pm.group(4) or pm.group(5) or ""
            line_no = _offset_to_line(line_starts, pm.start())
            if len(key_lit.encode("utf-8")) in (16, 24, 32):
                findings.append(
                    _make_finding(
                        secret_type="Hardcoded AES Key",
                        value=key_lit,
                        url=url,
                        source_file=source_file,
                        line=line_no,
                        detection_method="python_aes",
                        confidence="high",
                        classification="crypto_material",
                        note=f"Static AES-{len(key_lit.encode('utf-8')) * 8} key ({mode}).",
                        crypto_context={"algorithm": f"AES-{len(key_lit.encode('utf-8')) * 8}", "mode": mode, "role": "key"},
                    )
                )
            if iv_lit and len(iv_lit.encode("utf-8")) == 16:
                findings.append(
                    _make_finding(
                        secret_type="Hardcoded AES IV",
                        value=iv_lit,
                        url=url,
                        source_file=source_file,
                        line=line_no,
                        detection_method="python_aes",
                        confidence="high",
                        classification="crypto_material",
                        note=f"Static AES IV ({mode}).",
                        crypto_context={"algorithm": "AES", "mode": mode, "role": "iv"},
                    )
                )

    # ── 5. PHP openssl_encrypt / openssl_decrypt ──
    if "openssl_" in body.lower():
        for php_m in _PHP_OPENSSL_RE.finditer(body):
            algo = php_m.group(1).upper()
            key_lit = php_m.group(2) or ""
            iv_lit = php_m.group(3) or ""
            line_no = _offset_to_line(line_starts, php_m.start())
            if len(key_lit.encode("utf-8")) in (16, 24, 32):
                findings.append(
                    _make_finding(
                        secret_type="Hardcoded AES Key",
                        value=key_lit,
                        url=url,
                        source_file=source_file,
                        line=line_no,
                        detection_method="php_openssl_aes",
                        confidence="high",
                        classification="crypto_material",
                        note=f"Static {algo} key.",
                        crypto_context={"algorithm": algo, "role": "key"},
                    )
                )
            if iv_lit and len(iv_lit.encode("utf-8")) == 16:
                findings.append(
                    _make_finding(
                        secret_type="Hardcoded AES IV",
                        value=iv_lit,
                        url=url,
                        source_file=source_file,
                        line=line_no,
                        detection_method="php_openssl_aes",
                        confidence="high",
                        classification="crypto_material",
                        note=f"Static {algo} IV.",
                        crypto_context={"algorithm": algo, "role": "iv"},
                    )
                )

    # ── 6. AES/CBC/PKCS7Padding marker paired with nearby crypto key assignment ──
    if "AES/" in body.upper():
        for mm in _JAVA_CIPHER_MODE_RE.finditer(body):
            algo_spec = mm.group(0)
            ctx_lo = max(0, mm.start() - 400)
            ctx_hi = min(len(body), mm.end() + 400)
            ctx = body[ctx_lo:ctx_hi]
            # Only note if a hardcoded key/iv assignment is nearby
            for km in _CRYPTO_KV_RE.finditer(ctx):
                k_val = km.group("qval") or km.group("uval") or ""
                if _is_placeholder_value(k_val):
                    continue
                abs_off = ctx_lo + km.start()
                if abs_off in emitted_offsets:
                    continue
                emitted_offsets.add(abs_off)
                is_iv = "iv" in km.group("key").lower()
                findings.append(
                    _make_finding(
                        secret_type="Hardcoded AES IV" if is_iv else "Hardcoded AES Key",
                        value=k_val,
                        url=url,
                        source_file=source_file,
                        line=_offset_to_line(line_starts, abs_off),
                        detection_method="aes_mode_context",
                        confidence="medium",
                        classification="crypto_material",
                        note=f"Hardcoded value near {algo_spec}.",
                        crypto_context={"algorithm": algo_spec, "role": "iv" if is_iv else "key"},
                    )
                )

    return findings


def _scan_text_core(
    url: str,
    body: str,
    *,
    source_file: str,
    base_line_offset: int = 0,
    allow_base64: bool = True,
) -> List[Dict[str, Any]]:
    """Core passive scanner with optional single-pass Base64 decoding."""
    if not body:
        return []
    if len(body) > _MAX_SCAN_BYTES:
        body = body[:_MAX_SCAN_BYTES]

    line_starts = _build_line_index(body)
    findings: List[Dict[str, Any]] = []

    def _line(offset: int) -> int:
        return base_line_offset + _offset_to_line(line_starts, offset)

    # 1. Google API keys with Gemini / Maps / Firebase classification
    for gm in _GOOGLE_API_KEY_RE.finditer(body):
        g_type, g_cls, g_conf, g_note = _classify_google_api_key(body, gm.start(), gm.end())
        findings.append(
            _make_finding(
                secret_type=g_type,
                value=gm.group(0),
                url=url,
                source_file=source_file,
                line=_line(gm.start()),
                detection_method="context_analysis",
                confidence=g_conf,
                classification=g_cls,
                note=g_note,
            )
        )

    # 2. Firebase configuration objects & explicit Firebase secrets
    fb_start_idx = len(findings)
    findings.extend(
        _detect_firebase_configs(body, url, source_file, line_starts)
    )
    if base_line_offset:
        for item in findings[fb_start_idx:]:
            item["line"] += base_line_offset

    # 3. Hardcoded AES key & IV detection (CryptoJS, obfuscated JS, Node, Java, Python, PHP)
    aes_start_idx = len(findings)
    findings.extend(_detect_aes_hardcoded(body, url, source_file, line_starts))
    if base_line_offset:
        for item in findings[aes_start_idx:]:
            item["line"] += base_line_offset

    # 4. Curated SECRET_PATTERNS (skipping patterns handled by specialized analyzers above)
    skip_types = {"GCP API Key", "Generic Password", "Firebase Config", "Email Address"}
    for name, pattern in SECRET_PATTERNS.items():
        if name in skip_types:
            continue
        try:
            for match in re.finditer(pattern, body):
                val = match.group(0)
                if name == "Generic API Key":
                    cap = match.group(1) if match.lastindex else val
                    if _is_placeholder_value(cap):
                        continue
                if name == "Certificate":
                    cls, conf = "public_config", "info"
                elif name in ("Firebase URL", "IP Address (Internal)"):
                    cls, conf = "infrastructure", "low"
                elif name in ("JWT Token",):
                    cls, conf = "credential", "medium"
                else:
                    cls, conf = "credential", "high"
                findings.append(
                    _make_finding(
                        secret_type=name,
                        value=val,
                        url=url,
                        source_file=source_file,
                        line=_line(match.start()),
                        detection_method="regex",
                        confidence=conf,
                        classification=cls,
                    )
                )
        except re.error:
            pass

    # 5. Context-aware encryption keys, secrets, salts, and application secrets
    for cm in _CRYPTO_KV_RE.finditer(body):
        key_name = cm.group("key")
        val = cm.group("qval") or cm.group("uval") or ""
        if _is_placeholder_value(val):
            continue
        is_quoted = cm.group("qval") is not None
        if not is_quoted and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", val) and not any(ch.isdigit() for ch in val):
            continue
        k_low = key_name.lower()
        ent = _shannon_entropy(val)
        if "salt" in k_low:
            if len(val) < 6:
                continue
            sec_t, cls, conf = "Salt Value", "crypto_material", ("high" if ent >= 3.0 and len(val) >= 10 else "medium")
        elif "encrypt" in k_low or "cipher" in k_low or "enc_" in k_low or "aes" in k_low:
            if len(val) < 8:
                continue
            if "secret" in k_low:
                sec_t = "Encryption Secret"
            else:
                sec_t = "Encryption Key"
            cls, conf = "crypto_material", ("high" if ent >= 3.0 or len(val) >= 16 else "medium")
        else:
            if len(val) < 8:
                continue
            sec_t, cls, conf = "Application Secret", "credential", ("high" if ent >= 3.2 else "medium")
        findings.append(
            _make_finding(
                secret_type=sec_t,
                value=f"{key_name}={val}",
                url=url,
                source_file=source_file,
                line=_line(cm.start()),
                detection_method="context_analysis",
                confidence=conf,
                classification=cls,
            )
        )

    # 6. Context-aware password detection with strong false-positive reduction
    for pm in _PASSWORD_KV_RE.finditer(body):
        key_name = pm.group("key")
        is_quoted = pm.group("qval") is not None
        val = (pm.group("qval") if is_quoted else pm.group("uval")) or ""
        conf = _assess_password_confidence(key_name, val, is_quoted)
        if conf is None:
            continue
        findings.append(
            _make_finding(
                secret_type="Hardcoded Password",
                value=f"{key_name}={val}",
                url=url,
                source_file=source_file,
                line=_line(pm.start()),
                detection_method="context_analysis",
                confidence=conf,
                classification="credential",
                note=f"Assignment to '{key_name}' (entropy={_shannon_entropy(val):.2f}).",
            )
        )

    # 6b. Context-aware hardcoded username detection (paired with strong FP filtering)
    for um in _USERNAME_KV_RE.finditer(body):
        u_key = um.group("key")
        u_quoted = um.group("qval") is not None
        u_val = (um.group("qval") if u_quoted else um.group("uval")) or ""
        u_conf = _assess_username_confidence(u_key, u_val, u_quoted, body, um.start(), um.end())
        if u_conf is None:
            continue
        findings.append(
            _make_finding(
                secret_type="Hardcoded Username",
                value=f"{u_key}={u_val}",
                url=url,
                source_file=source_file,
                line=_line(um.start()),
                detection_method="context_analysis",
                confidence=u_conf,
                classification="identity",
                note=f"Hardcoded username assignment to '{u_key}'.",
            )
        )

    # 7. Email addresses with noise/asset/placeholder filtering
    for em in _EMAIL_RE.finditer(body):
        addr = em.group(0)
        if not _is_valid_email(addr, body, em.start()):
            continue
        findings.append(
            _make_finding(
                secret_type="Email Address",
                value=addr,
                url=url,
                source_file=source_file,
                line=_line(em.start()),
                detection_method="regex",
                confidence="medium",
                classification="pii",
            )
        )

    # 8. Safe single-pass Base64 decoding & inspection (no recursive decode loops!)
    if allow_base64:
        findings.extend(_inspect_base64_candidates(url, body, source_file, line_starts, base_line_offset))

    return deduplicate_secrets(findings)


def _looks_like_meaningful_decoded_text(decoded: str) -> bool:
    """Return True if decoded Base64 UTF-8 text is clean, readable, and non-trivial."""
    stripped = decoded.strip()
    if len(stripped) < 4:
        return False
    # Reject single repeated character or pure whitespace/punctuation
    if len(set(stripped)) <= 2:
        return False
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable / max(len(decoded), 1) < 0.90:
        return False
    if not any(ch.isalnum() for ch in stripped):
        return False
    # Reject non-ASCII mojibake bursts (random bytes that coincidentally decode as valid UTF-8)
    ascii_printable = sum(1 for ch in decoded if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    if ascii_printable / max(len(decoded), 1) < 0.85:
        return False
    return True


def _inspect_base64_candidates(
    url: str,
    body: str,
    source_file: str,
    line_starts: List[int],
    base_line_offset: int,
) -> List[Dict[str, Any]]:
    """Safely decode bounded Base64 values (calls, Basic auth, headers, data URIs, quoted & standalone literals).

    Reports both Base64-encoded secrets (``classification="encoded_secret"``) and
    other valid Base64-encoded readable data (``classification="encoded_data"``),
    always preserving the original encoded evidence and source line number.
    """
    findings: List[Dict[str, Any]] = []
    checked: Set[Tuple[int, str]] = set()
    jwt_spans = [(m.start(), m.end()) for m in _JWT_RE.finditer(body)]
    data_img_spans = [(m.start(), m.end() + 4096) for m in _DATA_IMAGE_RE.finditer(body)]

    def _in_skipped_span(offset: int) -> bool:
        for lo, hi in jwt_spans:
            if lo <= offset <= hi:
                return True
        for lo, hi in data_img_spans:
            if lo <= offset <= hi:
                return True
        return False

    def _try_decode(
        token: str,
        offset: int,
        method: str,
        *,
        min_len: int = 12,
        report_generic: bool = True,
        require_b64_signal: bool = False,
        context_label: str = "",
    ) -> None:
        if len(checked) >= _MAX_B64_CANDIDATES:
            return
        tok = token.strip()
        if len(tok) < min_len or len(tok) > _MAX_B64_LEN:
            return
        if _HEX_ONLY_RE.fullmatch(tok):
            return
        if _in_skipped_span(offset):
            return
        if require_b64_signal:
            has_pad_or_sym = ("=" in tok) or ("+" in tok) or ("/" in tok)
            has_mixed = (
                any(ch.islower() for ch in tok)
                and any(ch.isupper() for ch in tok)
                and any(ch.isdigit() for ch in tok)
            )
            if not (has_pad_or_sym or (has_mixed and len(tok) >= 16)):
                return
            # Avoid matching obvious identifier/path strings without padding
            if "=" not in tok and (
                "-" in tok and "_" not in tok and "+" not in tok and "/" not in tok
            ):
                return
            if "=" not in tok and (
                "_" in tok and "-" not in tok and "+" not in tok and "/" not in tok
            ):
                return
            if tok.startswith("/") and "=" not in tok:
                return

        line_no = base_line_offset + _offset_to_line(line_starts, offset)
        ck = (line_no, tok)
        if ck in checked:
            return
        checked.add(ck)

        raw = _safe_b64_decode_bytes(tok)
        if not raw or len(raw) < 3:
            return

        # Try strict UTF-8 decode
        decoded: Optional[str] = None
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            decoded = None

        # 1. HTTP Basic Auth: `Basic <base64>` (frequently decodes to `user:password`)
        if context_label == "basic_auth":
            if decoded and ":" in decoded and _looks_like_meaningful_decoded_text(decoded):
                findings.append(
                    _make_finding(
                        secret_type="Base64 Encoded Basic Auth",
                        value=f"Basic {tok}",
                        url=url,
                        source_file=source_file,
                        line=line_no,
                        detection_method=method,
                        confidence="high",
                        classification="encoded_secret",
                        note="HTTP Basic Authorization credential decoded (original encoded evidence preserved).",
                        encoded_value=f"Basic {tok}",
                        decoded_preview=redact_secret(decoded, "credential"),
                    )
                )
            elif decoded and _looks_like_meaningful_decoded_text(decoded):
                findings.append(
                    _make_finding(
                        secret_type="Base64 Encoded Data (Basic)",
                        value=f"Basic {tok}",
                        url=url,
                        source_file=source_file,
                        line=line_no,
                        detection_method=method,
                        confidence="medium",
                        classification="encoded_data",
                        note="Base64 token following 'Basic' keyword (original encoded evidence preserved).",
                        encoded_value=f"Basic {tok}",
                        decoded_preview=redact_secret(decoded, "credential"),
                    )
                )
            return

        if decoded is None or not _looks_like_meaningful_decoded_text(decoded):
            return

        # 2. Check decoded content against all core secret patterns (single-pass, zero recursion!)
        inner_hits = _scan_text_core(
            url,
            decoded,
            source_file=source_file,
            base_line_offset=0,
            allow_base64=False,
        )
        matched_secret = False
        for inner in inner_hits:
            if inner["type"] == "IP Address (Internal)":
                continue
            matched_secret = True
            inner_type = f"Base64 Encoded {inner['type']}"
            findings.append(
                _make_finding(
                    secret_type=inner_type,
                    value=tok,
                    url=url,
                    source_file=source_file,
                    line=line_no,
                    detection_method=method,
                    confidence=inner.get("confidence", "medium"),
                    classification="encoded_secret",
                    note=f"Decoded content matched {inner['type']} (original encoded evidence preserved).",
                    encoded_value=tok,
                    decoded_preview=redact_secret(str(inner.get("value", "")), str(inner.get("classification", ""))),
                )
            )

        if matched_secret or not report_generic:
            return

        # 3. Report other valid Base64-encoded readable data (e.g. "<base64>", atob("<base64>"), data:...;base64,<base64>)
        decoded_clean = re.sub(r"\s+", " ", decoded.strip())
        looks_kv_or_json = (
            (decoded_clean.startswith("{") and decoded_clean.endswith("}"))
            or (":" in decoded_clean and len(decoded_clean) >= 6)
            or ("=" in decoded_clean and len(decoded_clean) >= 6)
        )
        if context_label == "explicit_call":
            conf = "medium" if looks_kv_or_json else "low"
            sec_t = "Base64 Encoded Data"
            note = "Valid Base64 decoded from explicit decode call (original encoded evidence preserved)."
        elif context_label == "auth_header":
            conf = "medium"
            sec_t = "Base64 Encoded Auth Token"
            note = "Valid Base64 value in Authorization header (original encoded evidence preserved)."
        elif context_label == "data_uri":
            conf = "low" if looks_kv_or_json else "info"
            sec_t = "Base64 Encoded Data URI"
            note = "Valid Base64 text/config payload inside data URI (original encoded evidence preserved)."
        else:
            # Quoted / standalone generic Base64
            conf = "low" if looks_kv_or_json else "info"
            sec_t = "Base64 Encoded Data"
            note = "Valid Base64-encoded readable text (original encoded evidence preserved; review for sensitivity)."

        preview = redact_secret(decoded_clean, "credential") if (context_label == "auth_header" or looks_kv_or_json) else decoded_clean[:120]
        findings.append(
            _make_finding(
                secret_type=sec_t,
                value=tok,
                url=url,
                source_file=source_file,
                line=line_no,
                detection_method=method,
                confidence=conf,
                classification="encoded_data",
                note=note,
                encoded_value=tok,
                decoded_preview=preview,
            )
        )

    # Priority 1: `Basic <base64>` credentials
    for m in _B64_BASIC_AUTH_RE.finditer(body):
        _try_decode(m.group(1), m.start(), "base64_basic_auth", min_len=8, context_label="basic_auth")

    # Priority 2: Authorization Bearer/Token/ApiKey with Base64 value
    for m in _B64_AUTH_SCHEME_RE.finditer(body):
        _try_decode(m.group(1), m.start(), "base64_auth_header", min_len=12, require_b64_signal=True, context_label="auth_header")

    # Priority 3: Explicit Base64 decode calls (atob, Base64.parse, Buffer.from(..., 'base64'), etc.)
    for m in _B64_CALL_RE.finditer(body):
        tok = m.group(1) or m.group(2) or ""
        _try_decode(tok, m.start(), "base64_call_decode", min_len=8, context_label="explicit_call")
    for m in _BUFFER_B64_RE.finditer(body):
        tok = m.group(1) or m.group(2) or ""
        _try_decode(tok, m.start(), "base64_call_decode", min_len=8, context_label="explicit_call")

    # Priority 4: Text/JSON/config data URIs (`data:text/plain;base64,...`, `data:application/json;base64,...`)
    for m in _B64_DATA_TEXT_URI_RE.finditer(body):
        _try_decode(m.group(1), m.start(), "base64_data_uri", min_len=8, context_label="data_uri")

    # Priority 5: Quoted Base64 strings (`"<base64>"` or `'<base64>'`)
    for m in _B64_QUOTED_RE.finditer(body):
        if len(checked) >= _MAX_B64_CANDIDATES:
            break
        tok = m.group(1) or m.group(2) or ""
        _try_decode(tok, m.start(), "base64_decode", min_len=12, require_b64_signal=True)

    # Priority 6: Unquoted standalone Base64 literals
    for m in _B64_LITERAL_RE.finditer(body):
        if len(checked) >= _MAX_B64_CANDIDATES:
            break
        tok = m.group(1)
        prev_ch = body[m.start() - 1] if m.start() > 0 else " "
        if prev_ch in ("/", ".") and not tok.endswith("="):
            continue
        _try_decode(tok, m.start(), "base64_decode", min_len=16, require_b64_signal=True)

    return findings


def summarize_secrets(secrets: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """Compute dynamic category counts for the [Secrets Detection] summary block."""
    deduped = deduplicate_secrets(secrets)
    api_keys = 0
    usernames = 0
    passwords = 0
    aes_findings = 0
    firebase_configs = 0
    base64_findings = 0
    for s in deduped:
        s_type = str(s.get("type") or "")
        s_cls = str(s.get("classification") or "")
        if s_cls in ("encoded_secret", "encoded_data") or s_type.startswith("Base64 "):
            base64_findings += 1
        elif s_type in ("Hardcoded AES Key", "Hardcoded AES IV") or s.get("crypto_context"):
            aes_findings += 1
        elif "Firebase" in s_type:
            firebase_configs += 1
        elif s_type == "Hardcoded Username":
            usernames += 1
        elif s_type == "Hardcoded Password":
            passwords += 1
        elif s_cls == "api_key" or "API Key" in s_type:
            api_keys += 1
    return {
        "total": len(deduped),
        "api_keys": api_keys,
        "usernames": usernames,
        "passwords": passwords,
        "aes_findings": aes_findings,
        "firebase_configs": firebase_configs,
        "base64_findings": base64_findings,
    }


def extract_secrets(
    url: str,
    body: str,
    *,
    source_file: Optional[str] = None,
    base_line_offset: int = 0,
    allow_base64: bool = True,
    target_url: Optional[str] = None,
    resource_url: Optional[str] = None,
    original_source_path: Optional[str] = None,
    from_source_map: Optional[bool] = None,
    source_map_url: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Scan response/source text for secrets, cloud configs, AES material, and Base64-encoded secrets.

    Always preserves exact source file, 1-based line numbers, detection method,
    confidence, classification, and source-map provenance when supplied.
    Deduplicates strictly by ``(source_file, line, value)``.
    """
    if not body:
        return []
    resolved_file = _derive_source_file(url, original_source_path or source_file)
    findings = _scan_text_core(
        url,
        body,
        source_file=resolved_file,
        base_line_offset=base_line_offset,
        allow_base64=allow_base64,
    )
    for f in findings:
        if target_url:
            f["target_url"] = target_url
        if resource_url:
            f["resource_url"] = resource_url
        if original_source_path:
            f["original_source_path"] = original_source_path
            f["file_extension"] = _derive_file_extension(original_source_path)
        if from_source_map is not None:
            f["from_source_map"] = bool(from_source_map)
        if source_map_url:
            f["source_map_url"] = source_map_url
            f["from_source_map"] = True
    return findings
