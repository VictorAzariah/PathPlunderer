"""Shared constants, patterns, wordlists metadata, and defaults for PathPlunderer."""

from __future__ import annotations

import platform
from typing import Dict, List, Tuple

IS_WINDOWS: bool = platform.system() == "Windows"

DEFAULT_STATUS_CODES: List[int] = (
    list(range(200, 300)) + list(range(300, 400)) + [401, 403] + list(range(500, 600))
)
DEFAULT_BLACKLIST: List[int] = [404]
ALL_METHODS: List[str] = ["GET", "POST", "HEAD", "PUT", "OPTIONS", "PATCH", "TRACE", "DEBUG"]

DEFAULT_TIMEOUT: int = 10
DEFAULT_THREADS: int = 50
DEFAULT_DEPTH: int = 4
DEFAULT_RETRY: int = 1
DEFAULT_RATE_LIMIT: float = 0.0
DEFAULT_RESP_LIMIT: int = 1_048_576

# Crawl safety defaults
DEFAULT_MAX_CRAWL_PAGES: int = 500
DEFAULT_MAX_CRAWL_REQUESTS: int = 2000
DEFAULT_MAX_REDIRECTS: int = 5
DEFAULT_MAX_RETRY_AFTER: float = 30.0
DEFAULT_MAX_SITEMAP_DEPTH: int = 5
DEFAULT_MAX_SITEMAP_BYTES: int = 5 * 1024 * 1024
DEFAULT_MAX_SOURCEMAP_BYTES: int = 10 * 1024 * 1024
DEFAULT_MAX_PROBE_DIRS: int = 100

# Headless browser Sources discovery defaults
DEFAULT_BROWSER_LAUNCH_TIMEOUT: float = 15.0
DEFAULT_BROWSER_NAV_TIMEOUT: float = 20.0
DEFAULT_BROWSER_RESOURCE_TIMEOUT: float = 8.0
DEFAULT_BROWSER_SETTLE_TIME: float = 1.5
DEFAULT_MAX_BROWSER_RESOURCES: int = 200
DEFAULT_MAX_BROWSER_RESOURCE_BYTES: int = 2 * 1024 * 1024
DEFAULT_BROWSER_CONCURRENCY: int = 6

# Quick custom-wordlist preset (--cw quick): medium RAFT lists only (no small.txt, no duplicates)
QUICK_WORDLISTS: Tuple[str, ...] = (
    "raft-medium-directories.txt",
    "raft-medium-files.txt",
    "raft-medium-words.txt",
)

AUTOTHROTTLE_WARMUP: int = 200
AUTOTHROTTLE_WINDOW: int = 100
AUTOTHROTTLE_THRESH: float = 0.80
AUTOTHROTTLE_COOLDOWN: float = 30.0
AUTOTHROTTLE_STEP: float = 0.5
AUTOTHROTTLE_MIN: int = 10

BACKUP_EXTS: List[str] = [
    "~", ".bak", ".bak2", ".backup", ".bkp", ".old", ".1", ".orig", ".copy", ".dist", ".tmp", ".swp", ".save",
]

MAX_AUTO_EXTS: int = 15
MAX_AUTO_WORDS_PER_DIR: int = 200

# Directories skipped by smart-recursion (static/asset dirs, not sensitive)
SMART_SKIP_DIRS: set[str] = {
    # Images / photos
    "images", "img", "imgs", "image", "photos", "photo", "pictures", "pics",
    "gallery", "galleries", "thumbnails", "thumb", "thumbs", "avatars", "avatar",
    "screenshot", "screenshots", "banner", "banners",
    # CSS / fonts / icons
    "css", "styles", "style", "fonts", "font", "icons", "icon", "sprites",
    "gfx", "graphics", "svg", "webp", "favicon",
    # Image file extensions mistakenly used as dirs
    "gif", "jpg", "jpeg", "png", "webp",
    # Media / audio / video
    "video", "videos", "audio", "sounds", "media", "mp3", "mp4",
    # Font file extensions
    "woff", "woff2", "eot", "ttf", "otf",
    # Static build output (no sensitive content)
    "static", "assets", "asset", "dist", "build", "public",
    "vendor", "vendors", "lib", "libs",
    # i18n / locale strings
    "locale", "locales", "i18n", "lang", "languages",
    # Minified bundles
    "min", "bundle", "bundles",
    # Generic resource dirs
    "res", "resources",
}

CRAWLABLE_CONTENT_TYPES: Tuple[str, ...] = (
    "text/html",
    "application/xhtml",
    "text/xml",
    "application/xml",
    "application/javascript",
    "text/javascript",
    "application/json",
    "text/css",
    "text/plain",
)

ASSET_EXTS: frozenset[str] = frozenset({
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".map", ".json", ".css",
})

CRAWL_PARSE_EXTS: frozenset[str] = frozenset({
    ".html", ".htm", ".xhtml", ".shtml",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".json", ".jsonc", ".json5", ".map", ".css",
    ".xml", ".rss", ".atom",
    ".txt", ".md",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".config",
    ".env", ".properties",
    ".php", ".asp", ".aspx", ".jsp", ".do", ".action",
    "",
})

CRAWL_SENSITIVE_EXTS: frozenset[str] = frozenset({
    # Archives / backups
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".tgz", ".tar.gz",
    ".rar", ".7z", ".cab", ".iso",
    ".bak", ".bak2", ".backup", ".old", ".orig", ".save", ".swp", ".tmp",
    ".~", ".1", ".2",
    # Database dumps
    ".sql", ".dump", ".db", ".sqlite", ".sqlite3", ".mdb",
    # Documents / office files
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".odt", ".ods", ".odp", ".rtf",
    # Certificates / keys
    ".pem", ".key", ".crt", ".cer", ".pfx", ".p12", ".der", ".pub",
    # Log files
    ".log", ".logs", ".access", ".error",
    # Source maps
    ".map",
    # Other potentially sensitive
    ".csv", ".tsv",
    ".jar", ".war", ".ear",
    ".apk", ".ipa",
})

CRAWL_JUNK_EXTS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".tiff", ".tif", ".avif", ".heic", ".raw",
    ".less", ".scss", ".sass",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".mkv", ".webm", ".ogg", ".wav",
    ".flac", ".aac", ".m4a", ".m4v",
    ".swf", ".fla",
})

# Non-directory file extensions used to avoid treating obvious files as directory recursion candidates
KNOWN_FILE_EXTS: frozenset[str] = (
    CRAWL_JUNK_EXTS
    | CRAWL_SENSITIVE_EXTS
    | ASSET_EXTS
    | frozenset({
        ".html", ".htm", ".xhtml", ".shtml", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
        ".json", ".jsonc", ".json5", ".map", ".css", ".xml", ".rss", ".atom", ".txt", ".md",
        ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".config", ".env",
        ".properties", ".php", ".asp", ".aspx", ".jsp", ".do", ".action",
        ".py", ".rb", ".pl", ".cgi", ".cfm", ".wasm", ".sh",
    })
)

SENSITIVE_KEYWORDS: List[str] = [
    "password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
    "auth", "credential", "cred", "private", "key", "oauth", "jwt", "bearer",
    ".env", "config", "conf", "setting", "setup", "init", "bootstrap",
    "application.properties", "application.yml", "application.yaml",
    "web.config", "server.xml", "nginx.conf", "httpd.conf", "wp-config",
    ".git", ".svn", ".hg", ".gitignore", ".gitlab-ci", "dockerfile",
    "docker-compose", "jenkinsfile", ".travis", "circleci", ".github",
    ".bak", ".backup", ".old", ".orig", ".copy", ".dump", ".sql",
    ".tar", ".gz", ".zip", ".rar", ".7z", "backup", "archive",
    ".aws", "credentials", "boto", "s3cfg", "gcloud", "kubeconfig",
    "terraform", ".tfstate", "ansible", "vault",
    "database", "db", "mysql", "mongo", "redis", "elastic", "postgres",
    "sqlite", "schema", "migration", "seed",
    "admin", "administrator", "superuser", "debug", "test", "dev",
    "phpinfo", "info.php", "shell", "cmd", "exec", "eval",
    "log", "logs", "error", "access", "audit", "trace",
    "swagger", "openapi", "graphql", "api-docs", "apidocs", "wsdl",
    ".pem", ".key", ".crt", ".cer", ".p12", ".pfx", "id_rsa", "id_dsa",
    "robots.txt", "sitemap", "crossdomain.xml", "security.txt",
    "phpunit", "composer.json", "package.json", "requirements.txt",
    "procfile", "gemfile", ".npmrc", ".yarnrc", ".env.local",
]

SENSITIVE_PATH_COMPONENTS: List[str] = [
    "admin", "login", "config", "backup", "db", ".git", ".env", "wp-admin",
    "auth", "token", "user", "database", "secret", "private", "internal",
    "debug", "test", "staging", "dev", "phpinfo", "shell", "cmd",
]

USER_AGENT_LIST: Tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)",
    "Mozilla/5.0 (iPad; CPU OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
    "curl/8.4.0",
    "Wget/1.21.4 (linux-gnu)",
    "python-requests/2.31.0",
    "Go-http-client/1.1",
    "Apache-HttpClient/4.5.13 (Java/17)",
)

SECRET_PATTERNS: Dict[str, str] = {
    "AWS Access Key": r"(?<![A-Z0-9])(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
    "AWS Secret Key": r"(?i)aws[_\-\s\.]{0,4}secret[_\-\s\.]{0,4}(?:access[_\-\s\.]{0,4})?key[_\-\s\.\"':=]{0,5}([A-Za-z0-9/+=]{40})",
    "AWS Session Token": r"(?i)(?:aws[_\-\s\.]{0,4})?session[_\-\s\.]{0,4}token[_\-\s\.\"':=]{0,5}([A-Za-z0-9/+=]{200,})",
    "GCP API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Google OAuth Client Secret": r"GOCSPX-[0-9A-Za-z\-_]{28}",
    "GCP Service Account": r'"type"\s*:\s*"service_account"',
    "Firebase Server Key": r"AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}",
    "Azure Storage Key": r"(?i)(?:DefaultEndpointsProtocol|AccountKey)[^\n]{0,200}",
    "Azure SAS Token": r"(?i)sig=[A-Za-z0-9%/+]{43,}={0,2}",
    "GitHub Token": r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{36,}",
    "GitLab Token": r"glpat-[A-Za-z0-9\-]{20}",
    "Slack Token": r"xox[baprs]-[0-9A-Za-z\-]{10,48}",
    "Slack Webhook": r"https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{8}/[A-Za-z0-9]{24}",
    "Stripe API Key": r"(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}",
    "SendGrid API Key": r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}",
    "Twilio SID": r"AC[a-z0-9]{32}",
    "Twilio Auth Token": r"(?i)twilio[^\n]{0,30}[0-9a-f]{32}",
    "Mailchimp API Key": r"[0-9a-f]{32}-us[0-9]{1,2}",
    "NPM Token": r"(?:npm_)[A-Za-z0-9]{36}",
    "PyPI Token": r"pypi-[A-Za-z0-9\-_]{40,}",
    "Heroku API Key": r"(?i)heroku[^\n]{0,20}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    "JWT Token": r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "RSA Private Key": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
    "PGP Private Key": r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "Certificate": r"-----BEGIN CERTIFICATE-----",
    "Generic Password": r'(?i)(?:password|passwd|pwd|secret|pass)[_\-\s\.\"\'`:=]{1,5}([^\s"\'<>{}\[\]]{8,64})',
    "Generic API Key": r'(?i)(?:api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token)[_\-\s\.\"\'`:=]{1,5}([A-Za-z0-9\-_\.]{16,64})',
    "MongoDB URI": r"mongodb(?:\+srv)?://[^\s\"'<>]{10,}",
    "PostgreSQL URI": r"postgres(?:ql)?://[^\s\"'<>]{10,}",
    "MySQL URI": r"mysql://[^\s\"'<>]{10,}",
    "Redis URI": r"redis://[^\s\"'<>]{10,}",
    "Firebase URL": r"https://[a-z0-9\-]+\.firebaseio\.com",
    "Firebase Config": r'"apiKey":\s*"[A-Za-z0-9_\-]{30,50}"',
    "Cloudflare API Token": r"(?i)cloudflare[^\n]{0,20}[A-Za-z0-9_\-]{37}",
    "DigitalOcean Token": r"dop_v1_[a-f0-9]{64}",
    "Email Address": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
    "Basic Auth in URL": r"https?://[^:@\s]+:[^:@\s]+@[^\s]+",
    "IP Address (Internal)": r"\b(?:10|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b",
    "Google OAuth": r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
    "Telegram Bot Token": r"[0-9]{8,10}:[A-Za-z0-9_\-]{35}",
    "Discord Token": r"(?:mfa\.[A-Za-z0-9\-_]{84}|[A-Za-z0-9]{24}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27})",
    "Shopify Token": r"shpat_[A-Za-z0-9]{32}|shpss_[A-Za-z0-9]{32}|shpca_[A-Za-z0-9]{32}",
    "Datadog API Key": r"(?i)datadog[^\n]{0,20}[a-f0-9]{32}",
    "Square Access Token": r"sq0atp-[A-Za-z0-9\-_]{22}|sq0csp-[A-Za-z0-9\-_]{43}",
    "Artifactory Token": r"(?i)artifactory[^\n]{0,20}[A-Za-z0-9]{73}",
}

BYPASS_HEADERS: List[Dict[str, str]] = [
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Forwarded-For": "localhost"},
    {"X-Forwarded-For": "::1"},
    {"X-Forwarded-For": "0.0.0.0"},
    {"X-Forwarded-For": "10.0.0.1"},
    {"X-Forwarded-For": "192.168.0.1"},
    {"X-Forwarded-For": "172.16.0.1"},
    {"X-Forwarded-For": "127.0.0.1, 127.0.0.2"},
    {"X-Forwarded-For": "127.0.0.1:80"},
    {"X-Real-IP": "127.0.0.1"},
    {"X-Real-IP": "localhost"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"X-Originating-IP": "127.0.0.1"},
    {"X-Remote-IP": "127.0.0.1"},
    {"X-Remote-Addr": "127.0.0.1"},
    {"X-Client-IP": "127.0.0.1"},
    {"X-Host": "localhost"},
    {"X-Forwarded-Host": "127.0.0.1"},
    {"X-Forwarded-Host": "localhost"},
    {"CF-Connecting-IP": "127.0.0.1"},
    {"True-Client-IP": "127.0.0.1"},
    {"Cluster-Client-IP": "127.0.0.1"},
    {"X-Azure-ClientIP": "127.0.0.1"},
    {"X-ProxyUser-Ip": "127.0.0.1"},
    {"X-Original-URL": "/"},
    {"X-Rewrite-URL": "/"},
    {"X-Override-URL": "/"},
    {"X-Forwarded-Port": "443"},
    {"X-Forwarded-Scheme": "https"},
    {"X-Forwarded-Proto": "https"},
    {"Forwarded": "for=127.0.0.1;proto=https;host=localhost"},
    {"X-HTTP-Method-Override": "GET"},
    {"X-Method-Override": "GET"},
    {"_method": "GET"},
    {"Content-Length": "0"},
    {"Transfer-Encoding": "chunked"},
    {"Via": "1.1 localhost"},
    {"Via": "1.0 internal-proxy"},
    {"X-WAP-Profile": "http://wap.samsungmobile.com/uaprof/SGH-I900.xml"},
    {"X-Accel-Internal": "/internal/"},
    {"X-Accel-Redirect": "/"},
    {"X-Sendfile": "/dev/null"},
    {"Cache-Control": "no-cache"},
    {"Pragma": "no-cache"},
    {"Authorization": "null"},
    {"Authorization": "undefined"},
    {"Authorization": "Bearer null"},
    {"Host": "localhost"},
    {"Host": "127.0.0.1"},
    {"Content-Type": "application/json"},
    {"Accept": "application/json"},
    {"Accept": "*/*"},
    {"X-Debug": "true"},
    {"X-Debug-Token": "1"},
    {"X-Internal-Request": "true"},
    {"X-Is-Internal": "true"},
    {"X-Backend-Server": "true"},
    {"X-Forwarded-For": "10.10.10.10, 192.168.1.1, 127.0.0.1"},
    {"CF-Worker": "true"},
    {"CF-ipcountry": "US"},
    {"X-Application-Context": "application"},
    {"Fastly-Client-IP": "127.0.0.1"},
    {"Fastly-FF": "true"},
    {"Akamai-Origin-Hop": "1"},
    {"True-Client-Ip": "127.0.0.1"},
    {"X-Azure-FDID": "00000000-0000-0000-0000-000000000000"},
    {"X-FD-HealthProbe": "1"},
    {"Upgrade-Insecure-Requests": "1"},
    {"X-Requested-With": "XMLHttpRequest"},
    {"X-CSRF-Token": "null"},
    {"Origin": "null"},
    {"Origin": "https://localhost"},
    {"Referer": "https://localhost/admin"},
    {"Sec-Fetch-Site": "same-origin"},
    {"Sec-Fetch-Mode": "navigate"},
]

PROBE_EXTS: set[str] = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".jsonc", ".json5",
    ".css", ".env", ".config", ".config.js", ".yml", ".yaml", ".xml",
    ".toml", ".ini", ".cfg", ".conf", ".properties", ".graphql", ".gql", ".wasm", ".map",
}

AUTO_SITEMAP_FILENAMES: Tuple[str, ...] = (
    "sitemap.xml",
    "sitemap_index.xml",
    "sitemap-index.xml",
    "sitemapindex.xml",
    "sitemaps.xml",
    "sitemap1.xml",
    "sitemap.xml.gz",
    "sitemap_index.xml.gz",
    "sitemap-index.xml.gz",
    "sitemap.txt",
    "sitemap.html",
    "sitemap",
    "wp-sitemap.xml",
    "post-sitemap.xml",
    "page-sitemap.xml",
    "news-sitemap.xml",
    "sitemap/sitemap.xml",
)

KNOWN_PATHS_BY_CATEGORY: Dict[str, Tuple[str, ...]] = {
    "env_and_config": (
        "/.env", "/.env.local", "/.env.dev", "/.env.development",
        "/.env.staging", "/.env.production", "/.env.bak", "/.env.backup",
        "/.env.old", "/.env.example",
        "/env.js", "/config.js", "/config.json", "/config.yaml", "/config.yml",
        "/config.php", "/config.php.bak",
        "/settings.js", "/settings.json", "/app.config.js",
        "/appsettings.json", "/appsettings.Development.json",
        "/application.properties", "/application.yml",
        "/credentials.json", "/firebase.json", "/service-account.json",
        "/.aws/credentials", "/.ssh/id_rsa", "/.ssh/authorized_keys",
        "/.kube/config", "/.docker/config.json",
        "/.npmrc", "/.yarnrc", "/.netrc",
        "/.htpasswd", "/.htaccess",
    ),
    "deployment_and_framework": (
        "/Dockerfile", "/docker-compose.yml", "/.gitlab-ci.yml", "/Jenkinsfile",
        "/web.config", "/WEB-INF/web.xml", "/server.xml", "/nginx.conf",
        "/webpack.config.js", "/vite.config.js", "/next.config.js", "/tsconfig.json",
        "/wp-config.php", "/wp-config.php.bak", "/wp-login.php",
        "/package.json", "/composer.json", "/requirements.txt",
    ),
    "source_control": (
        "/.git/config", "/.git/HEAD", "/.gitignore",
        "/.svn/entries", "/.hg/hgrc", "/.DS_Store",
    ),
    "backups_and_archives": (
        "/backup.zip", "/backup.tar.gz", "/backup.sql",
        "/dump.sql", "/database.sql", "/db.sql",
        "/site.zip", "/www.zip", "/db.sqlite3",
        "/config.json.bak", "/web.config.bak", "/index.php.bak",
    ),
    "api_and_schema": (
        "/api", "/api/v1", "/api/v2", "/graphql", "/graphiql",
        "/swagger.json", "/swagger.yaml", "/swagger-ui.html",
        "/openapi.json", "/openapi.yaml",
        "/api-docs", "/api/docs", "/api/schema", "/v2/api-docs", "/v3/api-docs",
    ),
    "debug_and_diagnostics": (
        "/server-status", "/server-info", "/_profiler", "/__debug__",
        "/debug/pprof", "/metrics", "/health", "/healthz", "/status", "/version",
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings", "/actuator/logfile",
        "/trace.axd", "/elmah.axd",
        "/phpinfo.php", "/info.php",
        "/error.log", "/access.log", "/debug.log",
        "/console", "/manager/html", "/jmx-console", "/adminer.php",
    ),
    "app_metadata": (
        "/robots.txt", "/sitemap.xml", "/sitemap_index.xml",
        "/.well-known/security.txt", "/.well-known/openid-configuration",
        "/.well-known/assetlinks.json",
        "/manifest.json", "/crossdomain.xml", "/clientaccesspolicy.xml",
        "/wp-json/wp/v2/users", "/xmlrpc.php", "/readme.html",
        "/app.js", "/main.js", "/bundle.js",
        "/app.js.map", "/main.js.map", "/bundle.js.map",
    ),
}

KNOWN_PATHS_CATEGORY_MAP: Dict[str, str] = {
    path: cat
    for cat, paths in KNOWN_PATHS_BY_CATEGORY.items()
    for path in paths
}

KNOWN_PATHS: List[str] = list(
    dict.fromkeys(path for paths in KNOWN_PATHS_BY_CATEGORY.values() for path in paths)
)

PARAM_WORDLIST_BUILTIN: List[str] = [
    "id", "page", "q", "query", "search", "s", "keyword", "k", "term", "t", "type",
    "action", "do", "cmd", "command", "exec", "run", "func", "function", "method",
    "view", "show", "display", "format", "output", "mode", "lang", "language", "locale",
    "redirect", "url", "uri", "next", "return", "returnUrl", "return_url", "ref", "referrer",
    "callback", "cb", "file", "path", "dir", "folder", "name", "user", "username", "email",
    "pass", "password", "token", "key", "secret", "auth", "api_key", "apikey", "access_token",
    "debug", "test", "verbose", "log", "trace", "version", "v", "limit", "offset", "count",
    "size", "from", "to", "start", "end", "sort", "order", "orderby", "order_by", "filter",
    "fields", "include", "exclude", "expand", "embed", "depth", "level", "max", "min",
    "timestamp", "ts", "date", "time", "nonce", "state", "code", "hash", "sig", "signature",
    "source", "src", "dest", "target", "host", "port", "proto", "scheme", "domain",
    "category", "tag", "tags", "label", "group", "role", "scope", "context", "config",
    "data", "body", "content", "text", "msg", "message", "payload", "input", "value",
    "output", "result", "response", "status", "error", "err", "code", "reason",
    "callback_url", "webhook", "notify", "notification", "event", "trigger", "hook",
    "download", "upload", "import", "export", "convert", "transform", "parse", "render",
    "template", "theme", "skin", "style", "layout", "widget", "module", "plugin", "addon",
    "preview", "draft", "publish", "delete", "remove", "create", "update", "edit", "new",
    "list", "all", "full", "raw", "json", "xml", "csv", "pdf", "xls", "zip",
    "admin", "superuser", "root", "sudo", "privileged", "elevated", "internal", "private",
    "cache", "nocache", "no_cache", "fresh", "force", "override", "bypass", "skip",
    "reload", "refresh", "clear", "flush", "reset", "init", "setup", "install",
    "report", "analytics", "stats", "metrics", "monitor", "health", "ping", "status",
    "db", "database", "table", "collection", "schema", "index", "record", "row", "column",
    "session", "cookie", "csrf", "xsrf", "nonce", "challenge", "captcha",
    "width", "height", "x", "y", "w", "h", "cx", "cy", "zoom", "scale", "rotate", "crop",
    "quality", "dpi", "color", "colour", "bg", "background", "fg", "foreground",
    "title", "subtitle", "description", "label", "placeholder", "hint",
    "price", "amount", "quantity", "qty", "total", "currency", "discount", "tax",
    "username", "login", "logout", "signup", "register", "account", "profile", "settings",
    "object", "class", "method", "property", "attribute", "field", "param", "parameter",
    "ajax", "async", "sync", "stream", "ws", "socket", "channel", "queue", "topic",
    "forward", "proxy", "gateway", "tunnel", "relay", "bridge", "route", "path",
    "match", "pattern", "regex", "replace", "rewrite", "map", "transform",
    "X-Forwarded-For", "X-Real-IP", "X-Custom-Header", "X-Debug", "X-Token",
    "X-API-Key", "X-Auth-Token", "X-Session-Id", "X-Request-Id", "X-Trace-Id",
    "Authorization", "Cookie", "Origin", "Referer", "Accept", "Content-Type",
]

CLOUD_MUTATIONS_DEFAULT: List[str] = [
    "",
    "-backup", "-backups", "-data", "-db", "-dev", "-development", "-prod",
    "-production", "-staging", "-stage", "-test", "-testing", "-temp", "-tmp",
    "-static", "-assets", "-media", "-uploads", "-files", "-logs", "-log",
    "-archive", "-archives", "-config", "-configs", "-bucket", "-storage",
    "-public", "-private", "-internal", "-admin", "-api", "-app", "-web",
    "-www", "-cdn", "-content", "-docs", "-documents", "-images", "-videos",
    "-exports", "-imports", "-reports", "-resources", "-secrets", "-env",
    "-sandbox", "-uat", "-qa", "-demo", "-preview", "-release", "-build",
    "-deploy", "-deployment", "-artifact", "-artifacts", "-packages",
    "-registry", "-repo", "-repository", "-source", "-src", "-code",
    "-scripts", "-bin", "-dist", "-release", "-releases", "-downloads",
    "-software", "-tools", "-util", "-utilities", "-portal", "-dashboard",
    "-helpdesk", "-support", "-hr", "-finance", "-legal", "-marketing",
    "-sales", "-ops", "-devops", "-infra", "-infrastructure", "-network",
    "-database", "-db", "-mysql", "-postgres", "-mongo", "-redis", "-cache",
    "-elastic", "-search", "-es", "-kibana", "-grafana", "-prometheus",
    "-monitoring", "-alerts", "-metrics", "-analytics", "-tracking",
    "-audit", "-compliance", "-security", "-ssl", "-certs", "-certificates",
    "-keys", "-tokens", "-credentials", "-creds", "-passwords", "-passwd",
    "-private-keys", "-ssh", "-vpn", "-firewall", "-waf",
    "-email", "-mail", "-smtp", "-imap", "-mx",
    "-mobile", "-android", "-ios", "-app", "-apps",
    "-frontend", "-backend", "-server", "-client",
    "-2023", "-2024", "-2025", "-old", "-new", "-bak", "-copy",
    ".backup", ".dev", ".prod", ".staging", ".old", ".new", ".bak",
    ".data", ".config", ".env", ".log", ".logs", ".tmp", ".temp",
    "backup-", "dev-", "prod-", "staging-", "test-", "temp-", "data-",
    "media-", "static-", "assets-", "uploads-", "files-", "logs-",
    "archive-", "public-", "private-", "internal-", "admin-", "api-",
    "cdn-", "content-", "docs-", "images-", "videos-", "reports-",
    "s3-", "bucket-", "storage-", "cloud-", "aws-", "gcp-", "azure-",
    "corp-", "corp.", "-corp", ".corp",
    "inc-", "-inc", "llc-", "-llc",
    "io-", "-io", ".io",
    "-website", "website", "website-", "-web-assets", "-site", "-sites",
    "s3", "backup", "prod", "dev", "staging", "test", "data", "media", "static",
    "assets", "upload", "uploads", "file", "files", "log", "logs", "archive",
    "public", "private", "internal", "admin", "api", "app", "web", "www",
    "cdn", "content", "docs", "images", "video", "videos", "export", "imports",
    "report", "reports", "resources", "secret", "secrets", "env", "sandbox",
    "uat", "qa", "demo", "preview", "release", "build", "deploy", "artifact",
    "package", "packages", "registry", "repo", "source", "src", "scripts",
    "bin", "dist", "download", "downloads", "software", "tools", "portal",
    "helpdesk", "support", "hr", "finance", "legal", "marketing", "sales",
    "ops", "devops", "infra", "database", "cache", "search", "monitoring",
    "analytics", "audit", "security", "certs", "keys", "credentials", "email",
    "mail", "mobile", "frontend", "backend", "old", "new", "bak", "copy",
    "-storage", "-store", "-bucket", "-blobs", "-blob", "-objects", "-obj",
    "-raw", "-dump", "-dumps", "-share", "-shared", "-transfer", "-sync",
    "-mirror", "-replica", "-cache", "-cdn-assets", "-public-assets",
    "-private-assets", "-static-files", "-media-files", "-user-uploads",
    "-user-data", "-userdata", "-customer", "-client", "-partner", "-vendor",
    "-third-party", "-external", "-outbound", "-inbound", "-incoming",
    "-outgoing", "-processing", "-processed", "-raw-data", "-cleaned",
    "-normalized", "-transformed", "-enriched", "-aggregated", "-summary",
    "-metadata", "-index", "-indices", "-catalog", "-catalogue", "-manifest",
    "-inventory", "-registry", "-directory", "-listing", "-feed", "-feeds",
    "-stream", "-streams", "-events", "-notifications", "-alerts-data",
    "-webhooks", "-hooks", "-callbacks", "-responses", "-requests",
    "-sessions", "-tokens-store", "-auth", "-oauth", "-jwt",
    "-terraform", "-ansible", "-chef", "-puppet", "-helm", "-k8s",
    "-kubernetes", "-docker", "-containers", "-images-repo",
    "-prd", "-stg", "-tst", "-dev", "-local", "-local-dev", "-local-test", "-localdev",
]

AWS_S3_CHECKS: List[str] = [
    "https://s3.amazonaws.com/{name}",
    "https://{name}.s3.amazonaws.com",
    "https://{name}.s3-website.us-east-1.amazonaws.com",
    "https://{name}.s3-website.us-east-2.amazonaws.com",
    "https://{name}.s3-website.us-west-1.amazonaws.com",
    "https://{name}.s3-website.us-west-2.amazonaws.com",
    "https://{name}.s3-website.eu-west-1.amazonaws.com",
    "https://{name}.s3-website.eu-central-1.amazonaws.com",
    "https://{name}.s3-website.ap-southeast-1.amazonaws.com",
    "https://{name}.s3-website.ap-northeast-1.amazonaws.com",
    "https://{name}.s3-website-us-east-1.amazonaws.com",
    "https://{name}.s3-website-us-west-2.amazonaws.com",
    "https://{name}.s3-website-eu-west-1.amazonaws.com",
    "https://{name}.s3-website-ap-southeast-1.amazonaws.com",
    "https://{name}.s3-website-ap-northeast-1.amazonaws.com",
    "https://{name}.s3.us-east-1.amazonaws.com",
    "https://{name}.s3.us-east-2.amazonaws.com",
    "https://{name}.s3.us-west-1.amazonaws.com",
    "https://{name}.s3.us-west-2.amazonaws.com",
    "https://{name}.s3.eu-west-1.amazonaws.com",
    "https://{name}.s3.eu-west-2.amazonaws.com",
    "https://{name}.s3.eu-west-3.amazonaws.com",
    "https://{name}.s3.eu-central-1.amazonaws.com",
    "https://{name}.s3.eu-north-1.amazonaws.com",
    "https://{name}.s3.ap-south-1.amazonaws.com",
    "https://{name}.s3.ap-southeast-1.amazonaws.com",
    "https://{name}.s3.ap-southeast-2.amazonaws.com",
    "https://{name}.s3.ap-northeast-1.amazonaws.com",
    "https://{name}.s3.ap-northeast-2.amazonaws.com",
    "https://{name}.s3.sa-east-1.amazonaws.com",
    "https://{name}.s3.ca-central-1.amazonaws.com",
    "https://{name}-local.s3.amazonaws.com",
    "http://{name}.s3.amazonaws.com",
    "http://s3.amazonaws.com/{name}",
]

GCP_CHECKS: List[str] = [
    "https://storage.googleapis.com/{name}",
    "https://{name}.storage.googleapis.com",
    "https://www.googleapis.com/storage/v1/b/{name}/o?maxResults=20",
    "https://storage.cloud.google.com/{name}",
    "https://firebasestorage.googleapis.com/v0/b/{name}",
    "https://firebasestorage.googleapis.com/v0/b/{name}.appspot.com",
    "https://storage.googleapis.com/{name}.appspot.com",
]

AZURE_CHECKS: List[str] = [
    "https://{name}.blob.core.windows.net",
    "https://{name}.blob.core.windows.net?restype=container&comp=list",
    "https://{name}.azurewebsites.net",
    "https://{name}.file.core.windows.net",
    "https://{name}.queue.core.windows.net",
    "https://{name}.table.core.windows.net",
    "https://{name}.azureedge.net",
    "https://{name}.azurecr.io",
    "https://{name}.z13.web.core.windows.net",
    "https://{name}.z16.web.core.windows.net",
]
