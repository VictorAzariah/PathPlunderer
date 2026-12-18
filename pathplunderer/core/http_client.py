"""HTTP session factory, bounded response reader, retry/Retry-After handling, and scheme detection."""

from __future__ import annotations

import logging
import socket
import ssl
import threading
import time
from random import choice
from typing import Any, Callable, Dict, Optional

from ..constants import (
    DEFAULT_MAX_RETRY_AFTER,
    DEFAULT_RESP_LIMIT,
    DEFAULT_RETRY,
    DEFAULT_TIMEOUT,
    USER_AGENT_LIST,
)
from ..exceptions import DependencyError
from ..output import Fore, tqdm
from ..version import VERSION
from .rate_limiter import AdaptiveRequestController, RateLimiter

try:
    import requests
    from requests.auth import HTTPBasicAuth
    from requests.utils import default_user_agent

    HAS_REQUESTS = True
except ImportError:
    requests = None  # type: ignore[assignment]
    HTTPBasicAuth = None  # type: ignore[assignment]

    def default_user_agent() -> str:  # type: ignore[misc]
        return f"PathPlunderer/{VERSION}"

    HAS_REQUESTS = False

try:
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass


def require_requests() -> None:
    """Raise a clear DependencyError when requests is missing."""
    if not HAS_REQUESTS:
        raise DependencyError(
            "Missing required dependency 'requests'. Install with: pip install -r requirements.txt"
        )


def detect_scheme(host: str, no_color: bool = False) -> str:
    """Probe HTTPS then HTTP on host when the user omits URL scheme."""
    host = host.rstrip("/")
    netloc = host.split("/")[0]
    hostname, _, port_str = netloc.partition(":")
    https_port = int(port_str) if port_str and port_str.isdigit() else 443
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, https_port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname):
                pass
        prefix = "" if no_color else Fore.GREEN
        suffix = "" if no_color else Fore.RESET
        tqdm.write(prefix + f"  [SCHEME] TLS handshake OK on {hostname}:{https_port} → https://" + suffix)
        return f"https://{host}"
    except Exception:
        pass

    http_port = int(port_str) if port_str and port_str.isdigit() else 80
    try:
        with socket.create_connection((hostname, http_port), timeout=5) as sock:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {hostname}\r\n\r\n".encode())
            banner = sock.recv(16)
        if banner.startswith(b"HTTP"):
            prefix = "" if no_color else Fore.YELLOW
            suffix = "" if no_color else Fore.RESET
            tqdm.write(prefix + f"  [SCHEME] HTTP on {hostname}:{http_port}, no TLS → http://" + suffix)
            return f"http://{host}"
    except Exception:
        pass

    prefix = "" if no_color else Fore.YELLOW
    suffix = "" if no_color else Fore.RESET
    tqdm.write(prefix + f"  [SCHEME] Could not probe {hostname} — defaulting to https://" + suffix)
    return f"https://{host}"


def parse_headers_string(headers_raw: str, no_canonicalize: bool = False) -> Dict[str, str]:
    """Parse comma-separated 'Header: Value' CLI string into dictionary."""
    parsed: Dict[str, str] = {}
    if not headers_raw:
        return parsed
    for item in [h.strip() for h in headers_raw.split(",") if ":" in h]:
        k, v = item.split(":", 1)
        key = k.strip() if no_canonicalize else k.strip().title()
        parsed[key] = v.strip()
    return parsed


def parse_cookies_string(cookies_raw: str) -> Dict[str, str]:
    """Parse comma-separated 'k=v' CLI string into dictionary."""
    parsed: Dict[str, str] = {}
    if not cookies_raw:
        return parsed
    for item in cookies_raw.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def create_session(
    *,
    insecure: bool = False,
    proxy_url: str = "",
    user_agent: Optional[str] = None,
    random_agent: bool = False,
    headers_raw: str = "",
    no_canonicalize_headers: bool = False,
    cookies_raw: str = "",
    client_cert: Optional[str] = None,
    client_key: Optional[str] = None,
    auth: Any = None,
    user: Optional[str] = None,
    password: Optional[str] = None,
    default_headers: Optional[Dict[str, str]] = None,
) -> Any:
    """Create an isolated requests.Session configured with TLS, proxy, auth, headers, and cookies."""
    require_requests()
    session = requests.Session()
    session.verify = not insecure
    if proxy_url:
        session.verify = False
        session.proxies = {"http": proxy_url, "https": proxy_url}
        logging.captureWarnings(True)

    ua = choice(USER_AGENT_LIST) if random_agent else (user_agent or default_user_agent())
    session.headers["User-Agent"] = ua

    if default_headers:
        session.headers.update(default_headers)

    for key, val in parse_headers_string(headers_raw, no_canonicalize_headers).items():
        session.headers[key] = val

    for key, val in parse_cookies_string(cookies_raw).items():
        session.cookies.set(key, val)

    if client_cert and client_key:
        session.cert = (client_cert, client_key)
    elif client_cert:
        session.cert = client_cert

    if auth is not None:
        session.auth = auth
    elif user and password and HTTPBasicAuth is not None:
        session.auth = HTTPBasicAuth(user, password)

    return session


def enforce_response_limit(resp: Any, size_limit: int) -> Any:
    """Ensure streamed responses do not exceed ``size_limit`` bytes in memory."""
    if resp is None or size_limit <= 0:
        return resp
    # If already materialized (e.g., mocked response or non-streamed), cap only if needed
    try:
        if getattr(resp, "_content_consumed", False):
            raw_bytes = getattr(resp, "_content", None)
            if isinstance(raw_bytes, (bytes, bytearray)) and len(raw_bytes) > size_limit:
                resp._content = bytes(raw_bytes[:size_limit])
            return resp
    except Exception:
        return resp

    chunks = []
    total = 0
    try:
        for chunk in resp.iter_content(chunk_size=16384):
            if not chunk:
                continue
            remaining = size_limit - total
            if remaining <= 0:
                break
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                total += remaining
                break
            chunks.append(chunk)
            total += len(chunk)
        resp._content = b"".join(chunks)
        resp._content_consumed = True
    except Exception:
        # Fallback cleanly if custom/mocked response lacks iter_content
        pass
    finally:
        try:
            resp.close()
        except Exception:
            pass
    return resp


class HttpClient:
    """Thread-safe HTTP request executor with retries, Retry-After backoff, and response size capping."""

    def __init__(
        self,
        *,
        session_factory: Callable[[], Any],
        timeout: int = DEFAULT_TIMEOUT,
        follow_redirect: bool = False,
        retry: bool = False,
        retry_attempts: int = DEFAULT_RETRY,
        delay: float = 0.0,
        rate_limiter: Optional[RateLimiter] = None,
        controller: Optional[AdaptiveRequestController] = None,
        dont_scan: Optional[list[str]] = None,
        query_params: str = "",
        response_size_limit: int = DEFAULT_RESP_LIMIT,
        verbose: int = 0,
        debug: bool = False,
        no_error: bool = False,
        no_color: bool = False,
        stop_event: Optional[threading.Event] = None,
        pause_event: Optional[threading.Event] = None,
        max_retry_after: float = DEFAULT_MAX_RETRY_AFTER,
    ) -> None:
        self.session_factory = session_factory
        self.timeout = timeout
        self.follow_redirect = follow_redirect
        self.retry = retry
        self.retry_attempts = max(1, int(retry_attempts))
        self.delay = max(0.0, float(delay))
        self.rate_limiter = rate_limiter or RateLimiter(0.0)
        self.controller = controller
        self.dont_scan = dont_scan or []
        self.query_params = query_params
        self.response_size_limit = response_size_limit
        self.verbose = verbose
        self.debug = debug
        self.no_error = no_error
        self.no_color = no_color
        self._stop = stop_event or threading.Event()
        self._pause = pause_event
        self.max_retry_after = max_retry_after
        self._tls = threading.local()

    def _is_aborted(self, cancel_event: Optional[threading.Event] = None) -> bool:
        return self._stop.is_set() or (cancel_event is not None and cancel_event.is_set())

    def _wait_if_paused(self, cancel_event: Optional[threading.Event] = None) -> bool:
        """Block while paused; return True if safe to proceed, False if stopped/cancelled."""
        while True:
            if self._is_aborted(cancel_event):
                return False
            if self._pause is not None and not self._pause.is_set():
                self._pause.wait(0.05)
                continue
            return True

    def _interruptible_sleep(self, seconds: float, cancel_event: Optional[threading.Event] = None) -> bool:
        """Sleep up to ``seconds`` in short slices while honoring pause and cancellation."""
        deadline = time.monotonic() + max(0.0, seconds)
        while True:
            if not self._wait_if_paused(cancel_event):
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return True
            time.sleep(min(remaining, 0.05))

    def get_session(self) -> Any:
        """Return a thread-local requests.Session instance."""
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = self.session_factory()
            self._tls.session = sess
        return sess

    def reset_sessions(self) -> None:
        """Clear thread-local session reference (used when auth or proxy changes)."""
        self._tls = threading.local()

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        data: Any = None,
        session: Any = None,
        allow_redirects: Optional[bool] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Any:
        """Execute HTTP request with rate limiting, Retry-After handling, and bounded reads."""
        require_requests()
        if any(skip in url for skip in self.dont_scan):
            return None
        if not self._wait_if_paused(cancel_event):
            return None

        target_url = url
        if self.query_params:
            sep = "&" if "?" in target_url else "?"
            target_url = target_url + sep + self.query_params

        sess = session if session is not None else self.get_session()
        redirects = self.follow_redirect if allow_redirects is None else allow_redirects
        base_attempts = self.retry_attempts if self.retry else 1
        # Allow bounded retries on 429/503 even if --retry wasn't explicitly set
        max_rate_retries = 2
        attempts = max(base_attempts, 1)
        rate_retries_used = 0
        attempt = 0

        while attempt < attempts:
            if not self._wait_if_paused(cancel_event):
                return None
            try:
                if self.rate_limiter.acquire(cancel_event=cancel_event) is False:
                    return None
                if self.delay > 0 and not self._interruptible_sleep(self.delay, cancel_event):
                    return None
                if not self._wait_if_paused(cancel_event):
                    return None

                use_stream = self.response_size_limit > 0
                try:
                    resp = sess.request(
                        method,
                        target_url,
                        headers=headers or {},
                        data=data,
                        timeout=self.timeout,
                        allow_redirects=redirects,
                        stream=use_stream,
                    )
                except TypeError:
                    # Handle mock session.request callables that do not accept stream=
                    resp = sess.request(
                        method,
                        target_url,
                        headers=headers or {},
                        data=data,
                        timeout=self.timeout,
                        allow_redirects=redirects,
                    )

                if not self._wait_if_paused(cancel_event):
                    if resp is not None and hasattr(resp, "close"):
                        try:
                            resp.close()
                        except Exception:
                            pass
                    return None

                if use_stream and resp is not None:
                    resp = enforce_response_limit(resp, self.response_size_limit)

                if self.controller is not None:
                    self.controller.record_success(resp.status_code)

                if resp.status_code in (429, 503) and rate_retries_used < max_rate_retries:
                    rate_retries_used += 1
                    retry_after = resp.headers.get("Retry-After") if hasattr(resp, "headers") else None
                    if self.controller is not None:
                        wait_s = self.controller.handle_retry_after(resp.status_code, retry_after)
                    else:
                        wait_s = 1.0
                    if self.debug and not self.no_error:
                        col = "" if self.no_color else Fore.YELLOW
                        rst = "" if self.no_color else Fore.RESET
                        tqdm.write(
                            f"{col}  [BACKOFF] HTTP {resp.status_code} on {target_url} — waiting {wait_s:.2f}s{rst}"
                        )
                    if wait_s > 0 and not self._interruptible_sleep(min(wait_s, self.max_retry_after), cancel_event):
                        return None
                    continue

                return resp

            except requests.exceptions.Timeout:
                if self._is_aborted(cancel_event):
                    return None
                if self.controller is not None:
                    self.controller.record_timeout()
                if attempt == attempts - 1 and (self.verbose >= 2 or self.debug) and not self.no_error:
                    col = "" if self.no_color else Fore.RED
                    rst = "" if self.no_color else Fore.RESET
                    tqdm.write(f"{col}  [TIMEOUT] {target_url}{rst}")
                attempt += 1
            except requests.exceptions.ConnectionError:
                if self._is_aborted(cancel_event):
                    return None
                if self.controller is not None:
                    self.controller.record_error()
                if attempt == attempts - 1 and (self.verbose >= 2 or self.debug) and not self.no_error:
                    col = "" if self.no_color else Fore.RED
                    rst = "" if self.no_color else Fore.RESET
                    tqdm.write(f"{col}  [CONN_ERR] {target_url}{rst}")
                attempt += 1
            except Exception as exc:
                if self._is_aborted(cancel_event):
                    return None
                if self.controller is not None:
                    self.controller.record_error()
                if self.debug and not self.no_error:
                    col = "" if self.no_color else Fore.RED
                    rst = "" if self.no_color else Fore.RESET
                    tqdm.write(f"{col}  [ERROR] {target_url}: {exc}{rst}")
                break

        return None
