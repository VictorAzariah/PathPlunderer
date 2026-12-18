"""URL / body / header / cookie fuzzer mode replacing the FUZZ keyword."""

from __future__ import annotations

import shutil
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from random import choice
from typing import Any, Dict, List, Optional

from ..config import load_wordlist
from ..constants import DEFAULT_TIMEOUT, USER_AGENT_LIST
from ..core.http_client import (
    create_session,
    detect_scheme,
    parse_cookies_string,
    parse_headers_string,
    require_requests,
)
from ..core.response_analyzer import lister
from ..core.url_utils import encode_fuzz_value
from ..core.validators import (
    validate_fuzz_target,
    validate_http_method,
    validate_non_negative_float,
    validate_positive_int,
    validate_tls_cert_pair,
    validate_url_or_host,
)
from ..output import Fore, Style, colorize_status, pretty_banner, tqdm
from ..version import VERSION

try:
    import requests
    from requests.utils import default_user_agent
except ImportError:
    requests = None  # type: ignore[assignment]

    def default_user_agent() -> str:  # type: ignore[misc]
        return f"PathPlunderer/{VERSION}"


class FuzzScanner:
    """Replaces FUZZ in URL path/query, POST body, headers, or cookies."""

    FUZZ_KEYWORD = "FUZZ"

    def __init__(
        self,
        url: str,
        wordfile: str,
        threads: int = 10,
        delay: float = 0.0,
        wordlist_offset: int = 0,
        output: Optional[str] = None,
        exclude_status: Optional[str] = None,
        exclude_length: Optional[list] = None,
        body: Optional[str] = None,
        cookies: str = "",
        headers: str = "",
        user: Optional[str] = None,
        password: Optional[str] = None,
        follow_redirect: bool = False,
        method: str = "GET",
        user_agent: Optional[str] = None,
        random_agent: bool = False,
        proxy_url: str = "",
        insecure: bool = False,
        timeout: int = DEFAULT_TIMEOUT,
        retry: bool = False,
        retry_attempts: int = 3,
        client_cert: Optional[str] = None,
        client_key: Optional[str] = None,
        quiet: bool = False,
        no_progress: bool = False,
        no_error: bool = False,
        no_color: bool = False,
        debug: bool = False,
        pattern_file: Optional[str] = None,
        no_canonicalize_headers: bool = False,
    ) -> None:
        validate_url_or_host(url)
        validate_tls_cert_pair(client_cert, client_key)
        validate_fuzz_target(url, body, headers, cookies)

        self.threads = validate_positive_int("--threads", int(threads))
        self.timeout = validate_positive_int("--timeout", int(timeout))
        self.delay = validate_non_negative_float("--delay", float(delay))
        self.retry_attempts = validate_positive_int("--retry-attempts", int(retry_attempts))
        self.method = validate_http_method(method)

        if not url.startswith(("http://", "https://")):
            url = detect_scheme(url, no_color=no_color)
        self.url_template = url

        self.wordlist = load_wordlist(
            wordfile,
            offset=wordlist_offset,
            pattern_file=pattern_file,
            allow_stdin=True,
        )

        self.output = output
        self.exclude_status = lister(exclude_status) if exclude_status else [404]
        self.exclude_length = [int(x) for x in exclude_length] if exclude_length else []
        self.body = body
        self.cookies = cookies
        self.headers_raw = headers
        self.user = user
        self.password = password
        self.follow_redirect = follow_redirect
        self.random_agent = random_agent
        self.user_agent = choice(USER_AGENT_LIST) if random_agent else (user_agent or default_user_agent())
        self.proxy_url = proxy_url
        self.insecure = insecure
        self.retry = retry
        self.client_cert = client_cert
        self.client_key = client_key
        self.quiet = quiet
        self.no_progress = no_progress
        self.no_error = no_error
        self.no_color = no_color
        self.debug = debug
        self.no_canon = no_canonicalize_headers

        self._base_headers = parse_headers_string(headers, no_canonicalize_headers)
        self._base_cookies = parse_cookies_string(cookies)

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._tls = threading.local()
        self.results: List[Dict[str, Any]] = []

        try:
            signal.signal(signal.SIGINT, lambda s, f: self._stop.set())
        except (OSError, ValueError):
            pass

    def _make_session(self) -> Any:
        # Don't pre-bake FUZZ headers/cookies into session if they contain FUZZ
        static_headers = ",".join(
            f"{k}:{v}" for k, v in self._base_headers.items() if self.FUZZ_KEYWORD not in k and self.FUZZ_KEYWORD not in v
        )
        static_cookies = ",".join(
            f"{k}={v}" for k, v in self._base_cookies.items() if self.FUZZ_KEYWORD not in k and self.FUZZ_KEYWORD not in v
        )
        return create_session(
            insecure=self.insecure,
            proxy_url=self.proxy_url,
            user_agent=self.user_agent,
            random_agent=self.random_agent,
            headers_raw=static_headers,
            no_canonicalize_headers=True,
            cookies_raw=static_cookies,
            client_cert=self.client_cert,
            client_key=self.client_key,
            user=self.user,
            password=self.password,
        )

    def _get_thread_session(self) -> Any:
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = self._make_session()
            self._tls.session = sess
        return sess

    def _render_url(self, word: str) -> str:
        if self.FUZZ_KEYWORD not in self.url_template:
            return self.url_template
        if "?" in self.url_template:
            path_part, query_part = self.url_template.split("?", 1)
            path_part = path_part.replace(self.FUZZ_KEYWORD, encode_fuzz_value(word, in_query=False))
            query_part = query_part.replace(self.FUZZ_KEYWORD, encode_fuzz_value(word, in_query=True))
            return f"{path_part}?{query_part}"
        return self.url_template.replace(self.FUZZ_KEYWORD, encode_fuzz_value(word, in_query=False))

    def _render_headers_and_cookies(self, word: str) -> Dict[str, str]:
        extra: Dict[str, str] = {}
        for k, v in self._base_headers.items():
            if self.FUZZ_KEYWORD in k or self.FUZZ_KEYWORD in v:
                extra[k.replace(self.FUZZ_KEYWORD, word)] = v.replace(self.FUZZ_KEYWORD, word)
        fuzz_cookie_pairs = [
            f"{k.replace(self.FUZZ_KEYWORD, word)}={v.replace(self.FUZZ_KEYWORD, word)}"
            for k, v in self._base_cookies.items()
            if self.FUZZ_KEYWORD in k or self.FUZZ_KEYWORD in v
        ]
        if fuzz_cookie_pairs:
            static_cookie_pairs = [
                f"{k}={v}"
                for k, v in self._base_cookies.items()
                if self.FUZZ_KEYWORD not in k and self.FUZZ_KEYWORD not in v
            ]
            extra["Cookie"] = "; ".join(static_cookie_pairs + fuzz_cookie_pairs)
        return extra

    def _fuzz(self, word: str, pbar: Any) -> Optional[Dict[str, Any]]:
        if self._stop.is_set():
            return None
        if self.delay > 0:
            time.sleep(self.delay)

        url = self._render_url(word)
        body = self.body.replace(self.FUZZ_KEYWORD, word) if self.body else None
        extra_headers = self._render_headers_and_cookies(word)
        attempts = self.retry_attempts if self.retry else 1
        session = self._get_thread_session()

        for attempt in range(attempts):
            try:
                resp = session.request(
                    self.method,
                    url,
                    data=body,
                    headers=extra_headers or None,
                    timeout=self.timeout,
                    allow_redirects=self.follow_redirect,
                )
                sc = resp.status_code
                size = len(resp.content)
                if pbar:
                    pbar.update(1)
                if self.exclude_status and sc in self.exclude_status:
                    return None
                if self.exclude_length and size in self.exclude_length:
                    return None
                return {
                    "word": word,
                    "url": url,
                    "status": sc,
                    "size": size,
                    "words": len(resp.text.split()),
                    "lines": len(resp.text.splitlines()),
                }
            except Exception as exc:
                is_timeout = requests is not None and isinstance(exc, requests.exceptions.Timeout)
                if is_timeout and attempt < attempts - 1:
                    continue
                if self.debug and not self.no_error and attempt == attempts - 1:
                    red = "" if self.no_color else Fore.RED
                    rst = "" if self.no_color else Fore.RESET
                    tqdm.write(f"{red}  [FUZZ ERR] {url}: {exc}{rst}")
                if pbar:
                    pbar.update(1)
                return None
        return None

    def run(self) -> List[Dict[str, Any]]:
        """Execute fuzzing pass against target template."""
        require_requests()
        cyn = "" if self.no_color else Fore.CYAN
        yel = "" if self.no_color else Fore.YELLOW
        grn = "" if self.no_color else Fore.GREEN
        rst = "" if self.no_color else Fore.RESET
        rst_all = "" if self.no_color else Style.RESET_ALL
        tw = shutil.get_terminal_size((100, 24)).columns

        if not self.quiet:
            tqdm.write(pretty_banner(self.no_color))
        tqdm.write(
            f"{cyn}\n  [FUZZ] Template: {self.url_template}  |  Words: {len(self.wordlist)}{rst}"
        )
        tqdm.write(cyn + "═" * tw + rst_all)

        output_lines: List[str] = []
        pbar = tqdm(total=len(self.wordlist), desc="  fuzz", leave=False) if not self.no_progress else None

        def _worker(word: str) -> None:
            res = self._fuzz(word, pbar)
            if res:
                line = (
                    f"  {yel}[{res['word']}]{rst}"
                    f"  [{colorize_status(res['status'], no_color=self.no_color)}]"
                    f"  [Size:{res['size']}]"
                    f"  [W:{res['words']}]"
                    f"  [L:{res['lines']}]"
                    f"  {res['url']}"
                )
                tqdm.write(line)
                with self._lock:
                    self.results.append(res)
                    output_lines.append(
                        f"[{res['word']}]  [{res['status']}]  [{res['size']}B]  {res['url']}"
                    )

        try:
            with ThreadPoolExecutor(max_workers=self.threads) as ex:
                futs = [ex.submit(_worker, w) for w in self.wordlist]
                for fut in as_completed(futs):
                    if self._stop.is_set():
                        for ff in futs:
                            ff.cancel()
                        break
                    try:
                        fut.result()
                    except Exception:
                        pass
        finally:
            if pbar:
                pbar.close()

        tqdm.write(cyn + "═" * tw + rst_all)
        tqdm.write(f"{cyn}\n  [FUZZ] Found: {len(self.results)} result(s){rst}")
        if self.output and output_lines:
            with open(self.output, "w", encoding="utf-8") as f:
                f.write("\n".join(output_lines) + "\n")
            tqdm.write(f"{grn}  [OUTPUT] Saved → {self.output}{rst}")
        return self.results
