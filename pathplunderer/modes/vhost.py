"""Virtual host discovery mode via Host: header manipulation."""

from __future__ import annotations

import shutil
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from random import choice
from string import ascii_letters
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..config import load_wordlist
from ..constants import DEFAULT_TIMEOUT, USER_AGENT_LIST
from ..core.http_client import create_session, detect_scheme, require_requests
from ..core.response_analyzer import lister
from ..core.validators import (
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


class VhostScanner:
    """Brute-forces virtual hosts on a target HTTP endpoint using Host header variations."""

    def __init__(
        self,
        url: str,
        wordfile: str,
        threads: int = 10,
        delay: float = 0.0,
        wordlist_offset: int = 0,
        output: Optional[str] = None,
        append_domain: bool = False,
        domain: Optional[str] = None,
        exclude_length: Optional[list] = None,
        exclude_status: Optional[str] = None,
        force: bool = False,
        exclude_hostname_length: bool = False,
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
        self.threads = validate_positive_int("--threads", int(threads))
        self.timeout = validate_positive_int("--timeout", int(timeout))
        self.delay = validate_non_negative_float("--delay", float(delay))
        self.retry_attempts = validate_positive_int("--retry-attempts", int(retry_attempts))
        self.method = validate_http_method(method)

        if not url.startswith(("http://", "https://")):
            url = detect_scheme(url, no_color=no_color)
        self.url = url
        self.parsed = urlparse(url)

        self.wordlist = load_wordlist(
            wordfile,
            offset=wordlist_offset,
            pattern_file=pattern_file,
            allow_stdin=True,
            deduplicate=True,
        )

        self.output = output
        self.append_domain = append_domain
        self.domain = domain or self.parsed.hostname or ""
        self.exclude_length = [int(x) for x in exclude_length] if exclude_length else []
        self.exclude_status = lister(exclude_status) if exclude_status else []
        self.force = force
        self.excl_hostname_len = exclude_hostname_length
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

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._tls = threading.local()
        self.results: List[Dict[str, Any]] = []
        self._baseline_size: Optional[int] = None
        self._baseline_status: Optional[int] = None
        self._dyn_size_adj: Optional[int] = None

        try:
            signal.signal(signal.SIGINT, lambda s, f: self._stop.set())
        except (OSError, ValueError):
            pass

    def _make_session(self) -> Any:
        return create_session(
            insecure=self.insecure,
            proxy_url=self.proxy_url,
            user_agent=self.user_agent,
            random_agent=self.random_agent,
            headers_raw=self.headers_raw,
            no_canonicalize_headers=self.no_canon,
            cookies_raw=self.cookies,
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

    def _get_baseline(self, session: Any) -> bool:
        """Probe a random nonexistent vhost to determine baseline noise size."""
        cyn = "" if self.no_color else Fore.CYAN
        yel = "" if self.no_color else Fore.YELLOW
        rst = "" if self.no_color else Fore.RESET

        rand_host = f"{''.join(choice(ascii_letters) for _ in range(16))}.{self.domain}"
        try:
            resp = session.request(
                self.method,
                self.url,
                headers={"Host": rand_host},
                timeout=self.timeout,
                allow_redirects=self.follow_redirect,
            )
            self._baseline_size = len(resp.content)
            self._baseline_status = resp.status_code
            tqdm.write(
                f"{cyn}  [*] Baseline (random vhost → {resp.status_code}, {self._baseline_size}B){rst}"
            )
            if self.excl_hostname_len:
                self._dyn_size_adj = len(rand_host)
            return True
        except Exception as exc:
            if not self.no_error:
                tqdm.write(f"{yel}  [!] Baseline check failed: {exc}{rst}")
            return self.force

    def _try_vhost(self, word: str, pbar: Any) -> Optional[Dict[str, Any]]:
        if self._stop.is_set():
            return None
        if self.delay > 0:
            time.sleep(self.delay)
        host = f"{word}.{self.domain}" if (self.append_domain and self.domain) else word
        attempts = self.retry_attempts if self.retry else 1
        session = self._get_thread_session()

        for attempt in range(attempts):
            try:
                resp = session.request(
                    self.method,
                    self.url,
                    headers={"Host": host},
                    timeout=self.timeout,
                    allow_redirects=self.follow_redirect,
                )
                sc = resp.status_code
                size = len(resp.content)
                if pbar:
                    pbar.update(1)
                if self.exclude_status and sc in self.exclude_status:
                    return None
                if self._dyn_size_adj is not None and self._baseline_size is not None:
                    adjusted_baseline = self._baseline_size + (len(host) - self._dyn_size_adj)
                    if size == adjusted_baseline and sc == self._baseline_status:
                        return None
                elif self._baseline_size is not None and size == self._baseline_size and sc == self._baseline_status:
                    return None
                if self.exclude_length and size in self.exclude_length:
                    return None
                if sc not in (404, 400):
                    return {"host": host, "status": sc, "size": size}
                return None
            except Exception as exc:
                is_timeout = requests is not None and isinstance(exc, requests.exceptions.Timeout)
                if is_timeout and attempt < attempts - 1:
                    continue
                if self.debug and not self.no_error and attempt == attempts - 1:
                    red = "" if self.no_color else Fore.RED
                    rst = "" if self.no_color else Fore.RESET
                    tqdm.write(f"{red}  [VHOST ERR] {host}: {exc}{rst}")
                if pbar:
                    pbar.update(1)
                return None
        return None

    def run(self) -> List[Dict[str, Any]]:
        """Run virtual host enumeration."""
        require_requests()
        cyn = "" if self.no_color else Fore.CYAN
        grn = "" if self.no_color else Fore.GREEN
        rst = "" if self.no_color else Fore.RESET
        rst_all = "" if self.no_color else Style.RESET_ALL
        tw = shutil.get_terminal_size((100, 24)).columns

        if not self.quiet:
            tqdm.write(pretty_banner(self.no_color))
        tqdm.write(
            f"{cyn}\n  [VHOST] Target: {self.url}  |  Domain: {self.domain}  |  Words: {len(self.wordlist)}{rst}"
        )
        tqdm.write(cyn + "═" * tw + rst_all)

        session = self._make_session()
        if not self._get_baseline(session):
            return []

        output_lines: List[str] = []
        pbar = tqdm(total=len(self.wordlist), desc="  vhost", leave=False) if not self.no_progress else None

        def _worker(word: str) -> None:
            res = self._try_vhost(word, pbar)
            if res:
                line = (
                    f"  {grn}{res['host']}{rst} "
                    f"[{colorize_status(res['status'], no_color=self.no_color)}] [Size:{res['size']}]"
                )
                tqdm.write(line)
                with self._lock:
                    self.results.append(res)
                    output_lines.append(f"{res['host']}  [{res['status']}]  [Size:{res['size']}]")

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
        tqdm.write(f"{cyn}\n  [VHOST] Found: {len(self.results)} vhost(s){rst}")
        if self.output and output_lines:
            with open(self.output, "w", encoding="utf-8") as f:
                f.write("\n".join(output_lines) + "\n")
            tqdm.write(f"{grn}  [OUTPUT] Saved → {self.output}{rst}")
        return self.results
