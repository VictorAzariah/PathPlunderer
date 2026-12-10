"""DNS subdomain brute-force / enumeration mode."""

from __future__ import annotations

import shutil
import signal
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from random import choice
from string import ascii_letters
from typing import Any, Dict, List, Optional

from ..config import load_wordlist
from ..core.validators import (
    is_ip_address,
    validate_domain,
    validate_non_negative_float,
    validate_positive_int,
    validate_resolver,
)
from ..exceptions import ConfigError
from ..output import Fore, Style, tqdm, pretty_banner

try:
    import dns.exception
    import dns.resolver

    HAS_DNSPY = True
except ImportError:
    dns = None  # type: ignore[assignment]
    HAS_DNSPY = False


class SubdomainScanner:
    """Concurrent DNS subdomain enumerator with wildcard and CNAME detection."""

    def __init__(
        self,
        domain: str,
        wordfile: str,
        threads: int = 10,
        resolver: Optional[str] = None,
        protocol: str = "udp",
        check_cname: bool = False,
        wildcard: bool = False,
        no_fqdn: bool = False,
        delay: float = 0.0,
        wordlist_offset: int = 0,
        output: Optional[str] = None,
        quiet: bool = False,
        no_progress: bool = False,
        no_error: bool = False,
        no_color: bool = False,
        debug: bool = False,
        pattern_file: Optional[str] = None,
        timeout: float = 1.0,
        url_file: Optional[str] = None,
    ) -> None:
        self.domain = validate_domain(domain)
        self.threads = validate_positive_int("--threads", int(threads))
        self.delay = validate_non_negative_float("--delay", float(delay))
        self.timeout = validate_non_negative_float("--dns-timeout", float(timeout)) or 1.0
        self.resolver = validate_resolver(resolver)

        proto_clean = (protocol or "udp").strip().lower()
        if proto_clean not in ("udp", "tcp"):
            raise ConfigError(f"Invalid --protocol {protocol!r}; choose 'udp' or 'tcp'.")
        self.protocol = proto_clean

        self.wordlist = load_wordlist(
            wordfile,
            offset=wordlist_offset,
            pattern_file=pattern_file,
            allow_stdin=True,
            deduplicate=True,
        )

        self.check_cname = check_cname
        self.wildcard = wildcard
        self.no_fqdn = no_fqdn
        self.output = output
        self.quiet = quiet
        self.no_progress = no_progress
        self.no_error = no_error
        self.no_color = no_color
        self.debug = debug
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.results: List[Dict[str, Any]] = []

        try:
            signal.signal(signal.SIGINT, lambda s, f: self._stop.set())
        except (OSError, ValueError):
            pass

    def _resolve(self, subdomain: str) -> Optional[Dict[str, Any]]:
        sub_clean = subdomain.strip().strip(".")
        if not sub_clean:
            return None
        fqdn = f"{sub_clean}.{self.domain}"
        if not self.no_fqdn:
            fqdn = fqdn + "."
        query_name = fqdn.rstrip(".")
        result: Dict[str, Any] = {"subdomain": fqdn, "ips": [], "cname": None}

        use_tcp = self.protocol == "tcp"
        if HAS_DNSPY and (self.resolver or self.check_cname):
            try:
                res = dns.resolver.Resolver()
                if self.resolver:
                    if self.resolver.startswith("["):
                        host, _, rest = self.resolver[1:].partition("]")
                        port = rest.lstrip(":")
                    elif self.resolver.count(":") == 1:
                        host, _, port = self.resolver.partition(":")
                    else:
                        host, port = self.resolver, ""
                    res.nameservers = [host if is_ip_address(host) else socket.gethostbyname(host)]
                    if port:
                        res.port = int(port)
                res.timeout = self.timeout
                res.lifetime = max(self.timeout * 2, 1.0)
                try:
                    ans = res.resolve(query_name, "A", tcp=use_tcp)
                    result["ips"] = [r.address for r in ans]
                except Exception:
                    return None
                if self.check_cname:
                    try:
                        cans = res.resolve(query_name, "CNAME", tcp=use_tcp)
                        result["cname"] = str(cans[0].target)
                    except Exception:
                        pass
            except Exception as exc:
                if self.debug and not self.no_error:
                    red = "" if self.no_color else Fore.RED
                    rst = "" if self.no_color else Fore.RESET
                    tqdm.write(f"{red}  [DNS ERR] {fqdn}: {exc}{rst}")
                return None
        else:
            try:
                addrs = socket.getaddrinfo(query_name, None, socket.AF_INET)
                result["ips"] = sorted({a[4][0] for a in addrs})
            except (socket.gaierror, socket.herror):
                return None
            except Exception as exc:
                if self.debug and not self.no_error:
                    red = "" if self.no_color else Fore.RED
                    rst = "" if self.no_color else Fore.RESET
                    tqdm.write(f"{red}  [DNS ERR] {fqdn}: {exc}{rst}")
                return None
        return result if result["ips"] else None

    def _wildcard_check(self) -> bool:
        """Check whether the domain answers with wildcard DNS records."""
        rand = "".join(choice(ascii_letters) for _ in range(20))
        return self._resolve(rand) is not None

    def run(self) -> List[Dict[str, Any]]:
        """Execute concurrent subdomain enumeration."""
        cyn = "" if self.no_color else Fore.CYAN
        grn = "" if self.no_color else Fore.GREEN
        yel = "" if self.no_color else Fore.YELLOW
        blu = "" if self.no_color else Fore.BLUE
        rst = "" if self.no_color else Fore.RESET
        rst_all = "" if self.no_color else Style.RESET_ALL

        if not self.quiet:
            tqdm.write(pretty_banner(self.no_color))
        tqdm.write(
            f"{cyn}\n  [SUBDOMAIN] Target: {self.domain}  |  Words: {len(self.wordlist)}  |  Threads: {self.threads}{rst}"
        )
        tqdm.write(cyn + "═" * 70 + rst_all)

        if not self.wildcard:
            tqdm.write(f"{cyn}  [*] Checking for wildcard DNS...{rst}")
            if self._wildcard_check():
                tqdm.write(f"{yel}  [WARN] Wildcard DNS detected! Use --wildcard to force scan.{rst}")
                return []

        output_lines: List[str] = []
        pbar = tqdm(total=len(self.wordlist), desc="  subdomain", leave=False) if not self.no_progress else None

        def _worker(word: str) -> None:
            if self._stop.is_set():
                return
            if self.delay > 0:
                time.sleep(self.delay)
            res = self._resolve(word)
            if pbar:
                pbar.update(1)
            if res is None:
                return
            ips = ", ".join(res["ips"])
            cname = res.get("cname") or ""
            line = f"  {grn}{res['subdomain']}{rst}  [{cyn}{ips}{rst}]"
            if cname:
                line += f"  → CNAME: {blu}{cname}{rst}"
            tqdm.write(line)
            with self._lock:
                self.results.append(res)
                output_lines.append(f"{res['subdomain']}  [{ips}]" + (f"  CNAME:{cname}" if cname else ""))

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

        tw = shutil.get_terminal_size((100, 24)).columns
        tqdm.write(cyn + "═" * tw + rst_all)
        tqdm.write(f"{cyn}\n  [SUBDOMAIN] Found: {len(self.results)} subdomain(s){rst}")
        if self.output and output_lines:
            with open(self.output, "w", encoding="utf-8") as f:
                f.write("\n".join(output_lines) + "\n")
            tqdm.write(f"{grn}  [OUTPUT] Saved → {self.output}{rst}")
        return self.results
