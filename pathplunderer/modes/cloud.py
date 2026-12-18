"""Multi-cloud bucket enumeration mode — AWS S3, GCP Storage, and Azure Blob."""

from __future__ import annotations

import csv
import json
import re
import shutil
import signal
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from random import choice
from typing import Any, Dict, List, Optional

from ..config import load_cloud_mutations_default, load_wordlist, normalize_cli_path, resolve_wordlist_path
from ..constants import AWS_S3_CHECKS, AZURE_CHECKS, GCP_CHECKS, USER_AGENT_LIST
from ..core.http_client import create_session, require_requests
from ..core.validators import is_ip_address, validate_non_negative_int, validate_positive_int, validate_resolver
from ..exceptions import ConfigError
from ..output import Fore, Style, pretty_banner, tqdm
from ..version import VERSION

try:
    import dns.resolver

    HAS_DNSPY = True
except ImportError:
    dns = None  # type: ignore[assignment]
    HAS_DNSPY = False

try:
    from requests.utils import default_user_agent
except ImportError:
    def default_user_agent() -> str:  # type: ignore[misc]
        return f"PathPlunderer/{VERSION}"


class CloudScanner:
    """Multi-cloud storage enumerator (AWS S3, GCP Storage, Azure Blob & DNS)."""

    def __init__(
        self,
        keywords: Optional[List[str] | str] = None,
        keyfile: Optional[str] = None,
        mutations: Optional[str] = None,
        threads: int = 5,
        nameserver: Optional[str] = None,
        logfile: Optional[str] = None,
        log_format: str = "text",
        disable_aws: bool = False,
        disable_gcp: bool = False,
        disable_azure: bool = False,
        quickscan: bool = False,
        max_files: int = 5,
        show_files: bool = True,
        user_agent: Optional[str] = None,
        random_agent: bool = False,
        proxy_url: str = "",
        insecure: bool = False,
        timeout: int = 10,
        quiet: bool = False,
        no_progress: bool = False,
        no_error: bool = False,
        no_color: bool = False,
        debug: bool = False,
    ) -> None:
        self.keywords: List[str] = []
        if keywords:
            self.keywords.extend(keywords if isinstance(keywords, list) else [keywords])
        if keyfile:
            kf = Path(normalize_cli_path(keyfile) or keyfile)
            if not kf.exists():
                raise FileNotFoundError(f"Keyfile not found: {keyfile}")
            with kf.open(encoding="utf-8", errors="ignore") as f:
                self.keywords.extend(l.strip() for l in f if l.strip() and not l.strip().startswith("#"))
        self.keywords = [k.strip() for k in self.keywords if k and k.strip()]
        if not self.keywords:
            raise ValueError("At least one keyword required (-k or -kf)")

        self.threads = validate_positive_int("--threads", int(threads))
        self.timeout = validate_positive_int("--timeout", int(timeout))
        self.max_files = validate_non_negative_int("--max-files", int(max_files))
        self.nameserver = validate_resolver(nameserver)

        fmt = (log_format or "text").strip().lower()
        if fmt not in ("text", "json", "csv"):
            raise ConfigError(f"Invalid --format {log_format!r}; choose text | json | csv.")
        self.log_format = fmt

        if quickscan:
            self.mutations = [""]
        elif mutations:
            mf = resolve_wordlist_path(mutations)
            if mf.exists():
                self.mutations = load_wordlist(str(mf), allow_stdin=False, strip_comments=True)
            else:
                raise FileNotFoundError(f"Mutations file not found: {mutations}")
        else:
            self.mutations = load_cloud_mutations_default()

        if disable_aws and disable_gcp and disable_azure:
            raise ConfigError("At least one cloud provider must remain enabled.")

        self.disable_aws = disable_aws
        self.disable_gcp = disable_gcp
        self.disable_azure = disable_azure
        self.quickscan = quickscan
        self.logfile = logfile
        self.show_files = show_files
        self.random_agent = random_agent
        self.user_agent = choice(USER_AGENT_LIST) if random_agent else (user_agent or default_user_agent())
        self.proxy_url = proxy_url
        self.insecure = insecure
        self.quiet = quiet
        self.no_progress = no_progress
        self.no_error = no_error
        self.no_color = no_color
        self.debug = debug

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._tls = threading.local()
        self.results: List[Dict[str, Any]] = []
        self._log_lines: List[str] = []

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
        )

    def _get_thread_session(self) -> Any:
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = self._make_session()
            self._tls.session = sess
        return sess

    def _generate_names(self) -> List[str]:
        names = set()
        for kw in self.keywords:
            kw_norm = kw.strip().lower().replace(" ", "-")
            if not kw_norm:
                continue
            names.add(kw_norm)
            for mut in self.mutations:
                m = mut.strip().lower()
                if not m or m.startswith("#"):
                    continue
                names.add(f"{kw_norm}{m}")
                if not m.startswith("-") and not m.startswith("."):
                    names.add(f"{m}{kw_norm}")
        return sorted(names)

    def _check_endpoint(self, session: Any, url: str, platform: str, name: str) -> Optional[Dict[str, Any]]:
        try:
            resp = session.get(url, timeout=self.timeout, allow_redirects=True)
            sc = resp.status_code
            size = len(resp.content)
            status_label: Optional[str] = None
            files: List[str] = []

            if sc == 200:
                status_label = "OPEN"
                if self.show_files:
                    keys = re.findall(r"<Key>([^<]+)</Key>", resp.text)
                    if not keys:
                        try:
                            data = resp.json()
                            keys = [i.get("name", "") for i in data.get("items", [])]
                        except Exception:
                            pass
                    files = keys[: self.max_files]
            elif sc == 403:
                status_label = "PRIVATE"
            elif sc in (301, 302):
                redir = resp.headers.get("Location", "")
                status_label = f"REDIRECT→{redir[:60]}"
            elif sc in (404, 400):
                return None
            elif sc >= 500:
                status_label = f"ERROR-{sc}"
            else:
                return None

            if status_label:
                return {
                    "platform": platform,
                    "name": name,
                    "url": url,
                    "status": sc,
                    "label": status_label,
                    "files": files,
                    "size": size,
                }
        except Exception as exc:
            if self.debug and not self.no_error:
                red = "" if self.no_color else Fore.RED
                rst = "" if self.no_color else Fore.RESET
                tqdm.write(f"{red}  [CLOUD ERR] {url}: {exc}{rst}")
        return None

    def _check_azure_dns(self, name: str) -> Optional[Dict[str, Any]]:
        """Check Azure endpoints via DNS (honoring --nameserver when dnspython is available)."""
        suffixes = [
            ".blob.core.windows.net",
            ".azurewebsites.net",
            ".cloudapp.azure.com",
            ".azurecontainer.io",
            ".azurecr.io",
        ]
        for suffix in suffixes:
            fqdn = f"{name}{suffix}"
            try:
                if HAS_DNSPY and self.nameserver:
                    res = dns.resolver.Resolver()
                    host, _, port = self.nameserver.partition(":")
                    res.nameservers = [host if is_ip_address(host) else socket.gethostbyname(host)]
                    if port:
                        res.port = int(port)
                    res.timeout = min(self.timeout, 5)
                    res.lifetime = min(self.timeout, 5)
                    res.resolve(fqdn, "A")
                else:
                    socket.getaddrinfo(fqdn, None)
                return {
                    "platform": "Azure-DNS",
                    "name": name,
                    "url": f"https://{fqdn}",
                    "status": 0,
                    "label": f"DNS-EXISTS ({suffix.lstrip('.')})",
                    "files": [],
                    "size": 0,
                }
            except Exception:
                pass
        return None

    def _print_result(self, res: Dict[str, Any]) -> None:
        platform = res["platform"]
        label = res["label"]
        if self.no_color:
            pcol = lcol = grn = rst = rst_all = ""
        else:
            pcol = {
                "AWS-S3": Fore.YELLOW,
                "GCP": Fore.BLUE,
                "Azure": Fore.CYAN,
                "Azure-DNS": Fore.CYAN,
            }.get(platform, Fore.WHITE)
            if "OPEN" in label or "DNS" in label:
                lcol = Fore.GREEN + Style.BRIGHT
            elif "PRIVATE" in label:
                lcol = Fore.YELLOW
            elif "REDIRECT" in label:
                lcol = Fore.BLUE
            else:
                lcol = Fore.RED
            grn = Fore.GREEN
            rst = Fore.RESET
            rst_all = Style.RESET_ALL

        if "OPEN" in label or "DNS" in label:
            marker = "✔"
        elif "PRIVATE" in label:
            marker = "🔒"
        elif "REDIRECT" in label:
            marker = "→"
        else:
            marker = "✖"

        line = f"  {marker}  {pcol}{platform:<10}{rst_all}  {lcol}{label:<30}{rst_all}  {res['url']}"
        if res["files"]:
            line += f"\n    {grn}Files ({len(res['files'])}): {', '.join(res['files'][:self.max_files])}{rst_all}"
        tqdm.write(line)
        with self._lock:
            self.results.append(res)
            log_entry = f"[{platform}] [{label}] {res['url']}"
            if res["files"]:
                log_entry += f" Files: {','.join(res['files'])}"
            self._log_lines.append(log_entry)

    def run(self) -> List[Dict[str, Any]]:
        """Execute multi-cloud bucket enumeration."""
        require_requests()
        if not self.quiet:
            tqdm.write(pretty_banner(self.no_color))

        names = self._generate_names()
        enabled: List[str] = []
        if not self.disable_aws:
            enabled.append("AWS S3")
        if not self.disable_gcp:
            enabled.append("GCP Storage")
        if not self.disable_azure:
            enabled.append("Azure Blob")

        tw = shutil.get_terminal_size((100, 24)).columns
        cyn = "" if self.no_color else Fore.CYAN
        grn = "" if self.no_color else Fore.GREEN
        yel = "" if self.no_color else Fore.YELLOW
        red = "" if self.no_color else Fore.RED
        rst_all = "" if self.no_color else Style.RESET_ALL
        cyn_b = "" if self.no_color else (Fore.CYAN + Style.BRIGHT)
        div = cyn + ("═" * tw) + rst_all

        tqdm.write(div)
        tqdm.write(f"{cyn_b}" + "  CLOUD ENUMERATION".center(tw) + f"{rst_all}")
        tqdm.write(div)
        tqdm.write(f"{grn}  Keywords:  {', '.join(self.keywords)}{rst_all}")
        tqdm.write(f"{grn}  Mutations: {len(self.mutations)} variants loaded{rst_all}")
        tqdm.write(f"{cyn}  Names:     {len(names)} unique combinations generated{rst_all}")
        tqdm.write(f"{yel}  Platforms: {' | '.join(enabled)}{rst_all}")
        tqdm.write(f"{cyn}  Threads:   {self.threads}    Timeout: {self.timeout}s{rst_all}")
        tqdm.write(div)
        if not self.disable_aws:
            tqdm.write(f"{'' if self.no_color else (Fore.YELLOW + Style.BRIGHT)}\n  [ AMAZON S3 ]{rst_all}")
        if not self.disable_gcp:
            tqdm.write(f"{'' if self.no_color else (Fore.BLUE + Style.BRIGHT)}\n  [ GOOGLE CLOUD ]{rst_all}")
        if not self.disable_azure:
            tqdm.write(f"{'' if self.no_color else (Fore.CYAN + Style.BRIGHT)}\n  [ MICROSOFT AZURE ]{rst_all}")
        tqdm.write("")

        tasks: List[tuple[str, str, str]] = []
        for name in names:
            if not self.disable_aws:
                for tpl in AWS_S3_CHECKS:
                    tasks.append((tpl.format(name=name), "AWS-S3", name))
            if not self.disable_gcp:
                for tpl in GCP_CHECKS:
                    tasks.append((tpl.format(name=name), "GCP", name))
            if not self.disable_azure:
                for tpl in AZURE_CHECKS:
                    tasks.append((tpl.format(name=name), "Azure", name))
                tasks.append(("", "Azure-DNS", name))

        pbar = tqdm(total=len(tasks), desc="  cloud", leave=False) if not self.no_progress else None

        def _worker(task: tuple[str, str, str]) -> None:
            url, platform, name = task
            if self._stop.is_set():
                return
            if platform == "Azure-DNS":
                res = self._check_azure_dns(name)
            else:
                sess = self._get_thread_session()
                res = self._check_endpoint(sess, url, platform, name)
            if pbar:
                pbar.update(1)
            if res:
                self._print_result(res)

        try:
            with ThreadPoolExecutor(max_workers=self.threads) as ex:
                futs = [ex.submit(_worker, t) for t in tasks]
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
        tqdm.write(f"{cyn}\n  [CLOUD] Found: {len(self.results)} result(s){rst_all}")

        if self.logfile and self._log_lines:
            try:
                if self.log_format == "json":
                    with open(self.logfile, "a", encoding="utf-8") as f:
                        f.write(json.dumps(self.results, indent=2) + "\n")
                elif self.log_format == "csv":
                    write_header = not Path(self.logfile).exists() or Path(self.logfile).stat().st_size == 0
                    with open(self.logfile, "a", encoding="utf-8", newline="") as f:
                        writer = csv.writer(f)
                        if write_header:
                            writer.writerow(["platform", "label", "url", "files"])
                        for r in self.results:
                            writer.writerow([r["platform"], r["label"], r["url"], ",".join(r["files"])])
                else:
                    with open(self.logfile, "a", encoding="utf-8") as f:
                        f.write("\n".join(self._log_lines) + "\n")
                tqdm.write(f"{grn}  [CLOUD] Saved → {self.logfile}{rst_all}")
            except Exception as exc:
                if not self.no_error:
                    tqdm.write(f"{red}  [CLOUD] Save failed: {exc}{rst_all}")
        return self.results
