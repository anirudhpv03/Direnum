#!/usr/bin/env python3
"""
DirEnum - Professional Directory & File Enumeration Tool
Author: Security Researcher
Version: 1.0.6
"""

import argparse
import json
import logging
import queue
import random
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Set
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table
from rich import box

# ============================================================
# Constants
# ============================================================

DEFAULT_THREADS = 50
DEFAULT_TIMEOUT = 10
DEFAULT_DELAY = 0
DEFAULT_STATUS = [200, 302]
DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (DirEnum/1.0)"
VERSION = "1.0.6"

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/120.0",
]

# ============================================================
# Data Classes
# ============================================================

@dataclass
class ScanResult:
    path: str
    full_url: str
    status_code: int
    content_length: int
    content_type: str
    server: str
    redirect_location: Optional[str]
    response_time: float
    title: str
    is_directory: bool = False
    is_false_positive: bool = False

@dataclass
class Statistics:
    total_requests: int = 0
    found_count: int = 0
    start_time: datetime = field(default_factory=datetime.now)
    speed: float = 0.0
    completed: int = 0
    total_paths: int = 0

# ============================================================
# Utility Functions
# ============================================================

def normalize_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    if not url.endswith("/"):
        url += "/"
    return url

def parse_status_codes(status_str: str) -> List[int]:
    codes = []
    for part in status_str.split(","):
        part = part.strip()
        if part:
            try:
                codes.append(int(part))
            except ValueError:
                pass
    return codes

# ============================================================
# Main Scanner
# ============================================================

class DirEnumScanner:

    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.base_url = normalize_url(args.url)
        self.wordlist_path = args.wordlist
        self.threads = args.threads
        self.extensions = [ext.strip() for ext in args.extensions.split(",")] if args.extensions else []
        self.recursive = args.recursive
        self.recursion_depth = getattr(args, "recursion_depth", 3)
        self.timeout = args.timeout
        self.delay = args.delay
        self.follow_redirects = args.follow_redirects
        self.proxy = args.proxy
        self.user_agent = args.user_agent
        self.random_agent = args.random_agent
        self.cookies = args.cookies
        self.status_codes = parse_status_codes(args.status) if args.status else DEFAULT_STATUS
        self.exclude_status = parse_status_codes(args.exclude_status) if args.exclude_status else []
        self.output_file = args.output
        self.output_json = args.json
        self.silent = args.silent
        self.verbose = args.verbose

        self.session = None
        self.path_queue = queue.Queue()
        self.results: List[ScanResult] = []
        self.processed_paths: Set[str] = set()
        self.stats = Statistics()
        self.lock = threading.Lock()
        self.running = True
        self.console = Console() if not self.silent else None
        self.total_paths = 0

        # Wildcard detection fingerprint
        self.wildcard_fingerprint = None

        self._init_session()
        self._detect_wildcard()

    def _init_session(self):
        self.session = requests.Session()
        adapter = HTTPAdapter(pool_connections=50, pool_maxsize=self.threads + 10, max_retries=3)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        if self.user_agent:
            self.session.headers.update({"User-Agent": self.user_agent})
        elif self.random_agent:
            try:
                from fake_useragent import UserAgent
                self.session.headers.update({"User-Agent": UserAgent().random})
            except ImportError:
                self.session.headers.update({"User-Agent": random.choice(USER_AGENTS)})
        else:
            self.session.headers.update({"User-Agent": DEFAULT_USER_AGENT})

        if self.args.header:
            for h in self.args.header:
                if ":" in h:
                    k, v = h.split(":", 1)
                    self.session.headers.update({k.strip(): v.strip()})

        if self.cookies:
            self.session.cookies.update(self.cookies)

        if self.proxy:
            self.session.proxies.update({"http": self.proxy, "https": self.proxy})

        self.session.verify = not getattr(self.args, "insecure", False)

    def _detect_wildcard(self):
        """Send request to a random path and store fingerprint for false‑positive filtering."""
        random_path = f"/__random_404_check_{random.randint(100000, 999999)}"
        try:
            resp = self.session.get(urljoin(self.base_url, random_path), timeout=self.timeout,
                                    allow_redirects=self.follow_redirects)
            self.wildcard_fingerprint = {
                "status": resp.status_code,
                "length": len(resp.content),
                "title": self._extract_title(resp.text) if "text/html" in resp.headers.get("Content-Type", "") else ""
            }
            if self.verbose:
                logging.debug(f"Wildcard fingerprint: {self.wildcard_fingerprint}")
        except Exception as e:
            if self.verbose:
                logging.debug(f"Wildcard detection failed: {e}")
            self.wildcard_fingerprint = None

    def _extract_title(self, html: str) -> str:
        match = re.search(r"<title>([^<]*)</title>", html, re.IGNORECASE)
        return match.group(1).strip() if match else ""

    def _load_wordlist(self):
        try:
            with open(self.wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    word = line.strip()
                    # Skip empty lines and comment lines (starting with #)
                    if not word or word.startswith("#"):
                        continue
                    yield word
        except FileNotFoundError:
            if not self.silent:
                self.console.print(f"[red]Wordlist file not found: {self.wordlist_path}[/red]")
            sys.exit(1)
        except Exception as e:
            if not self.silent:
                self.console.print(f"[red]Error reading wordlist: {e}[/red]")
            sys.exit(1)

    def _process_path(self, path: str) -> Optional[ScanResult]:
        url = urljoin(self.base_url, path)
        try:
            start = time.time()
            if self.delay:
                time.sleep(self.delay)
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=self.follow_redirects)
            elapsed = time.time() - start

            is_dir = path.endswith("/") or (resp.status_code == 200 and "text/html" in resp.headers.get("Content-Type", ""))

            title = self._extract_title(resp.text) if "text/html" in resp.headers.get("Content-Type", "") else ""

            result = ScanResult(
                path=path,
                full_url=url,
                status_code=resp.status_code,
                content_length=len(resp.content),
                content_type=resp.headers.get("Content-Type", ""),
                server=resp.headers.get("Server", ""),
                redirect_location=resp.headers.get("Location"),
                response_time=elapsed,
                title=title,
                is_directory=is_dir,
                is_false_positive=False,
            )

            # Check against wildcard fingerprint
            if self.wildcard_fingerprint:
                if (result.status_code == self.wildcard_fingerprint["status"] and
                    result.content_length == self.wildcard_fingerprint["length"] and
                    result.title == self.wildcard_fingerprint["title"]):
                    result.is_false_positive = True

            return result
        except Exception as e:
            if self.verbose:
                logging.debug(f"Request error for {path}: {e}")
            return None

    def _worker(self):
        while self.running:
            try:
                path = self.path_queue.get(timeout=1)
            except queue.Empty:
                continue
            try:
                result = self._process_path(path)
                with self.lock:
                    self.stats.total_requests += 1
                    self.stats.completed += 1
                    if result and not result.is_false_positive:
                        # Apply status filtering
                        if self.status_codes and result.status_code not in self.status_codes:
                            continue
                        if self.exclude_status and result.status_code in self.exclude_status:
                            continue
                        self.results.append(result)
                        self.stats.found_count += 1
                        if result.is_directory and self.recursive:
                            pass  # placeholder for recursion
            finally:
                self.path_queue.task_done()

    def _start_workers(self):
        self.workers = []
        for _ in range(self.threads):
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()
            self.workers.append(t)

    def _stop_workers(self):
        self.running = False
        for t in self.workers:
            t.join(timeout=2)

    def _display_progress(self):
        if self.silent:
            return
        try:
            progress = Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                TimeRemainingColumn(),
            )
            task = progress.add_task(
                f"[cyan]Scanning 0/{self.total_paths}",
                total=self.total_paths,
            )

            with Live(console=self.console, refresh_per_second=4) as live:
                while self.path_queue.unfinished_tasks > 0:
                    progress.update(
                        task,
                        completed=self.stats.completed,
                        description=f"[cyan]Scanning {self.stats.completed}/{self.total_paths}",
                    )

                    stats_text = (
                        f"Target: [yellow]{self.base_url}[/yellow]\n"
                        f"Wordlist: [yellow]{self.wordlist_path}[/yellow]\n"
                        f"Threads: [yellow]{self.threads}[/yellow]\n"
                        f"Extensions: [yellow]{', '.join(self.extensions) if self.extensions else 'None'}[/yellow]\n\n"
                        f"Requests: [bold]{self.stats.total_requests}[/bold] | "
                        f"Found: [bold green]{self.stats.found_count}[/bold green] | "
                        f"Speed: [bold]{self.stats.speed:.1f}[/bold] req/s"
                    )
                    stats_panel = Panel(stats_text, title="Live Statistics", border_style="green")

                    results_table = Table(title="Discovered Results", box=box.ROUNDED)
                    results_table.add_column("Status", style="bold")
                    results_table.add_column("Path", style="cyan")
                    results_table.add_column("Size", style="white")
                    results_table.add_column("Time", style="white")
                    results_table.add_column("Title", style="magenta")

                    with self.lock:
                        latest = self.results[-20:] if len(self.results) > 20 else self.results[:]

                    for r in latest:
                        status_color = "green" if r.status_code == 200 else "yellow" if r.status_code < 400 else "red"
                        status_str = f"[{status_color}]{r.status_code}[/]"
                        display_path = r.path if r.path.startswith("/") else "/" + r.path
                        size_str = f"{r.content_length} bytes" if r.content_length < 1024 else f"{r.content_length/1024:.1f}KB"
                        if r.content_length == 0:
                            size_str = "-"
                        time_str = f"{r.response_time:.2f}s"
                        title_str = r.title[:30] + "..." if len(r.title) > 30 else r.title
                        results_table.add_row(status_str, display_path, size_str, time_str, title_str)

                    content = Group(
                        Panel(f"[bold cyan]DirEnum v{VERSION}[/bold cyan] - Fast Directory Enumeration", border_style="cyan", box=box.HEAVY),
                        stats_panel,
                        progress,
                        results_table,
                    )
                    live.update(content)

                    elapsed = (datetime.now() - self.stats.start_time).total_seconds()
                    if elapsed > 0 and self.stats.total_requests > 0:
                        self.stats.speed = self.stats.total_requests / elapsed

                    time.sleep(0.25)

                progress.update(task, completed=self.total_paths, visible=False)
                self.running = False

                # Final refresh
                content = Group(
                    Panel(f"[bold cyan]DirEnum v{VERSION}[/bold cyan] - Fast Directory Enumeration", border_style="cyan", box=box.HEAVY),
                    stats_panel,
                    progress,
                    results_table,
                )
                live.update(content)

        except KeyboardInterrupt:
            self.running = False
            time.sleep(0.5)
            raise

    def run(self):
        paths = []
        for word in self._load_wordlist():
            paths.append(word)
            if self.extensions:
                for ext in self.extensions:
                    paths.append(f"{word}.{ext}")
        self.total_paths = len(paths)
        for p in paths:
            self.path_queue.put(p)
        self.stats.total_paths = self.total_paths

        self._start_workers()

        if not self.silent:
            try:
                self._display_progress()
            except KeyboardInterrupt:
                self._stop_workers()
                self.console.print("\n[yellow]Scan interrupted by user.[/yellow]")
                sys.exit(0)
        else:
            self.path_queue.join()
            self.running = False
            self._stop_workers()

        self._stop_workers()
        self._output_results()
        if not self.silent:
            self._print_summary()

    def _output_results(self):
        if not self.output_file and not self.output_json:
            return

        if self.output_file:
            with open(self.output_file, "w", encoding="utf-8") as f:
                f.write(f"DirEnum Results for {self.base_url}\n")
                f.write(f"Generated: {datetime.now()}\n")
                f.write("=" * 60 + "\n")
                f.write(f"{'Status':<10} {'Path':<50} {'Size':<12} {'Time':<10}\n")
                f.write("-" * 80 + "\n")
                for r in self.results:
                    display_path = r.path if r.path.startswith("/") else "/" + r.path
                    f.write(f"{r.status_code:<10} {display_path:<50} {r.content_length:<12} {r.response_time:.2f}s\n")
            if not self.silent:
                self.console.print(f"[green]Results written to {self.output_file}[/green]")

        if self.output_json:
            data = [
                {
                    "path": r.path,
                    "url": r.full_url,
                    "status": r.status_code,
                    "length": r.content_length,
                    "content_type": r.content_type,
                    "server": r.server,
                    "redirect": r.redirect_location,
                    "time": r.response_time,
                    "title": r.title,
                }
                for r in self.results
            ]
            json_file = self.output_file or f"{self.base_url.replace('://','_')}_results.json"
            with open(json_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            if not self.silent:
                self.console.print(f"[green]JSON results written to {json_file}[/green]")

    def _print_summary(self):
        elapsed = (datetime.now() - self.stats.start_time).total_seconds()
        table = Table(title="Scan Summary", box=box.HEAVY)
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")
        table.add_row("Target", self.base_url)
        table.add_row("Total Requests", str(self.stats.total_requests))
        table.add_row("Found", str(self.stats.found_count))
        table.add_row("Time", f"{elapsed:.2f}s")
        if elapsed > 0:
            table.add_row("Average Speed", f"{self.stats.total_requests / elapsed:.1f} req/s")
        table.add_row("Threads", str(self.threads))
        table.add_row("Wordlist", self.wordlist_path)
        if self.extensions:
            table.add_row("Extensions", ", ".join(self.extensions))
        if self.output_file:
            table.add_row("Output File", self.output_file)
        self.console.print(table)

# ============================================================
# Argument Parser
# ============================================================

def parse_arguments():
    parser = argparse.ArgumentParser(description="DirEnum - Directory & File Enumeration")
    parser.add_argument("-u", "--url", required=True, help="Target URL")
    parser.add_argument("-w", "--wordlist", required=True, help="Path to wordlist")
    parser.add_argument("-t", "--threads", type=int, default=DEFAULT_THREADS, help=f"Threads (default: {DEFAULT_THREADS})")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"Timeout (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY, help=f"Delay (default: {DEFAULT_DELAY})")
    parser.add_argument("-x", "--extensions", help="Comma-separated extensions")
    parser.add_argument("-r", "--recursive", action="store_true", help="Enable recursive scanning")
    parser.add_argument("--recursion-depth", type=int, default=3, help="Recursion depth (default: 3)")
    parser.add_argument("-H", "--header", action="append", help="Custom header")
    parser.add_argument("--follow-redirects", action="store_true", help="Follow redirects")
    parser.add_argument("--proxy", help="Proxy URL")
    parser.add_argument("--user-agent", help="Custom User-Agent")
    parser.add_argument("--random-agent", action="store_true", help="Random User-Agent")
    parser.add_argument("--cookies", help="Cookies string")
    parser.add_argument("--insecure", action="store_true", help="Disable SSL verification")
    parser.add_argument("--status", default="200,302", help="Status codes to show (default: 200,302)")
    parser.add_argument("--exclude-status", help="Status codes to exclude")
    parser.add_argument("-o", "--output", help="Output TXT file")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--silent", action="store_true", help="Silent mode")
    parser.add_argument("--verbose", action="store_true", help="Verbose logging")
    parser.add_argument("--version", action="version", version=f"DirEnum {VERSION}")
    return parser.parse_args()

# ============================================================
# Entry Point
# ============================================================

def main():
    args = parse_arguments()
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    scanner = DirEnumScanner(args)
    scanner.run()

if __name__ == "__main__":
    main()