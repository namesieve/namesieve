"""Shared steps of the end-to-end tests."""

import os
import queue
import subprocess
import threading
import time
from pathlib import Path

import dns.flags
import dns.message
import dns.query
import dns.rcode
import pytest

from stubs.signed import SignedZone
from stubs.upstream import StubUpstream

DEFAULT_CONFIG = r"""
[groups.default]
[groups.adults]

[[clients]]
match = "192.0.2.10"
groups = ["adults"]

[[lists]]
path = "lists/hosts.txt"
groups = ["default"]

[[lists]]
path = "lists/abp.txt"
groups = ["default", "adults"]

[[rules]]
action = "allow"
regex = '(\.|^)ok\.example$'
groups = ["adults"]
"""

DEFAULT_LISTS = {
    "lists/hosts.txt": "0.0.0.0 tracker.example\n",
    "lists/abp.txt": "||example.com^\n",
}


class BaseTestCase:
    """Run the namesieve binary in a temporary directory."""

    dhcp = None

    @pytest.fixture(autouse=True)
    def _workdir(self, tmp_path: Path):
        self.workdir = tmp_path
        self.result = None
        self.upstream = None
        self.server = None
        self.reply = None
        yield
        self._stop()

    def given_file(self, name: str, text: str) -> None:
        """Write a file in the work directory."""
        path = self.workdir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def given_config(self, text: str = DEFAULT_CONFIG) -> None:
        """Write config.toml and the default lists that do not exist."""
        # Most scenarios use names in the test domain with a stub upstream.
        if not self.test_domain_local and "test_domain" not in text:
            if "[special_domains]" in text:
                text = text.replace(
                    "[special_domains]",
                    "[special_domains]\ntest_domain = false",
                )
            else:
                text += "\n[special_domains]\ntest_domain = false\n"
        for name, content in DEFAULT_LISTS.items():
            if not (self.workdir / name).exists():
                self.given_file(name, content)
        self.given_file("config.toml", text)

    def when_run(self, *args: str) -> None:
        """Run the binary."""
        self.result = subprocess.run(
            [os.environ["NAMESIEVE_BIN"], *args],
            cwd=self.workdir,
            capture_output=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )

    def then_exit_code(self, code: int) -> None:
        """Check the exit code."""
        assert self.result.returncode == code, self.result.stderr

    def then_output_is(self, text: str) -> None:
        """Check the full standard output."""
        assert self.result.stdout == text, self.result.stderr

    def then_output_has(self, text: str) -> None:
        """Check for a part of standard output."""
        assert text in self.result.stdout, self.result.stderr

    def then_error_has(self, text: str) -> None:
        """Check for a part of standard error."""
        assert text in self.result.stderr

    def given_upstream(
        self,
        records: dict[tuple[str, str], list[str]] | None = None,
        zone: SignedZone | None = None,
    ) -> None:
        """Start an upstream server."""
        self.upstream = StubUpstream(records or {}, zone)

    def given_dhcp(
        self,
        records: dict[tuple[str, str], list[str]] | None = None,
        *,
        tcp: bool = False,
    ) -> None:
        """Start a DHCP server that answers names."""
        self.dhcp = StubUpstream(records or {}, tcp=tcp)

    test_domain_local = False

    def when_serving(self, config: str, listeners: int = 1) -> None:
        """Start the server and wait until it listens."""
        self.given_config(config)
        self.server = subprocess.Popen(
            [os.environ["NAMESIEVE_BIN"], "serve", "config.toml"],
            cwd=self.workdir,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
        )
        log = self.query_log = queue.Queue()
        threading.Thread(
            target=lambda: [log.put(x) for x in self.server.stdout],
            daemon=True,
        ).start()
        self.server_log = []
        lines = self.server_lines = queue.Queue()
        threading.Thread(
            target=lambda: [lines.put(x) for x in self.server.stderr],
            daemon=True,
        ).start()
        self.ports, self.tls_ports = [], []
        while len(self.ports) < listeners:
            try:
                line = lines.get(timeout=10)
            except queue.Empty:
                pytest.fail(f"the server does not listen: {self.server_log}")
            self.server_log.append(line)
            if line.startswith("listening for TLS on "):
                self.tls_ports.append(int(line.rsplit(":", 1)[1]))
            if line.startswith("listening on "):
                self.ports.append(int(line.rsplit(":", 1)[1]))
        # then_server_logs also reads the lines from before the start.
        self.unread = list(self.server_log)

    def when_query(
        self,
        name: str,
        kind: str = "A",
        *,
        source: str = "127.0.0.1",
        server: str = "127.0.0.1",
        tcp: bool = False,
        payload: int | None = None,
        timeout: int = 20,
        do: bool = False,
        ad: bool = False,
        cd: bool = False,
        rd: bool = True,
    ) -> None:
        """Send a query to the server."""
        query = dns.message.make_query(
            name, kind, payload=payload, want_dnssec=do
        )
        query.flags |= dns.flags.AD if ad else 0
        query.flags |= dns.flags.CD if cd else 0
        query.flags &= ~(0 if rd else dns.flags.RD)
        send = dns.query.tcp if tcp else dns.query.udp
        self.reply = send(
            query,
            server,
            port=self.ports[0],
            timeout=timeout,
            source=source,
        )

    def then_code_is(self, code: str) -> None:
        """Check the response code."""
        assert dns.rcode.to_text(self.reply.rcode()) == code

    def then_answers_are(self, *values: str) -> None:
        """Check the data of the answer records."""
        found = [d.to_text() for rrset in self.reply.answer for d in rrset]
        assert sorted(found) == sorted(values)

    def then_upstream_count(self, name: str, kind: str, count: int) -> None:
        """Check how often the upstream got a query."""
        assert self.upstream.queries[(name, kind)] == count

    def then_server_logs(self, text: str, timeout: int = 5) -> None:
        """Wait for a line of the server that contains the text."""
        # Also stop if the server logs other lines again and again.
        end = time.monotonic() + 3 * timeout
        while time.monotonic() < end:
            try:
                line = (
                    self.unread.pop(0)
                    if self.unread
                    else self.server_lines.get(timeout=timeout)
                )
            except queue.Empty:
                pytest.fail(f"the server does not log: {text}")
            if text in line:
                return
        pytest.fail(f"the server does not log: {text}")

    @staticmethod
    def show_log(title: str, seen: list[str], lines: queue.Queue) -> None:
        """Print the server log. Pytest shows it only for a failed test."""
        rest = []
        while True:
            try:
                rest.append(lines.get(timeout=0.05))
            except queue.Empty:
                break
        print(f"--- {title}", *seen, *rest, sep="\n")

    def _stop(self) -> None:
        if self.server and self.server.poll() is None:
            self.server.terminate()
            try:
                self.server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.server.kill()
        if self.server and hasattr(self, "server_lines"):
            self.show_log("server log", self.server_log, self.server_lines)
        if self.upstream:
            self.upstream.stop()
        if self.dhcp:
            self.dhcp.stop()
