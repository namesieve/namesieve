"""Shared steps of the server scenarios."""

import contextlib
import os
import re
import select
import signal
import socket
import subprocess
import time

import dns.flags
import dns.message
import dns.query
import dns.rdatatype

from base_test_case import BaseTestCase


class ServerBaseTestCase(BaseTestCase):
    """Shared steps of the server scenarios."""

    def reload(self, extra: str, log: str = "config reloaded") -> None:
        """Write a new config and send SIGHUP."""
        self.given_config(self.config(self.upstream.port, extra))
        self.server.send_signal(signal.SIGHUP)
        self.then_server_logs(log)

    def when_address_changes(self, after: float) -> None:
        """Give the name a new address and wait."""
        self.upstream.records[("www.example.test", "A")] = ["192.0.2.81"]
        time.sleep(after)

    def connect(self) -> socket.socket:
        """Open a TCP connection to the server."""
        return socket.create_connection(("127.0.0.1", self.ports[0]), 5)

    def udp(self, packet: bytes) -> bytes | None:
        """Send a packet and return the reply, if there is one."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(packet, ("127.0.0.1", self.ports[0]))
            try:
                return client.recv(4096)
            except TimeoutError:
                return None

    def when_networks_change(self, networks: str) -> None:
        """Replace the permitted networks and reload."""
        path = self.workdir / "config.toml"
        lines = path.read_text(encoding="utf-8").splitlines()
        text = "\n".join(
            f"allow_clients = {networks}" if x.startswith("allow_") else x
            for x in lines
        )
        path.write_text(text, encoding="utf-8")
        self.server.send_signal(signal.SIGHUP)
        self.then_server_logs("config reloaded")

    def when_waiting(self, client: socket.socket, name: str) -> None:
        """Send a query, and wait until the upstream has it."""
        wire = dns.message.make_query(name, "A").to_wire()
        client.sendall(len(wire).to_bytes(2, "big") + wire)
        end = time.monotonic() + 5
        while not self.upstream.queries[(name, "A")]:
            assert time.monotonic() < end
            time.sleep(0.01)

    def serve_with_pipe(self, stdout: int) -> tuple[int, int]:
        """Start the server and return the ends of its standard error."""
        read, write = os.pipe()
        self.server = subprocess.Popen(
            [os.environ["NAMESIEVE_BIN"], "serve", "config.toml"],
            cwd=self.workdir,
            stdout=stdout,
            stderr=write,
        )
        log = b""
        while not (found := re.search(rb"listening on .*:(\d+)\n", log)):
            ready, _, _ = select.select([read], [], [], 10)
            assert ready, f"the server does not listen: {log}"
            log += os.read(read, 4096)
        self.ports = [int(found[1])]
        return read, write

    @staticmethod
    def fill(pipe: int) -> None:
        """Write to a pipe until it is full."""
        os.set_blocking(pipe, False)
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(pipe, b"x")
        os.set_blocking(pipe, True)

    def ask(
        self, name: str, kind: str = "A", *, rd: bool = True, do: bool = False
    ) -> None:
        """Send a UDP query, with or without the RD flag."""
        query = dns.message.make_query(name, kind, want_dnssec=do)
        if not rd:
            query.flags &= ~dns.flags.RD
        self.reply = dns.query.udp(
            query, "127.0.0.1", port=self.ports[0], timeout=20
        )

    def then_soa_is_in_authority(self, ttl: int = 2) -> None:
        """Check for a SOA record with a short TTL in the authority."""
        found = [
            rrset
            for rrset in self.reply.authority
            if rrset.rdtype == dns.rdatatype.SOA
        ]
        assert found, self.reply
        assert found[0].ttl == ttl
        assert found[0][0].minimum == ttl

    def then_no_authority(self) -> None:
        """Check that the authority section is empty."""
        assert not self.reply.authority
