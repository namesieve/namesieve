"""Shared steps of the scenarios with two instances."""

import time
import urllib.request
from pathlib import Path

import pytest

from operations.operations_base_test_case import (
    OperationsBaseTestCase,
    free_ports,
    make_certificate,
)


class Instance(OperationsBaseTestCase):
    """One of the two servers, with its own directory."""

    # pytest must not collect this class.
    __test__ = False

    def __init__(self, directory: Path, name: str, other: str) -> None:
        """Make the directory of the server."""
        directory.mkdir()
        self.workdir = directory
        self.name, self.other = name, other
        self.result = self.upstream = self.server = self.reply = None
        self.metrics = free_ports(1)[0]
        self.interval = 1

    def serve(self, listen: int, address: int, extra: str = "") -> None:
        """Start the server with the other one as its peer."""
        self.when_serving(f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:9"]

[metrics]
listen = "127.0.0.1:{self.metrics}"

[peer]
listen = "127.0.0.1:{listen}"
address = "127.0.0.1:{address}"
certificate = "{self.name}.pem"
key = "{self.name}.key"
peer_certificate = "{self.other}.pem"
interval_seconds = {self.interval}

[groups.default]
[groups.kids]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]
{extra}
""")

    def switch(self, group: str, on: bool) -> None:
        """Change lights out of one group."""
        flag = "--enable" if on else "--disable"
        self.when_lights_out(flag, group)
        self.then_exit_code(0)

    def then_status_becomes(self, *lines: str) -> None:
        """Wait until the switches have this state."""
        end = time.monotonic() + 10
        while time.monotonic() < end:
            self.when_lights_out()
            if self.result.stdout.splitlines() == list(lines):
                return
            time.sleep(0.2)
        pytest.fail(f"not {lines}: {self.result.stdout}")

    def then_metric_becomes(self, line: str) -> None:
        """Wait until the metrics page has this line."""
        url = f"http://127.0.0.1:{self.metrics}/metrics"
        end = time.monotonic() + 10
        while time.monotonic() < end:
            with urllib.request.urlopen(url, timeout=5) as page:
                text = page.read().decode()
            if line in text.splitlines():
                return
            time.sleep(0.2)
        pytest.fail(f"no {line}: {text}")


class PeerBaseTestCase(OperationsBaseTestCase):
    """Two instances that are peers."""

    @pytest.fixture(autouse=True)
    def instances(self, tmp_path: Path):
        """Make two instances that know the certificate of each other."""
        self.one = Instance(tmp_path / "one", "one", "two")
        self.two = Instance(tmp_path / "two", "two", "one")
        make_certificate(tmp_path, "one")
        make_certificate(tmp_path, "two")
        for instance in (self.one, self.two):
            for name in (
                f"{instance.name}.pem",
                f"{instance.name}.key",
                f"{instance.other}.pem",
            ):
                (tmp_path / name).copy(instance.workdir / name)
        self.ports_of_peers = free_ports(2)
        yield
        self.one._stop()
        self.two._stop()

    def start_one(self, extra: str = "") -> None:
        """Start the first instance."""
        listen, address = self.ports_of_peers
        self.one.serve(listen, address, extra)

    def start_two(self, extra: str = "") -> None:
        """Start the second instance."""
        address, listen = self.ports_of_peers
        self.two.serve(listen, address, extra)
