"""The trial: one test device uses a server with a typical home config."""

import pytest

from clients.clients_base_test_case import ClientsBaseTestCase
from stubs.pihole_server import StubPihole

DEVICE = "02:00:00:00:00:09"
ADDRESS = "127.0.0.9"

RECORDS = {
    ("safe.example", "A"): ["192.0.2.10"],
    ("tracker.example", "A"): ["192.0.2.11"],
    ("video.example.com", "A"): ["192.0.2.12"],
    ("school.example.com", "A"): ["192.0.2.13"],
}


def config(url: str, upstream: int) -> str:
    """Return a config with two tiers, leases and lights out."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
local_domain = "home.example"

[downloads]
directory = "cache"

[leases]
source = "pihole"
url = "{url}"

[groups.default]
[groups.kids]

[[clients]]
match = "{DEVICE}"
groups = ["kids"]

[[lists]]
path = "lists/hosts.txt"
groups = ["default", "kids"]

[[lists]]
path = "lists/abp.txt"
groups = ["kids"]

[[rules]]
action = "allow"
exact = "school.example.com"
groups = ["kids"]

[[records]]
name = "printer"
ip = "192.0.2.20"
"""


class TestTrial(ClientsBaseTestCase):
    """A test device gets the policy of its tier."""

    @pytest.fixture(autouse=True)
    def pihole_server(self):
        """Serve the leases of the test device."""
        self.pihole = StubPihole()
        self.pihole.lease(ADDRESS, DEVICE, "tablet")
        yield
        self.pihole.stop()

    def when_device_asks(
        self, name: str, kind: str = "A", tcp: bool = False
    ) -> None:
        """Send a query from the address of the test device."""
        self.when_query(name, kind, source=ADDRESS, tcp=tcp)

    def when_lights_out(self, switch: str) -> None:
        """Switch lights out of the tier of the device."""
        self.when_run(
            "lights-out", "--config", "config.toml", f"--{switch}", "kids"
        )
        self.then_exit_code(0)

    def test_one_device(self) -> None:
        """Use the server from one test device.

        Given a server with two tiers, lists, rules and local records
        And a lease that gives the test device its tier
        When the device uses the names of a normal day
        Then each reply follows the policy of its tier
        And the lights out switch of the tier applies to the device
        """
        self.given_upstream(RECORDS)
        self.when_serving(config(self.pihole.url, self.upstream.port))

        self.when_device_asks("safe.example")
        self.then_answers_are("192.0.2.10")
        self.when_device_asks("safe.example", tcp=True)
        self.then_answers_are("192.0.2.10")
        self.when_device_asks("tracker.example")
        self.then_answers_are("0.0.0.0")
        self.when_device_asks("video.example.com")
        self.then_answers_are("0.0.0.0")
        self.when_device_asks("school.example.com")
        self.then_answers_are("192.0.2.13")
        self.when_device_asks("printer.home.example")
        self.then_answers_are("192.0.2.20")
        self.when_device_asks("tablet.home.example")
        self.then_answers_are(ADDRESS)
        # Another client is in the default tier.
        self.when_query("video.example.com")
        self.then_answers_are("192.0.2.12")

        self.when_lights_out("enable")
        self.when_device_asks("safe.example")
        self.then_answers_are("0.0.0.0")
        self.when_device_asks("school.example.com")
        self.then_answers_are("192.0.2.13")
        self.when_lights_out("disable")
        self.when_device_asks("safe.example")
        self.then_answers_are("192.0.2.10")
