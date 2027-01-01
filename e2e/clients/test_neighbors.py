"""Scenarios of the MAC addresses of IPv6 clients."""

import os
import time

import pytest

from clients.clients_base_test_case import ClientsBaseTestCase
from stubs import network
from stubs.pihole_server import ADULT, OTHER

NAME = "ads.example.com"


@pytest.mark.skipif(
    "E2E_NETWORK" not in os.environ,
    reason="changes the network of the container, see `make e2e`",
)
class TestNeighbors(ClientsBaseTestCase):
    """The neighbor table gives the MAC address of an IPv6 client."""

    records = {(NAME, "A"): ["192.0.2.66"]}

    def config(self, upstream: int, extra: str = "") -> str:
        """Return a config with a MAC address."""
        return f"""
[dns]
listen = ["[::1]:0"]
upstreams = ["127.0.0.1:{upstream}"]
{extra}
[groups.default]
[groups.adults]

[[clients]]
match = "{ADULT}"
groups = ["adults"]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]
"""

    def then_address_is(self, source: str, address: str) -> None:
        """Check the address that an IPv6 client gets for a listed name."""
        self.when_query(NAME, source=source, server="::1")
        self.then_answers_are(address)

    def test_group_from_neighbor_table(self) -> None:
        """Find the group of an IPv6 client by the neighbor table.

        Given a configured device and another device in the table
        When each one asks for a listed name from its IPv6 address
        Then only the configured device gets the reply of its group
        And the explain command finds the same group
        """
        devices = {"fd00:db8::1": ADULT, "fd00:db8::2": OTHER}
        for address, mac in devices.items():
            network.add_address(address)
            network.add_neighbor(address, mac)
        self.serve()
        self.then_address_is("fd00:db8::1", "192.0.2.66")
        self.then_address_is("fd00:db8::2", "0.0.0.0")
        options = ["--client", "fd00:db8::1", "--config", "config.toml"]
        self.when_run("explain", NAME, *options)
        self.then_output_has("groups:  adults")

    def test_new_address_of_a_device(self) -> None:
        """Find a device that changes its IPv6 address.

        Given a server that read the table
        When a configured device gets a new address
        Then the device gets the reply of its group
        """
        network.add_address("fd00:db8::3")
        self.serve()
        self.then_address_is("fd00:db8::3", "0.0.0.0")
        network.add_neighbor("fd00:db8::3", ADULT)
        # The server reads the table at most one time in 0.1 s.
        time.sleep(0.2)
        self.then_address_is("fd00:db8::3", "192.0.2.66")

    def test_early_read_of_the_leases(self) -> None:
        """Read the leases early for a device that only the table has.

        Given a device in the neighbor table and a lease that starts later
        When the device sends a query from its IPv6 address
        Then the server reads the leases before the next interval
        """
        network.add_address("fd00:db8::4")
        network.add_neighbor("fd00:db8::4", ADULT)
        self.given_pihole()
        self.serve(
            f"""
[leases]
source = "pihole"
url = "{self.pihole.url}"
interval_seconds = 3600
"""
        )
        self.pihole.lease("192.0.2.30", ADULT, "desk")
        self.then_address_is("fd00:db8::4", "192.0.2.66")
        self.then_server_logs("leases updated", timeout=10)
