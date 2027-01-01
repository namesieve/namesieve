"""Scenarios of the client identity from Pi-hole leases."""

import time

import dns.reversename
import pytest

from clients.clients_base_test_case import ClientsBaseTestCase
from stubs.pihole_server import StubPihole, make_certificates

ADULT = "02:00:00:00:00:01"
OTHER = "02:00:00:00:00:02"
RECORDS = {("ads.example.com", "A"): ["192.0.2.66"]}


def config(url: str, upstream: int, interval: int, extra: str) -> str:
    """Return a config that gets leases from Pi-hole."""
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
interval_seconds = {interval}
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


class TestLeases(ClientsBaseTestCase):
    """The lease of a client selects its groups."""

    @pytest.fixture(autouse=True)
    def pihole_server(self):
        """Serve the Pi-hole API for each scenario."""
        self.pihole = StubPihole()
        yield
        self.pihole.stop()

    def serve(self, interval: int = 3600, extra: str = "") -> None:
        """Start an upstream and the server."""
        if not self.upstream:
            self.given_upstream(RECORDS)
        text = config(self.pihole.url, self.upstream.port, interval, extra)
        self.when_serving(text)

    def then_group_is(self, group: str, source: str = "127.0.0.2") -> None:
        """Check the group of a client by the reply to a listed name."""
        self.when_query("ads.example.com", source=source)
        address = {"adults": "192.0.2.66", "default": "0.0.0.0"}[group]
        self.then_answers_are(address)

    def test_group_from_lease(self) -> None:
        """Find the group of a client by its lease.

        Given a lease for the MAC address of a configured client
        When the client asks for a listed name
        Then it gets the reply of its group
        And a client without a lease gets the default group
        """
        self.pihole.lease("127.0.0.2", ADULT)
        self.serve()
        self.then_group_is("adults")
        self.then_group_is("default", "127.0.0.3")

    def test_group_from_reservation(self) -> None:
        """Find the group of a client by its static reservation.

        Given a reservation and no lease
        When the client asks for a listed name
        Then it gets the reply of its group
        """
        self.pihole.reservations = [f"{ADULT},127.0.0.2,desk"]
        self.serve()
        self.then_group_is("adults")

    def test_lease_before_reservation(self) -> None:
        """Prefer an active lease.

        Given a reservation and a lease of another device for one address
        When a client asks from the address
        Then the lease selects the group
        """
        self.pihole.reservations = [f"{ADULT},127.0.0.2,desk"]
        self.pihole.lease("127.0.0.2", OTHER)
        self.serve()
        self.then_group_is("default")

    def test_early_read(self) -> None:
        """Read the leases again for an unknown client.

        Given a lease that starts after the server
        When the client sends a query
        Then the server reads the leases before the next interval
        """
        self.serve()
        self.pihole.lease("127.0.0.2", ADULT)
        self.then_group_is("default")
        self.then_server_logs("leases updated", timeout=10)
        self.then_group_is("adults")

    def test_refresh(self) -> None:
        """Read the leases at each interval.

        Given a client with a lease
        When the lease ends
        Then the client gets the default group
        """
        self.pihole.lease("127.0.0.2", ADULT)
        self.serve(interval=1)
        self.then_group_is("adults")
        self.pihole.leases = []
        self.then_server_logs("leases updated")
        # After a query of an unknown client, the next read is 5 s later.
        self.then_server_logs("leases updated", timeout=10)
        self.then_group_is("default")

    def test_copy_when_the_api_fails(self) -> None:
        """Keep the last leases.

        Given leases that were read before
        When the server starts again and the API fails
        Then it uses the copy
        """
        self.pihole.lease("127.0.0.2", ADULT)
        self.serve()
        self.then_group_is("adults")
        self.server.terminate()
        self.server.wait(timeout=10)
        self.pihole.status = 500
        self.serve()
        self.then_server_logs("cannot read leases")
        self.then_group_is("adults")

    def test_password(self) -> None:
        """Log in to an API with a password.

        Given an API that needs a password
        When the server reads the leases
        Then it uses the password file
        """
        self.pihole.password = "secret"
        self.pihole.lease("127.0.0.2", ADULT)
        self.given_file("password", "secret\n")
        self.serve(extra='password_file = "password"')
        self.then_group_is("adults")
        assert self.pihole.logins == 1

    def test_lease_names(self) -> None:
        """Answer the names of the devices.

        Given a lease with a host name
        When a client asks for the name or the address
        Then the reply comes from the lease
        """
        self.pihole.lease("192.0.2.30", OTHER, "printer")
        self.serve()
        for name in ["printer", "printer.home.example"]:
            self.when_query(name)
            self.then_answers_are("192.0.2.30")
        address = dns.reversename.from_address("192.0.2.30")
        self.when_query(address.to_text(), "PTR")
        self.then_answers_are("printer.home.example.")

    def test_name_of_a_top_level_domain(self) -> None:
        """Do not let a device hide the keys of a top level domain.

        Given a device that calls itself com
        When a client asks for the DS records of com
        Then the reply comes from the upstream
        And other types of the name do not go to the upstream
        """
        key = "12345 13 2 " + "AB" * 32
        self.given_upstream({("com", "DS"): [key]})
        self.pihole.lease("192.0.2.30", OTHER, "com")
        self.serve()
        self.when_query("com", "DS")
        self.then_answers_are(key.lower())
        self.when_query("com")
        self.then_answers_are("192.0.2.30")
        self.when_query("com", "HTTPS")
        self.then_answers_are()
        assert set(self.upstream.queries) == {("com", "DS")}

    def test_name_below_a_wildcard(self) -> None:
        """Do not let a device take a name of a wildcard.

        Given a wildcard record and a device that calls itself vault
        When a client asks for vault
        Then the reply comes from the wildcard
        And the server writes a warning
        And a reservation still has priority over the wildcard
        """
        self.pihole.reservations = [f"{ADULT},192.0.2.10,nas"]
        self.pihole.lease("192.0.2.67", OTHER, "vault")
        record = '[[records]]\nname = "*.home.example"\nip = "192.0.2.11"\n'
        self.serve(extra=record)
        self.then_server_logs("device names are ignored: vault")
        self.when_query("vault.home.example")
        self.then_answers_are("192.0.2.11")
        self.when_query("67.2.0.192.in-addr.arpa", "PTR")
        self.then_answers_are()
        self.when_query("vault")
        self.then_answers_are()
        self.when_query("nas.home.example")
        self.then_answers_are("192.0.2.10")

    @pytest.mark.parametrize(
        "line",
        [
            f"{ADULT},192.0.2.10,nas",
            f"{ADULT},nas",
            f"{ADULT},nas.home.example",
        ],
    )
    def test_name_of_a_reservation(self, line: str) -> None:
        """Do not let a device take the name of a reservation.

        Given a reservation with a name, with or without an address
        When another device has a lease with the same name
        Then the name has only the address of the reserved device
        """
        self.pihole.reservations = [line]
        self.pihole.lease("192.0.2.10", ADULT, "nas")
        self.pihole.lease("192.0.2.66", OTHER, "nas")
        self.serve()
        self.then_server_logs("device names are ignored: nas")
        self.when_query("nas.home.example")
        self.then_answers_are("192.0.2.10")

    def test_reserved_device_with_ipv6(self) -> None:
        """Keep the name of a reserved device that also uses DHCPv6.

        Given a reservation with an IPv4 and an IPv6 address
        And a lease for each, where the IPv6 lease has no MAC address
        When a client asks for the addresses and the name
        Then the replies are for the reserved device
        """
        reserved = f"{ADULT},192.0.2.10,[2001:db8::10],nas"
        self.pihole.reservations = [reserved]
        self.pihole.lease("192.0.2.10", ADULT, "nas")
        self.pihole.lease("2001:db8::10", "14921093", "nas")
        self.pihole.lease("2001:db8::66", "14921094", "nas")
        self.serve()
        self.when_query("nas.home.example")
        self.then_answers_are("192.0.2.10")
        self.when_query("nas.home.example", "AAAA")
        self.then_answers_are("2001:db8::10")
        pointer = dns.reversename.from_address("2001:db8::10")
        self.when_query(pointer.to_text(), "PTR")
        self.then_answers_are("nas.home.example.")

    def test_name_of_a_record(self) -> None:
        """Do not let a device take the name of a record.

        Given two records for the names vault and nas in the local domain
        When another device calls itself vault
        And the device with the address of the second record is nas
        Then the short name vault has no address of the device
        And the short name nas has the address of its device
        """
        self.pihole.lease("192.0.2.66", OTHER, "vault")
        self.pihole.lease("192.0.2.10", ADULT, "nas")
        records = [("vault", "192.0.2.11"), ("nas", "192.0.2.10")]
        extra = "".join(
            f'[[records]]\nname = "{name}.home.example"\nip = "{ip}"\n'
            for name, ip in records
        )
        self.serve(extra=extra)
        self.then_server_logs("names are ignored: vault (192.0.2.66)")
        self.when_query("vault")
        self.then_answers_are()
        self.when_query("66.2.0.192.in-addr.arpa", "PTR")
        self.then_answers_are()
        self.when_query("nas")
        self.then_answers_are("192.0.2.10")

    def test_copy_is_not_written_for_each_renewal(self) -> None:
        """Write the copy only for a change.

        Given leases that were saved
        When only the end time of a lease changes
        Then the server does not write the copy again
        """
        self.pihole.lease("127.0.0.2", ADULT)
        self.serve(interval=1)
        copy = self.workdir / "cache" / "pihole-leases.json"
        written = copy.stat().st_mtime_ns
        self.pihole.leases[0]["expires"] += 60
        time.sleep(2.5)
        assert copy.stat().st_mtime_ns == written

    def given_https(self) -> None:
        """Replace the API by one that has its own certificate."""
        self.pihole.stop()
        make_certificates(self.workdir)
        self.pihole = StubPihole(self.workdir)
        self.pihole.lease("127.0.0.2", ADULT)

    def test_https_with_own_certificate(self) -> None:
        """Read leases over HTTPS from an API with its own certificate.

        Given an API with a certificate of its own CA
        And a config that trusts this CA
        When the client of a lease asks for a listed name
        Then it gets the reply of its group
        """
        self.given_https()
        self.serve(extra='ca_file = "ca.pem"')
        self.then_group_is("adults")

    def test_https_without_trust(self) -> None:
        """Do not read leases from a certificate that is not trusted.

        Given an API with a certificate of its own CA
        And a config without this CA
        When the server starts
        Then a warning shows that it cannot read leases
        """
        self.given_https()
        self.serve()
        self.then_server_logs("cannot read leases")
        self.then_group_is("default")

    def test_wrong_password(self) -> None:
        """Wait before the next login after a failed login.

        Given a password file with a wrong password
        When the server reads the leases each second
        Then it does not log in at each read
        """
        self.pihole.password = "secret"
        self.given_file("password", "wrong\\n")
        self.serve(interval=1, extra='password_file = "password"')
        time.sleep(3.5)
        assert self.pihole.attempts == 1
        self.then_server_logs("cannot read leases")

    def test_password_as_clear_text(self) -> None:
        """Warn when the password goes over the network as clear text.

        Given an `http` lease URL and a password file
        When the user checks the config
        Then a warning tells to use HTTPS
        """
        extra = 'password_file = "password"'
        self.given_config(config("http://pihole.example/api", 53, 30, extra))
        self.when_run("check", "config.toml")
        self.then_exit_code(0)
        self.then_error_has("warning: leases.url: the password goes")

    @pytest.mark.parametrize(
        "source, limit",
        [
            ("leases", "10000 devices"),
            ("reservations", "20000 fields"),
            ("one line", "20000 fields"),
        ],
    )
    def test_too_many_devices(self, source: str, limit: str) -> None:
        """Keep the known devices when a reply is too large.

        Given a lease of a configured client
        When the API sends more devices than the limit, without this client
        Then a warning shows the limit
        And the client keeps its group
        """
        self.pihole.lease("127.0.0.2", ADULT)
        self.serve(interval=1)
        self.then_group_is("adults")
        if source == "leases":
            lease = {**self.pihole.leases[0], "hwaddr": OTHER}
            self.pihole.leases = [lease] * 10_001
        elif source == "one line":
            self.pihole.reservations = [f"{OTHER},desk" + ",::" * 20_000]
        else:
            self.pihole.reservations = [f"{OTHER},desk"] * 10_001
        self.then_server_logs(f"more than {limit}")
        self.then_group_is("adults")
