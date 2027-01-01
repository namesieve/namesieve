"""Scenarios of the local DNS records that come from Pi-hole."""

import pytest

from clients.test_leases import ADULT, OTHER, config
from local_names.local_names_base_test_case import LocalNamesBaseTestCase
from stubs.pihole_server import StubPihole


class TestPiholeRecords(LocalNamesBaseTestCase):
    """The names of the home come from the local DNS records of Pi-hole."""

    @pytest.fixture(autouse=True)
    def pihole_server(self):
        """Serve the Pi-hole API for each scenario."""
        self.pihole = StubPihole()
        yield
        self.pihole.stop()

    def serve(self, extra: str = "", interval: int = 3600) -> None:
        """Start an upstream and the server."""
        if not self.upstream:
            self.given_upstream({("out.example.net", "A"): ["192.0.2.77"]})
        port = self.upstream.port
        self.when_serving(config(self.pihole.url, port, interval, extra))

    def then_resolves(self, name: str, *values: str, kind: str = "A") -> None:
        """Check the reply to one name."""
        self.when_query(name, kind)
        self.then_answers_are(*values)

    def test_hosts(self) -> None:
        """Answer the names of `dns.hosts`.

        Given Pi-hole records with a short and a full name
        When a client asks for the names and for an address
        Then it gets the addresses and the name
        And a short name also has the local domain
        And a type without data gets no answer
        """
        self.pihole.hosts = [
            "192.0.2.10 nas",
            "2001:db8::10 nas",
            "192.0.2.11 app.home.example  # a comment",
        ]
        self.serve()
        self.then_resolves("nas", "192.0.2.10")
        self.then_resolves("nas.home.example", "2001:db8::10", kind="AAAA")
        self.then_resolves("app.home.example", "192.0.2.11")
        self.then_resolves("app.home.example", kind="AAAA")
        self.then_resolves(
            "10.2.0.192.in-addr.arpa", "nas.home.example.", kind="PTR"
        )

    def test_cname(self) -> None:
        """Follow the names of `dns.cnameRecords`.

        Given Pi-hole records with a local target and an outside target
        When a client asks for the names
        Then it gets the addresses of the targets
        """
        self.pihole.hosts = ["192.0.2.10 nas"]
        self.pihole.cnames = ["www,nas", "out,out.example.net,300"]
        self.serve()
        self.then_resolves(
            "www.home.example", "nas.home.example.", "192.0.2.10"
        )
        self.then_resolves("out", "out.example.net.", "192.0.2.77")

    def test_cname_loop(self) -> None:
        """Stop at a CNAME loop between the config and Pi-hole.

        Given a CNAME record in the config and one in Pi-hole that make a loop
        When a client asks for one of the names
        Then it gets SERVFAIL
        And the server still answers
        """
        self.pihole.hosts = ["192.0.2.10 nas"]
        self.pihole.cnames = ["b,a"]
        self.serve('[[records]]\nname = "a"\ncname = "b"\n')
        self.when_query("a")
        self.then_code_is("SERVFAIL")
        self.then_resolves("nas", "192.0.2.10")

    def test_priority(self) -> None:
        """Use the order config, Pi-hole record, reservation, lease.

        Given a name in more than one source
        When a client asks for the name
        Then the first source of the order answers
        And a wildcard of the config does not replace a Pi-hole record
        """
        self.pihole.hosts = [
            "192.0.2.10 one",
            "192.0.2.10 two",
            "192.0.2.10 three",
            "192.0.2.10 four",
        ]
        self.pihole.reservations = [f"{ADULT},192.0.2.20,two"]
        self.pihole.lease("192.0.2.30", OTHER, "three")
        self.serve(
            '[[records]]\nname = "one"\nip = "192.0.2.1"\n'
            '[[records]]\nname = "*.home.example"\nip = "192.0.2.2"\n'
        )
        self.then_resolves("one", "192.0.2.1")
        for name in ("two", "three", "four"):
            self.then_resolves(f"{name}.home.example", "192.0.2.10")
        self.then_server_logs("device names are ignored: three (192.0.2.30)")

    def test_other_domain(self) -> None:
        """Do not take a name of a domain that the config does not list.

        Given Pi-hole records in three domains
        When the config lists only one of them
        Then the name in this domain and the local name answer
        And the other name goes to the upstream, with a warning
        """
        self.pihole.hosts = [
            "192.0.2.10 nas.home.example",
            "192.0.2.10 app.lab.example",
            "192.0.2.10 out.example.net",
        ]
        self.serve('record_domains = ["lab.example"]')
        self.then_resolves("nas.home.example", "192.0.2.10")
        self.then_resolves("app.lab.example", "192.0.2.10")
        self.then_resolves("out.example.net", "192.0.2.77")
        self.then_server_logs("records of Pi-hole are ignored")

    def test_change(self) -> None:
        """Read the records again at each interval.

        Given a Pi-hole record
        When the administrator replaces it
        Then the new name answers and the old one does not
        """
        self.pihole.hosts = ["192.0.2.10 old"]
        self.serve(interval=1)
        self.then_resolves("old", "192.0.2.10")
        self.pihole.hosts = ["192.0.2.10 new"]
        self.then_server_logs("leases updated")
        # After a query of an unknown client, the next read is 5 s later.
        self.then_server_logs("leases updated", timeout=10)
        self.then_resolves("new", "192.0.2.10")
        self.then_resolves("old")

    def test_pihole_is_down(self) -> None:
        """Keep the names when Pi-hole fails, also after a restart.

        Given a server that read the records
        When Pi-hole fails and the server starts again
        Then the name still answers
        """
        self.pihole.hosts = ["192.0.2.10 nas"]
        self.serve(interval=1)
        self.pihole.status = 500
        self.then_server_logs("cannot read leases")
        self.then_resolves("nas", "192.0.2.10")
        self._stop()
        self.serve(interval=1)
        self.then_resolves("nas", "192.0.2.10")

    def test_bad_answer(self) -> None:
        """Keep the names when the reply of Pi-hole is not valid.

        Given a server that read the records
        When Pi-hole sends a reply without the lists of names
        Then the server writes a warning
        And the name still answers
        """
        self.pihole.hosts = ["192.0.2.10 nas"]
        self.serve(interval=1)
        self.pihole.dns = {"config": {"dns": {}}}
        self.then_server_logs("reply of config/dns is not valid")
        self.then_resolves("nas", "192.0.2.10")

    def test_other_address_family(self) -> None:
        """Take the other address of a name from DHCP.

        Given a Pi-hole record with only an IPv6 address
        And a reservation with the same name and an IPv4 address
        When a client asks for the two types
        Then it gets the two addresses
        """
        self.pihole.hosts = ["2001:db8::10 nas"]
        self.pihole.reservations = [f"{ADULT},192.0.2.10,nas"]
        self.serve()
        self.then_resolves("nas", "2001:db8::10", kind="AAAA")
        self.then_resolves("nas", "192.0.2.10")

    def test_off(self) -> None:
        """Do not read the records when they are off.

        Given a Pi-hole record
        When the config has `records = false`
        Then the name has no answer
        And the server keeps no copy of the records
        """
        self.pihole.hosts = ["192.0.2.10 nas"]
        self.serve("records = false")
        self.then_resolves("nas")
        assert not (self.workdir / "cache" / "pihole-dns.json").exists()

    def test_compare(self) -> None:
        """Show the records that Pi-hole answers in a different way.

        Given a Pi-hole record with a different value in the config
        And one in a domain that the config does not list
        When the user compares with Pi-hole
        Then the output shows the two differences
        """
        self.pihole.hosts = [
            "192.0.2.10 nas.home.example",
            "192.0.2.11 app.home.example",
            "192.0.2.12 x.lab.example",
        ]
        record = '[[records]]\nname = "nas.home.example"\nip = "192.0.2.1"\n'
        self.given_config(config(self.pihole.url, 53, 30, record))
        self.given_file("names.txt", "")
        args = ("--pihole", self.pihole.url, "--config", "config.toml")
        self.when_run("compare", *args, "names.txt")
        self.then_output_has("records:     2")
        self.then_output_has("record nas.home.example: the config has")
        self.then_output_has('record "192.0.2.12 x.lab.example": not used')
