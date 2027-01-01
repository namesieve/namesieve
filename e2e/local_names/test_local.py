"""Scenarios of the names that stay at home."""

import dns.reversename

from local_names.local_names_base_test_case import LocalNamesBaseTestCase

RECORDS = {
    ("www.example.test", "A"): ["192.0.2.80"],
    ("printer.home.example", "A"): ["192.0.2.90"],
    ("tablet", "A"): ["192.0.2.91"],
    ("x\\.home.example", "A"): ["192.0.2.92"],
}


def config(upstream: int) -> str:
    """Return a config with a local domain and local records."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
local_domain = "home.example"

[groups.default]

[[records]]
name = "nas.home.example"
ip = "192.0.2.10"

[[records]]
name = "files.home.example"
ip = "192.0.2.10"

[[records]]
name = "cam"
ip = "2001:db8::20"
"""


class TestLocal(LocalNamesBaseTestCase):
    """Local records and local names."""

    def serve(self) -> None:
        """Start an upstream and the server."""
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port))

    def reverse(self, address: str) -> None:
        """Send a PTR query for an address."""
        self.when_query(dns.reversename.from_address(address).to_text(), "PTR")

    def test_reverse_of_a_record(self) -> None:
        """Name the address of a local record.

        Given two local records with one address
        When a client asks for the PTR record of the address
        Then the reply is the name of the first record
        """
        self.serve()
        self.reverse("192.0.2.10")
        self.then_answers_are("nas.home.example.")

    def test_expand_hosts(self) -> None:
        """Add the local domain to a short record.

        Given a local record without a dot
        When a client asks for the name with the local domain
        Then the reply has the address of the record
        And the PTR record has the long name
        """
        self.serve()
        self.when_query("cam.home.example", "AAAA")
        self.then_answers_are("2001:db8::20")
        self.when_query("cam", "AAAA")
        self.then_answers_are("2001:db8::20")
        self.reverse("2001:db8::20")
        self.then_answers_are("cam.home.example.")

    def test_local_domain(self) -> None:
        """Keep an unknown name of the local domain at home.

        Given a local domain
        When a client asks for a name of it without a record
        Then the reply is NXDOMAIN
        And the upstream gets no query
        """
        self.serve()
        self.when_query("printer.home.example")
        self.then_code_is("NXDOMAIN")
        self.then_upstream_count("printer.home.example", "A", 0)

    def test_dot_inside_a_label(self) -> None:
        """Send a name with a dot inside a label to the upstream.

        Given a local domain
        When a client asks for a name with a dot inside a label
        Then the name is not in the local domain
        And the upstream answers it
        """
        self.serve()
        self.when_query("x\\.home.example")
        self.then_answers_are("192.0.2.92")

    def test_plain_name(self) -> None:
        """Keep a name without a dot at home.

        Given an upstream that knows a name without a dot
        When a client asks for its address
        Then the reply is NXDOMAIN
        And the upstream gets no query
        """
        self.serve()
        self.when_query("tablet")
        self.then_code_is("NXDOMAIN")
        self.then_upstream_count("tablet", "A", 0)
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.80")

    def test_localhost(self) -> None:
        """Answer the name of the local host.

        Given a server with no record for localhost
        When a client asks for localhost
        Then the reply has the loopback address
        """
        self.serve()
        self.when_query("localhost")
        self.then_answers_are("127.0.0.1")
        self.when_query("localhost", "AAAA")
        self.then_answers_are("::1")
