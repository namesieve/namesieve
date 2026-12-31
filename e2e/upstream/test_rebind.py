"""Scenarios of the protection against DNS rebinding."""

import dns.rdatatype
import pytest

from upstream.upstream_base_test_case import UpstreamBaseTestCase

RECORDS = {
    ("www.example.test", "A"): ["192.0.2.80"],
    ("rebind.example.test", "A"): ["192.0.2.80", "192.168.1.1"],
    ("loopback.example.test", "A"): ["127.0.0.1"],
    ("null.example.test", "A"): ["0.0.0.0"],
    ("shared.example.test", "A"): ["100.64.0.1"],
    ("v6.example.test", "AAAA"): ["fd00::1"],
    ("link.example.test", "AAAA"): ["fe80::1"],
    ("mapped.example.test", "AAAA"): ["::ffff:10.0.0.1"],
    ("nat64.example.test", "AAAA"): ["64:ff9b::10.0.0.1"],
    ("hint.example.test", "HTTPS"): ["1 . alpn=h2 ipv4hint=172.16.0.1"],
    ("hint6.example.test", "SVCB"): ["1 . alpn=h2 ipv6hint=fd00::1"],
    ("open.example.test", "HTTPS"): ["1 . alpn=h2 ipv4hint=192.0.2.80"],
    ("alias.example.test", "CNAME"): ["nas.lan.example.com."],
    ("nas.lan.example.com", "A"): ["10.0.0.5"],
}


def config(upstream: int, dns: str = "") -> str:
    """Return a config with local records and an allow list."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
{dns}

[metrics]
listen = "127.0.0.1:0"

[groups.default]

[[lists]]
path = "allow.txt"
action = "allow"
groups = ["default"]

[[records]]
name = "nas.home.example"
ip = "10.0.0.5"

[[records]]
name = "web.home.example"
cname = "rebind.example.test"
"""


class TestRebind(UpstreamBaseTestCase):
    """A public name cannot have an address of the home."""

    def serve(self, dns: str = "") -> None:
        """Start an upstream and the server."""
        self.given_upstream(RECORDS)
        self.given_file("allow.txt", "loopback.example.test\n")
        self.when_serving(config(self.upstream.port, dns))

    @pytest.mark.parametrize(
        ("name", "kind"),
        [
            ("rebind.example.test", "A"),
            ("loopback.example.test", "A"),
            ("null.example.test", "A"),
            ("shared.example.test", "A"),
            ("v6.example.test", "AAAA"),
            ("link.example.test", "AAAA"),
            ("mapped.example.test", "AAAA"),
            ("nat64.example.test", "AAAA"),
            ("hint.example.test", "HTTPS"),
            ("hint6.example.test", "SVCB"),
            ("alias.example.test", "A"),
        ],
    )
    def test_private_address(self, name: str, kind: str) -> None:
        """Block an answer with a private address.

        Given an upstream that gives a private address for a public name
        When a client asks for the name two times and with the CD flag
        Then no reply has a record
        And the log gives the reason for each
        """
        self.serve()
        for cd in (False, False, True):
            self.when_query(name, kind, cd=cd)
            self.then_code_is("NOERROR")
            self.then_answers_are()
            line = self.query_log.get(timeout=5)
            assert '"blocked"' in line and "private address" in line

    def test_public_address(self) -> None:
        """Pass an answer without a private address.

        Given an upstream that gives public addresses
        When a client asks for an address and an HTTPS record
        Then the replies have the records
        """
        self.serve()
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.80")
        self.when_query("open.example.test", "HTTPS")
        assert self.reply.answer[0].rdtype == dns.rdatatype.HTTPS

    def test_permitted_domain(self) -> None:
        """Permit private addresses for a domain.

        Given a domain in the rebind_allow setting
        When a client asks for a name below the domain
        Then the reply has the private address
        And a name that is an alias for it stays blocked
        """
        self.serve('rebind_allow = ["LAN.example.com"]')
        self.when_query("nas.lan.example.com")
        self.then_answers_are("10.0.0.5")
        self.when_query("alias.example.test")
        self.then_code_is("NOERROR")
        self.then_answers_are()

    def test_local_records(self) -> None:
        """Do not block a local record.

        Given a local record with a private address
        And a local CNAME record for a public name with a private address
        When a client asks for the two names
        Then the local address is in the reply
        And the reply for the alias has only the CNAME record
        """
        self.serve()
        self.when_query("nas.home.example")
        self.then_answers_are("10.0.0.5")
        self.when_query("web.home.example")
        self.then_answers_are("rebind.example.test.")

    def test_protection_is_off(self) -> None:
        """Pass private addresses without the protection.

        Given a config with rebind_protection = false
        When a client asks for a public name with a private address
        Then the reply has the address
        """
        self.serve("rebind_protection = false")
        self.when_query("null.example.test")
        self.then_answers_are("0.0.0.0")
