"""Scenarios of the checks of CNAME, HTTPS and SVCB targets."""

import json

import dns.rdatatype
import pytest

from upstream.upstream_base_test_case import UpstreamBaseTestCase

RECORDS = {
    ("shop.example.test", "CNAME"): ["edge.example.test."],
    ("edge.example.test", "CNAME"): ["ads.example.com."],
    ("mail.example.test", "CNAME"): ["ok.example.test."],
    ("ok.example.test", "CNAME"): ["ads.example.com."],
    ("www.example.test", "CNAME"): ["host.example.test."],
    ("host.example.test", "A"): ["192.0.2.80"],
    ("svc.example.test", "HTTPS"): [
        "1 ok.example.test. ipv4hint=192.0.2.80",
        "2 cdn.ads.example.com. ipv4hint=192.0.2.66",
    ],
    ("svc.example.test", "SVCB"): ["0 ads.example.com."],
    ("to-svc.example.test", "CNAME"): ["svc.example.test."],
    ("ok.example.test", "HTTPS"): ["1 ads.example.com."],
    ("own.example.test", "HTTPS"): ["1 . alpn=h2"],
    ("ads.example.com", "A"): ["192.0.2.66"],
}


def config(upstream: int) -> str:
    """Return a config with a block list for the default group."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]

[groups.default]
[groups.adults]

[[clients]]
match = "127.0.0.2"
groups = ["adults"]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]

[[rules]]
action = "allow"
exact = "ok.example.test"
groups = ["default"]

[[rules]]
action = "allow"
exact = "edge.example.test"
groups = ["adults"]
"""


HYPHENS = ["-ads.example.test", "x.-foo.example.test", "-t.tracker.test"]


class TestCname(UpstreamBaseTestCase):
    """The server checks the CNAME targets of an answer."""

    def serve(self) -> None:
        """Start an upstream and the server."""
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port))

    def test_label_that_starts_with_a_hyphen(self) -> None:
        """Block a name with a label that starts with a hyphen.

        Given a list that has such names in the hosts format
        When a client asks for them, or for a name that points to one
        Then each reply is the null address
        """
        hosts = "".join(f"0.0.0.0 {name}\n" for name in HYPHENS)
        self.given_file("lists/abp.txt", hosts)
        records = {(name, "A"): ["192.0.2.66"] for name in HYPHENS}
        records["site.example.test", "CNAME"] = [f"{HYPHENS[2]}."]
        self.given_upstream(records)
        self.when_serving(config(self.upstream.port))
        for name in [*HYPHENS, "site.example.test"]:
            self.when_query(name)
            self.then_answers_are("0.0.0.0")

    def test_blocked_target(self) -> None:
        """Block a name that points to a blocked name.

        Given a CNAME chain that ends in a listed domain
        When a client asks for the first name
        Then the reply is the null address for that name
        """
        self.serve()
        self.when_query("shop.example.test")
        self.then_answers_are("0.0.0.0")
        assert self.reply.answer[0].name.to_text() == "shop.example.test."
        self.when_query("shop.example.test", "AAAA")
        self.then_answers_are("::")

    def test_clean_target(self) -> None:
        """Pass on a chain that nothing blocks.

        Given a CNAME chain to a name on no list
        When a client asks for the first name
        Then the reply has the chain and the address
        """
        self.serve()
        self.when_query("www.example.test")
        self.then_answers_are("host.example.test.", "192.0.2.80")

    def test_allowed_target(self) -> None:
        """Stop the checks at an allowed target.

        Given a chain with an allowed name before a listed domain
        When a client asks for the first name
        Then the reply has the address of the listed domain
        """
        self.serve()
        self.when_query("mail.example.test")
        self.then_answers_are(
            "ok.example.test.", "ads.example.com.", "192.0.2.66"
        )

    def test_cached_chain(self) -> None:
        """Decide again for each client on a cached chain.

        Given a chain that a client of another group put in the cache
        When a client of the default group asks for it
        Then the reply is the null address
        And the upstream got one query
        """
        self.serve()
        self.when_query("shop.example.test", source="127.0.0.2")
        self.when_query("shop.example.test")
        self.then_answers_are("0.0.0.0")
        self.then_upstream_count("shop.example.test", "A", 1)

    @pytest.mark.parametrize(
        ("name", "kind"),
        [
            ("svc.example.test", "HTTPS"),
            ("svc.example.test", "SVCB"),
            ("to-svc.example.test", "HTTPS"),
        ],
    )
    def test_blocked_service_target(self, name: str, kind: str) -> None:
        """Block a service record that points to a blocked name.

        Given an HTTPS or SVCB record whose target is in a listed domain
        When a client asks for the record
        Then the reply has no record
        And the query log shows the cause
        """
        self.serve()
        self.when_query(name, kind)
        self.then_code_is("NOERROR")
        assert not self.reply.answer
        line = json.loads(self.query_log.get(timeout=5))
        assert line["result"] == "blocked"
        assert line["reason"] == "HTTPS or SVCB target"

    @pytest.mark.parametrize(
        ("name", "client"),
        [
            ("own.example.test", "127.0.0.1"),
            ("ok.example.test", "127.0.0.1"),
            ("svc.example.test", "127.0.0.2"),
        ],
        ids=["own name", "allowed name", "other group"],
    )
    def test_clean_service_target(self, name: str, client: str) -> None:
        """Pass on a service record that nothing blocks.

        Given an HTTPS record for its own name, for a name that a rule
        permits, or for a client whose group does not use the list
        When the client asks for the record
        Then the reply has the record
        """
        self.serve()
        self.when_query(name, "HTTPS", source=client)
        assert self.reply.answer[0].rdtype == dns.rdatatype.HTTPS
