"""Scenarios of the DNS options of the queries to the upstream."""

import dns.flags
import dns.message
import dns.rdatatype
import dns.rrset

from stubs.signed import ADDRESS, SignedZone
from stubs.upstream import StubUpstream
from upstream.upstream_base_test_case import UpstreamBaseTestCase

CONFIG = """
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{port}"]

[groups.default]
"""


class TestUpstreamOptions(UpstreamBaseTestCase):
    """The server sends the DNS options that the client needs."""

    def serve(self) -> None:
        """Start a signed upstream, and a server without DNSSEC."""
        self.given_upstream(zone=SignedZone())
        self.when_serving(CONFIG.format(port=self.upstream.port))

    def then_signed(self, expected: bool) -> None:
        """Check if the reply has signatures."""
        rrsets = self.reply.answer + self.reply.authority
        found = any(r.rdtype == dns.rdatatype.RRSIG for r in rrsets)
        assert found is expected

    def test_signatures_for_a_client_that_validates(self) -> None:
        """Pass the signatures to a client with the DO flag.

        Given a signed zone and a server with `dns.dnssec` off
        When a client asks with DO, and then another client without DO
        Then only the first reply has signatures, and none has AD
        And a second query with DO does not go to the upstream
        """
        self.serve()
        self.when_query("www.signed.test", do=True)
        found = [
            d.to_text()
            for r in self.reply.answer
            if r.rdtype == dns.rdatatype.A
            for d in r
        ]
        assert found == [ADDRESS]
        self.then_signed(True)
        assert not self.reply.flags & dns.flags.AD
        self.when_query("www.signed.test")
        self.then_signed(False)
        self.then_upstream_count("www.signed.test", "A", 2)
        self.when_query("www.signed.test", do=True)
        self.then_signed(True)
        self.then_upstream_count("www.signed.test", "A", 2)

    def test_signatures_without_recursion(self) -> None:
        """Give the kept signatures to a client that wants no recursion.

        Given a signed zone and a server with `dns.dnssec` off
        When a client asks without DO, and then with DO but without RD
        Then the second reply is REFUSED, not an answer without signatures
        And after a query with DO, the reply without RD has signatures
        """
        self.serve()
        self.when_query("www.signed.test")
        self.when_query("www.signed.test", do=True, rd=False)
        self.then_code_is("REFUSED")
        self.when_query("www.signed.test", do=True)
        self.when_query("www.signed.test", do=True, rd=False)
        self.then_signed(True)

    def test_signatures_of_a_key_query(self) -> None:
        """Pass the signatures of a DNSKEY query.

        Given a signed zone and a server with `dns.dnssec` off
        When a client asks for the DNSKEY of the zone with DO
        Then the reply has the signature
        """
        self.serve()
        self.when_query("signed.test", "DNSKEY", do=True)
        self.then_signed(True)


class TestLegacyUpstream(UpstreamBaseTestCase):
    """The server asks again without EDNS if the upstream refuses it."""

    def serve(self, *, legacy: bool) -> None:
        """Start an upstream, and a server without DNSSEC."""
        records = {
            ("www.example.test", "A"): ["192.0.2.80"],
            ("two.example.test", "A"): ["192.0.2.81"],
        }
        self.given_upstream(records)
        self.upstream.legacy = legacy
        self.when_serving(CONFIG.format(port=self.upstream.port))

    def test_server_without_edns(self) -> None:
        """Ask again without OPT after FORMERR.

        Given an upstream that answers FORMERR to a query with OPT
        When a client asks for a name
        Then the client gets the answer
        And the upstream got two queries, the second one without OPT
        And the next name costs one query only
        """
        self.serve(legacy=True)
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.80")
        self.then_upstream_count("www.example.test", "A", 2)
        self.when_query("two.example.test")
        self.then_answers_are("192.0.2.81")
        self.then_upstream_count("two.example.test", "A", 1)

    def test_server_with_edns(self) -> None:
        """Do not ask twice a server that knows EDNS.

        Given a normal upstream
        When a client asks for a name
        Then the upstream got one query
        """
        self.serve(legacy=False)
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.80")
        self.then_upstream_count("www.example.test", "A", 1)


class Injecting(StubUpstream):
    """Add a record of another name to each answer."""

    def _reply(self, data: bytes, tcp: bool = False) -> bytes | None:
        reply = super()._reply(data, tcp)
        if reply is None:
            return None
        message = dns.message.from_wire(reply)
        extra = dns.rrset.from_text(
            "bank.example.test.", 300, "IN", "A", "192.0.2.66"
        )
        message.answer.append(extra)
        return message.to_wire()


class TestUnrelatedRecords(UpstreamBaseTestCase):
    """The server removes the records that do not belong to the query."""

    def serve(self) -> None:
        """Start an upstream that adds a record, and the server."""
        records = {
            ("www.example.test", "A"): ["192.0.2.80"],
            ("alias.example.test", "CNAME"): ["www.example.test."],
            ("bank.example.test", "A"): ["192.0.2.81"],
        }
        self.upstream = Injecting(records)
        self.when_serving(CONFIG.format(port=self.upstream.port))

    def test_extra_record(self) -> None:
        """Remove a record of another name.

        Given an upstream that adds an A record of another name
        When a client asks for a name, and for an alias of it
        Then the replies have only the records of the chain
        And a later query for the other name goes to the upstream
        """
        self.serve()
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.80")
        self.when_query("alias.example.test")
        found = [r.name.to_text() for r in self.reply.answer]
        assert found == ["alias.example.test.", "www.example.test."]
        self.then_upstream_count("bank.example.test", "A", 0)
        self.when_query("bank.example.test")
        self.then_upstream_count("bank.example.test", "A", 1)


class TestCaseOfNames(UpstreamBaseTestCase):
    """The server sends names with random case to the upstream."""

    def serve(self, *, fold: bool) -> None:
        """Start an upstream, and a server."""
        records = {("www.example.test", "A"): ["192.0.2.80"]}
        # With fold, the server asks again over TCP.
        self.upstream = StubUpstream(records, tcp=fold)
        self.upstream.fold = fold
        self.when_serving(CONFIG.format(port=self.upstream.port))

    def test_server_that_keeps_the_case(self) -> None:
        """Use random case, and give the client its own case.

        Given an upstream that keeps the case of the name
        When a client asks for a name with the case Www.Example.Test
        Then the upstream got a name with another case
        And the reply has the case of the client
        """
        self.serve(fold=False)
        self.when_query("Www.Example.Test")
        self.then_answers_are("192.0.2.80")
        assert self.reply.answer[0].name.to_text() == "Www.Example.Test."
        assert self.upstream.raw_names[0] != "Www.Example.Test"
        assert self.upstream.raw_names[0].lower() == "www.example.test"

    def test_server_that_changes_the_case_without_tcp(self) -> None:
        """Do not fail for a server that has no TCP.

        Given an upstream that has only UDP and answers in lower case
        When a client asks for two names
        Then each reply is the answer, not SERVFAIL
        """
        records = {
            ("www.example.test", "A"): ["192.0.2.80"],
            ("two.example.test", "A"): ["192.0.2.81"],
        }
        self.upstream = StubUpstream(records)
        self.upstream.fold = True
        self.when_serving(CONFIG.format(port=self.upstream.port))
        self.when_query("Www.Example.Test")
        self.then_answers_are("192.0.2.80")
        self.when_query("two.example.test")
        self.then_answers_are("192.0.2.81")

    def test_server_that_changes_the_case(self) -> None:
        """Do not fail for a server that changes the case.

        Given an upstream that answers with a lower case name
        When a client asks for a name
        Then the client gets the answer, not SERVFAIL
        """
        self.serve(fold=True)
        self.when_query("Www.Example.Test")
        self.then_code_is("NOERROR")
        self.then_answers_are("192.0.2.80")


class TestEdnsMemory(UpstreamBaseTestCase):
    """The memory of a server without EDNS does not hurt a normal server."""

    def serve(self, *, legacy: bool = False) -> None:
        """Start an upstream, and a server without DNSSEC."""
        records = {
            ("www.example.test", "A"): ["192.0.2.80"],
            ("two.example.test", "A"): ["192.0.2.81"],
            ("optformerr.example.test", "A"): ["192.0.2.82"],
        }
        self.given_upstream(records)
        self.upstream.legacy = legacy
        self.when_serving(CONFIG.format(port=self.upstream.port))

    def test_one_name_does_not_turn_edns_off(self) -> None:
        """Keep EDNS for a server that knows it.

        Given an upstream that knows EDNS, but answers FORMERR for one name
        When a client asks for another name, then for that name, then again
        Then the queries for the other names have an OPT record
        """
        self.serve()
        self.when_query("www.example.test")
        self.when_query("optformerr.example.test")
        self.then_answers_are("192.0.2.82")
        self.when_query("two.example.test")
        self.then_answers_are("192.0.2.81")
        seen = dict(self.upstream.opt_seen[::-1])
        assert seen["two.example.test"] and seen["www.example.test"]

    def test_answer_without_edns_is_not_kept_for_do(self) -> None:
        """Do not keep an answer without signatures as a signed answer.

        Given an upstream without EDNS
        When a client with DO asks for a name two times
        Then the second query goes to the upstream too
        """
        self.serve(legacy=True)
        self.when_query("www.example.test", do=True)
        self.when_query("www.example.test", do=True)
        self.then_upstream_count("www.example.test", "A", 3)
