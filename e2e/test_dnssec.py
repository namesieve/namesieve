"""Scenarios of DNSSEC validation."""

import struct
import time
from pathlib import Path

import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import pytest

from base import E2ETestCase
from signed import ADDRESS, SignedZone
from stub import StubUpstream


def config(upstream: int, extra: str = "") -> str:
    """Return a config that validates with the anchor of the test zone."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
dnssec = true
trust_anchor = "anchor.key"
{extra}

[groups.default]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]
"""


class LargeUpstream(StubUpstream):
    """Send many addresses for each name below large.signed.test.

    The records are ready as bytes, because dnspython is slow.
    """

    def __init__(self, zone: SignedZone, count: int) -> None:
        """Prepare `count` records."""
        self.count = count
        # The name is a pointer to the question.
        head = b"\xc0\x0c" + struct.pack("!HHIH", dns.rdatatype.A, 1, 300, 4)
        self.body = b"".join(
            head + b"\xc6\x12" + n.to_bytes(2, "big") for n in range(count)
        )
        super().__init__({}, zone, tcp=True)

    def _reply(self, data: bytes, tcp: bool = False) -> bytes | None:
        question = dns.message.from_wire(data).question[0]
        parent = dns.name.from_text("large.signed.test")
        large = question.name.is_subdomain(parent)
        if not tcp or not large or question.rdtype != dns.rdatatype.A:
            return super()._reply(data, tcp)
        end = 12 + len(question.name.to_wire()) + 4
        counts = struct.pack("!4H", 1, self.count, 0, 0)
        return data[:2] + b"\x81\x80" + counts + data[12:end] + self.body


class TestDnssec(E2ETestCase):
    """The server validates the answers of the upstream."""

    def serve(self, extra: str = "") -> None:
        """Start an upstream with a signed zone and the server."""
        zone = SignedZone()
        self.given_upstream(zone=zone)
        self.given_file("anchor.key", zone.anchor())
        self.when_serving(config(self.upstream.port, extra))

    def then_authentic(self, expected: bool) -> None:
        """Check the AD flag."""
        assert bool(self.reply.flags & dns.flags.AD) is expected

    def then_signed(self, expected: bool) -> None:
        """Check if the reply has signatures."""
        rrsets = self.reply.answer + self.reply.authority
        found = any(r.rdtype == dns.rdatatype.RRSIG for r in rrsets)
        assert found is expected

    @pytest.mark.parametrize(
        "lifetime, code", [(4, "SERVFAIL"), (3600, "NOERROR")]
    )
    def test_expired_answer_and_signatures(
        self, lifetime: int, code: str
    ) -> None:
        """Do not give old signatures to a client that validates.

        Given an expired answer with a signature that is past or in its time
        And an upstream that is silent
        When a client asks without and then with the DO flag
        Then the query without DO gets the expired answer
        And the query with DO gets it only if the signature is in its time
        """
        zone = SignedZone()
        zone.ttl, zone.lifetime = 1, lifetime
        self.given_upstream(zone=zone)
        self.given_file("anchor.key", zone.anchor())
        self.when_serving(config(self.upstream.port))
        name = "www.signed.test"
        self.when_query(name, do=True)
        self.then_code_is("NOERROR")
        self.upstream.silent = True
        time.sleep(6)
        self.when_query(name)
        self.then_answers_are("192.0.2.80")
        self.when_query(name, do=True)
        self.then_code_is(code)

    def test_secure_answer(self) -> None:
        """Mark a validated answer as authentic.

        Given a name with a good signature
        When a client asks with the AD flag
        Then the reply has the AD flag and no signatures
        """
        self.serve()
        self.when_query("www.signed.test", ad=True)
        self.then_answers_are(ADDRESS)
        self.then_authentic(True)
        self.then_signed(False)

    def test_signatures_on_request(self) -> None:
        """Send the signatures to a client that asks for them.

        Given an answer in the cache
        When a client asks with the DO bit
        Then the reply has the signature and the AD flag
        And the upstream got one query
        """
        self.serve()
        self.when_query("www.signed.test")
        self.when_query("www.signed.test", do=True)
        self.then_signed(True)
        self.then_authentic(True)
        self.then_upstream_count("www.signed.test", "A", 1)

    def test_no_request_for_ad(self) -> None:
        """Do not set AD for a client that does not ask.

        Given a name with a good signature
        When a client asks without AD and DO
        Then the reply has no AD flag
        """
        self.serve()
        self.when_query("www.signed.test")
        self.then_answers_are(ADDRESS)
        self.then_authentic(False)

    def test_bogus_answer(self) -> None:
        """Refuse an answer with a wrong signature.

        Given a changed address
        When a client asks for the name
        Then the reply is SERVFAIL without answers
        """
        self.serve()
        self.when_query("bogus.signed.test")
        self.then_code_is("SERVFAIL")
        self.then_answers_are()

    def test_missing_signature(self) -> None:
        """Refuse an answer without its signature.

        Given a signed zone
        When the answer has no signature
        Then the reply is SERVFAIL
        """
        self.serve()
        self.when_query("naked.signed.test")
        self.then_code_is("SERVFAIL")

    def test_checking_disabled(self) -> None:
        """Let a client check for itself.

        Given a changed address
        When a client asks with the CD flag
        Then the reply has the address and no AD flag
        """
        self.serve()
        self.when_query("bogus.signed.test", cd=True, ad=True)
        self.then_answers_are("192.0.2.66")
        self.then_authentic(False)
        self.when_query("bogus.signed.test")
        self.then_code_is("SERVFAIL")

    def test_secure_nxdomain(self) -> None:
        """Validate that a name does not exist.

        Given a signed zone
        When a client asks for a name that it does not have
        Then the reply is NXDOMAIN with the AD flag
        """
        self.serve()
        self.when_query("none.signed.test", ad=True)
        self.then_code_is("NXDOMAIN")
        self.then_authentic(True)
        self.then_signed(False)

    def test_secure_no_data(self) -> None:
        """Validate that a type does not exist.

        Given a name with only an A record
        When a client asks for its AAAA record
        Then the reply is NOERROR with the AD flag
        """
        self.serve()
        self.when_query("www.signed.test", "AAAA", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.then_authentic(True)

    def test_unsigned_delegation(self) -> None:
        """Pass on a zone that is not signed.

        Given a delegation without a DS record
        When a client asks for a name in it
        Then the reply has the address and no AD flag
        """
        self.serve()
        self.when_query("host.plain.signed.test", ad=True)
        self.then_answers_are(ADDRESS)
        self.then_authentic(False)

    def test_blocked_name(self) -> None:
        """Block a name before the validation.

        Given a block list
        When a client asks for a listed name with the AD flag
        Then the reply is the null address without the AD flag
        """
        self.serve()
        self.when_query("ads.example.com", ad=True)
        self.then_answers_are("0.0.0.0")
        self.then_authentic(False)

    def test_missing_anchor_file(self) -> None:
        """Do not start without the trust anchor file.

        Given a config that names a file that does not exist
        When the user starts the server
        Then the exit code is 1
        """
        self.given_config(config(53))
        self.when_run("serve", "config.toml")
        self.then_exit_code(1)
        self.then_error_has("anchor.key")

    def test_private_reverse_zone(self) -> None:
        """Do not validate the reverse zone of a private address.

        Given an upstream with an unsigned private reverse zone
        When a client asks for the SOA record of the zone
        Then the reply is NXDOMAIN and not SERVFAIL
        """
        self.serve()
        self.when_query("168.192.in-addr.arpa", "SOA", ad=True)
        self.then_code_is("NXDOMAIN")
        self.then_authentic(False)

    def test_negative_trust_anchor(self) -> None:
        """Do not validate the names of a negative trust anchor.

        Given an anchor for a name that does not validate
        When a client asks for the name or a name below it
        Then the reply is from the upstream, without the AD flag
        And other names are still validated
        """
        anchors = 'negative_trust_anchors = ["Bogus.signed.test."]'
        self.serve(anchors)
        self.when_query("bogus.signed.test", ad=True)
        self.then_answers_are("192.0.2.66")
        self.then_authentic(False)
        self.when_query("sub.bogus.signed.test")
        self.then_code_is("NXDOMAIN")
        self.when_query("naked.signed.test")
        self.then_code_is("SERVFAIL")

    def test_chain_queries_are_cached(self) -> None:
        """Ask the upstream for the keys of a zone only one time.

        Given a signed zone
        When clients ask for different names of the zone
        Then the server asks one time for its key and for each delegation
        """
        self.serve()
        for number in range(5):
            self.when_query(f"host{number}.plain.signed.test")
            self.then_answers_are(ADDRESS)
        self.then_upstream_count("signed.test", "DNSKEY", 1)
        self.then_upstream_count("plain.signed.test", "DS", 1)

    @pytest.mark.xfail(strict=True, reason="known NSEC defect")
    def test_wildcard_answer(self) -> None:
        """Validate a name that comes from a wildcard.

        Given a signed wildcard record
        When a client asks for a name below it
        Then the reply has the address and the AD flag
        """
        self.serve()
        self.when_query("x.wild.signed.test", ad=True)
        self.then_answers_are(ADDRESS)
        self.then_authentic(True)

    @pytest.mark.xfail(strict=True, reason="known NSEC defect")
    def test_alias_to_wildcard(self) -> None:
        """Validate a CNAME to a name that comes from a wildcard.

        Given a signed CNAME to a name below a signed wildcard
        When a client asks for the first name
        Then the reply has the address
        """
        self.serve()
        self.when_query("alias.signed.test", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are("x.wild.signed.test.", ADDRESS)

    @pytest.mark.parametrize("names", [True, False])
    def test_names_in_warnings(self, names: bool) -> None:
        """Keep the names out of the warnings without a query log.

        Given a config with or without the query log
        When a name fails the validation and another gets no reply
        Then the warnings have the names only with the query log
        """
        zone = SignedZone()
        self.given_upstream(zone=zone)
        self.given_file("anchor.key", zone.anchor())
        log = f"[log]\nqueries = {str(names).lower()}\n"
        self.when_serving(config(self.upstream.port) + log)
        for name in ("bogus.signed.test", "silent.example.test"):
            self.when_query(name)
            self.then_code_is("SERVFAIL")
        lines = []
        while not any("query failed" in x for x in lines):
            lines.append(self.server_lines.get(timeout=10))
        text = "".join(lines)
        assert "DNSSEC validation failed" in text
        assert ("bogus.signed" in text) is names
        assert names or "example.test" not in text

    def serve_large(self, count: int) -> None:
        """Start an upstream that sends `count` addresses, and the server."""
        zone = SignedZone()
        self.upstream = LargeUpstream(zone, count)
        self.given_file("anchor.key", zone.anchor())
        self.when_serving(config(self.upstream.port, "cache_size = 0"))

    def test_too_large_answer(self) -> None:
        """Refuse a very large answer before the validation.

        Given an upstream that sends 1500 addresses
        When a client asks without and then with the CD flag
        Then the first reply is SERVFAIL and a warning has the reason
        And the second reply has the addresses
        """
        self.serve_large(1500)
        self.when_query("a.large.signed.test")
        self.then_code_is("SERVFAIL")
        self.then_server_logs("too large for DNSSEC validation")
        self.when_query("a.large.signed.test", tcp=True, cd=True)
        self.then_code_is("NOERROR")
        assert len(self.reply.answer[0]) == 1500

    def test_flood_of_large_answers(self) -> None:
        """Limit the memory of the validation results.

        Given a signed zone with large answers
        When a client asks for many names
        Then the memory of the server stays below a limit
        """
        self.serve_large(380)
        before = self.memory()
        for number in range(1000):
            self.when_query(f"n{number}.large.signed.test")
        used = self.memory() - before
        print(f"used {used} MiB")
        assert used < 60

    def memory(self) -> int:
        """Return the memory of the server in MiB."""
        status = Path(f"/proc/{self.server.pid}/status").read_text("ascii")
        return int(status.split("VmRSS:")[1].split()[0]) // 1024
