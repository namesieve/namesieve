"""Scenarios of DNSSEC validation."""

import struct
import time
from concurrent.futures import ThreadPoolExecutor

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import pytest

from stubs.signed import ADDRESS, ChildZone, SignedZone
from stubs.upstream import StubUpstream
from upstream.upstream_base_test_case import UpstreamBaseTestCase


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
        # The name is a pointer to the question. Addresses: 203.0.n.n.
        head = b"\xc0\x0c" + struct.pack("!HHIH", dns.rdatatype.A, 1, 300, 4)
        self.body = b"".join(
            head + b"\xcb\x00" + n.to_bytes(2, "big") for n in range(count)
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


class TestDnssec(UpstreamBaseTestCase):
    """The server validates the answers of the upstream."""

    def serve(self, extra: str = "") -> None:
        """Start an upstream with a signed zone and the server."""
        zone = SignedZone()
        self.given_upstream(zone=zone)
        self.given_file("anchor.key", zone.anchor())
        self.when_serving(config(self.upstream.port, extra))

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
        Then the server answers it and the reply is not SERVFAIL
        """
        self.serve()
        self.when_query("168.192.in-addr.arpa", "SOA", ad=True)
        self.then_code_is("NOERROR")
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

    @pytest.mark.parametrize(
        "until, code", [("2099-12-31", "NOERROR"), ("2020-01-01", "SERVFAIL")]
    )
    def test_negative_trust_anchor_with_end(
        self, until: str, code: str
    ) -> None:
        """Validate the names again when a negative trust anchor ends.

        Given an anchor with an end time that is in the future or past
        When a client asks for the name, which does not validate
        Then the reply is SERVFAIL only after the end time
        """
        entry = f'{{ domain = "bogus.signed.test", until = "{until}" }}'
        self.serve(f"negative_trust_anchors = [{entry}]")
        self.when_query("bogus.signed.test", ad=True)
        self.then_code_is(code)
        self.then_answers_are(*(["192.0.2.66"] if code == "NOERROR" else []))
        self.then_authentic(False)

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

    def serve_child(self, label: str, **options) -> ChildZone:
        """Start the server and an upstream with a zone below signed.test."""
        zone = SignedZone()
        child = zone.child(label, **options)
        # The replies of the attack are too large for UDP.
        self.upstream = StubUpstream({}, zone, tcp=True)
        self.given_file("anchor.key", zone.anchor())
        self.when_serving(config(self.upstream.port))
        return child

    def test_queries_of_the_validation_have_cd(self) -> None:
        """Set CD on all queries to the upstream.

        Given a signed zone and a zone below it
        When a client asks for a name without the CD flag
        Then each query to the upstream has the CD flag
        """
        self.serve_child("child")
        self.when_query("www.child.signed.test", ad=True)
        self.then_authentic(True)
        self.then_upstream_count("child.signed.test", "DS", 2)
        assert self.upstream.checked == set()

    @pytest.mark.parametrize("keys", ["unsigned", "expired", "other"])
    @pytest.mark.parametrize("secure", [False, True])
    def test_bad_keys(self, keys: str, secure: bool) -> None:
        """Check the DNSKEY set only below a secure delegation.

        Given a zone with a DNSKEY set that has no good signature
        When a client asks for a name in it
        Then the reply is SERVFAIL if the zone has a DS record
        And without a DS record it is the address without the AD flag
        """
        digests = ("SHA256",) if secure else ()
        self.serve_child("child", keys=keys, digests=digests)
        self.when_query("www.child.signed.test", ad=True)
        self.then_code_is("SERVFAIL" if secure else "NOERROR")
        self.then_answers_are(*([] if secure else [ADDRESS]))
        self.then_authentic(False)

    @pytest.mark.parametrize("secure", [False, True])
    def test_signature_of_the_parent_zone(self, secure: bool) -> None:
        """Accept a signature only from the zone that has the name.

        Given a zone whose addresses have a good signature of the parent zone
        When a client asks for a name in it
        Then the reply is SERVFAIL if the zone has a DS record
        And without a DS record it is the address without the AD flag
        """
        digests = ("SHA256",) if secure else ()
        self.serve_child("child", digests=digests).parent_signs = True
        self.when_query("www.child.signed.test", ad=True)
        self.then_code_is("SERVFAIL" if secure else "NOERROR")
        self.then_answers_are(*([] if secure else [ADDRESS]))
        self.then_authentic(False)

    def test_name_with_many_labels(self) -> None:
        """Find the zone of a name with one query.

        Given a name that has 3 labels more than its zone
        When a client asks for it
        Then the reply has the AD flag
        And the upstream got one NS query for the name and no other
        """
        self.serve_child("child")
        self.when_query("a.b.c.child.signed.test", ad=True)
        self.then_answers_are(ADDRESS)
        self.then_authentic(True)
        # The UDP reply is truncated, so each query comes again on TCP.
        self.then_upstream_count("a.b.c.child.signed.test", "NS", 2)
        self.then_upstream_count("b.c.child.signed.test", "NS", 0)

    @pytest.mark.parametrize("ttl", [300, 0])
    @pytest.mark.parametrize(
        "digests, wrong, code",
        [
            (("SHA1",), ("SHA256",), "SERVFAIL"),
            (("SHA1", "SHA256"), (), "NOERROR"),
            (("SHA1",), (), "NOERROR"),
        ],
    )
    def test_sha1_digest(
        self,
        digests: tuple[str, ...],
        wrong: tuple[str, ...],
        code: str,
        ttl: int,
    ) -> None:
        """Do not use a SHA-1 digest next to a stronger one.

        Given a zone with a right SHA-1 digest in its DS set
        When the set also has a wrong, a right or no SHA-256 digest
        Then the reply is SERVFAIL only for the wrong one
        And a TTL of 0 does not change this
        """
        child = self.serve_child("child", digests=digests, wrong=wrong)
        child.ttl = ttl
        self.when_query("www.child.signed.test", ad=True)
        self.then_code_is(code)
        self.then_authentic(code == "NOERROR")

    @pytest.mark.parametrize("lifetime", [3600, -60])
    def test_rsasha1_zone(self, lifetime: int) -> None:
        """Treat a zone with RSASHA1 as not signed.

        Given a zone with RSASHA1 and good or expired signatures
        And a zone with a good algorithm below it
        When a client asks for a name in each zone
        Then the replies have the address and no AD flag
        """
        child = self.serve_child("old", algorithm="RSASHA1")
        child.lifetime = lifetime
        child.child("new")
        for name in ("www.old", "www.new.old", "www2.new.old"):
            self.when_query(f"{name}.signed.test", ad=True)
            self.then_answers_are(ADDRESS)
            self.then_authentic(False)

    @pytest.mark.parametrize(
        "lifetime, code", [(3600, "NOERROR"), (-60, "SERVFAIL")]
    )
    def test_ed448_zone(self, lifetime: int, code: str) -> None:
        """Validate a zone with ED448.

        Given a zone with ED448 and good or expired signatures
        When a client asks for a name in it
        Then the reply has the AD flag if the signature is good
        And it is SERVFAIL if the signature is expired
        """
        child = self.serve_child("child", algorithm="ED448")
        child.lifetime = lifetime
        self.when_query("www.child.signed.test", ad=True)
        self.then_code_is(code)
        self.then_authentic(code == "NOERROR")

    def test_false_ed448_signature(self) -> None:
        """Refuse a wrong ED448 signature.

        Given a zone with ED448 whose addresses the parent zone signed
        When a client asks for a name in it
        Then the reply is SERVFAIL
        """
        child = self.serve_child("child", algorithm="ED448")
        child.parent_signs = True
        self.when_query("www.child.signed.test")
        self.then_code_is("SERVFAIL")

    def test_false_ds_record_for_rsasha1(self) -> None:
        """Do not accept a false DS set for RSASHA1.

        Given a DS set for RSASHA1 without a signature
        When a client asks for a name in the zone
        Then the reply is SERVFAIL
        """
        child = self.serve_child("old", algorithm="RSASHA1")
        child.lifetime, child.ds_signed = -60, False
        self.when_query("www.old.signed.test")
        self.then_code_is("SERVFAIL")

    @pytest.mark.parametrize(
        "iterations, code",
        [
            (0, "NOERROR"),
            (51, "NOERROR"),
            (150, "NOERROR"),
            (151, "SERVFAIL"),
        ],
    )
    def test_nsec3_iterations(self, iterations: int, code: str) -> None:
        """Use one limit for the iterations of NSEC3.

        Given a zone that proves with NSEC3 that a type does not exist
        When a client asks for this type
        Then the reply has the AD flag up to 150 iterations
        And it is SERVFAIL above this limit
        """
        self.serve_child("child", iterations=iterations)
        self.when_query("www.child.signed.test", "AAAA", ad=True)
        self.then_code_is(code)
        self.then_answers_are()
        self.then_authentic(code == "NOERROR")

    def test_many_false_signatures(self) -> None:
        """Limit the CPU time for one query.

        Given 4 zones below each other with 7 false signatures in each set
        When a client asks for a name in the last zone
        Then the server uses a small CPU time, and does not stop
        """
        attack = {"algorithm": "ECDSAP384SHA384", "false": 7}
        child = self.serve_child("a", **attack)
        child.child("b", **attack).child("c", **attack).child("d", **attack)
        before = self.cpu_time()
        self.when_query("www.d.c.b.a.signed.test", ad=True)
        used = self.cpu_time() - before
        print(f"used {used} s")
        # Without the limit, the time grows 8 times for each zone.
        assert used < 3
        self.when_query("www.signed.test", ad=True)
        self.then_authentic(True)

    def test_too_many_false_signatures(self) -> None:
        """Refuse an answer that needs too many checks.

        Given a zone with 60 false signatures in each set
        When a client asks for a name in it
        Then the reply is SERVFAIL and a warning has the reason
        """
        self.serve_child("a", algorithm="ECDSAP384SHA384", false=60)
        self.when_query("www.a.signed.test")
        self.then_code_is("SERVFAIL")
        self.then_server_logs("too many signature checks")

    def test_silent_name_server(self) -> None:
        """Do not let slow names stop the others.

        Given 40 queries for names that get no reply
        When a client asks for a name of a signed zone
        Then the reply comes before the others end
        """
        self.serve()
        with ThreadPoolExecutor(40) as pool:
            slow = [
                pool.submit(
                    dns.query.udp,
                    dns.message.make_query(f"silent{n}.signed.test", "A"),
                    "127.0.0.1",
                    port=self.ports[0],
                    timeout=60,
                )
                for n in range(40)
            ]
            while len(self.upstream.queries) < 40:
                time.sleep(0.05)
            self.when_query("www.signed.test", ad=True)
            self.then_authentic(True)
            assert not any(query.done() for query in slow)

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

    def test_alias_to_wildcard(self) -> None:
        """Validate a CNAME to a name that comes from a wildcard.

        Given a signed CNAME to a name below a signed wildcard
        When a client asks for the first name
        Then the reply has the address and the AD flag
        """
        self.serve()
        self.when_query("alias.signed.test", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are("x.wild.signed.test.", ADDRESS)
        self.then_authentic(True)

    def test_wildcard_answer_for_existing_name(self) -> None:
        """Refuse a wildcard answer for a name that exists.

        Given an attacker that sends a signed wildcard record for a name
        And the NSEC record of this name, which shows that the name exists
        When a client asks for the name
        Then the reply is SERVFAIL
        """
        self.serve()
        self.when_query("zzz.wild.signed.test", ad=True)
        self.then_code_is("SERVFAIL")
        self.then_answers_are()

    def test_alias_to_missing_name(self) -> None:
        """Validate the proof that the target of a CNAME does not exist.

        Given a signed CNAME to a name that does not exist
        When a client asks for the address of the first name
        Then the reply is NXDOMAIN with the CNAME and the AD flag
        And the CNAME record itself has the AD flag
        """
        self.serve()
        self.when_query("dangling.signed.test", ad=True)
        self.then_code_is("NXDOMAIN")
        self.then_answers_are("none.signed.test.")
        self.then_authentic(True)
        self.when_query("dangling.signed.test", "CNAME", ad=True)
        self.then_answers_are("none.signed.test.")
        self.then_authentic(True)

    @pytest.mark.parametrize("code", ["NOERROR", "NXDOMAIN"])
    def test_false_denial_after_an_alias(self, code: str) -> None:
        """Do not accept a target without records and without a proof.

        Given a signed CNAME and an attacker that hides the target
        When the attacker changes only the reply for the first name
        Then the client gets the address of the target
        And it is SERVFAIL if the reply for the target is also false
        """
        self.serve()
        self.upstream.zone.false_code = dns.rcode.from_text(code)
        self.when_query("cut.signed.test", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are("www.signed.test.", ADDRESS)
        self.then_authentic(True)
        self.when_query("lost.signed.test", ad=True)
        self.then_code_is("SERVFAIL")
        self.then_answers_are()

    def test_false_code_after_an_alias(self) -> None:
        """Do not accept a false NXDOMAIN for records that exist.

        Given an attacker that changes only the code of a signed reply
        When a client asks for the address or for the CNAME record
        Then the reply has the records and the code NOERROR
        """
        self.serve()
        self.upstream.zone.false_code = dns.rcode.NXDOMAIN
        self.when_query("flipped.signed.test", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are("www.signed.test.", ADDRESS)
        self.when_query("flipped.signed.test", "CNAME", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are("www.signed.test.")

    def test_alias_to_name_without_the_type(self) -> None:
        """Validate the proof that the target of a CNAME has no such type.

        Given a signed CNAME to a name that has only an IPv4 address
        When a client asks for the IPv6 address of the first name
        Then the reply has only the CNAME and the AD flag
        """
        self.serve()
        self.when_query("cut.signed.test", "AAAA", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are("www.signed.test.")
        self.then_authentic(True)

    def test_chain_without_an_end(self) -> None:
        """Limit the queries for the targets of a chain.

        Given signed CNAME records, where each reply has only the next one
        When a client asks for the first name
        Then the reply is SERVFAIL
        And the upstream got queries for only 3 targets
        """
        self.serve()
        self.when_query("hop0.signed.test", ad=True)
        self.then_code_is("SERVFAIL")
        for number, count in enumerate([1, 1, 1, 1, 0]):
            self.then_upstream_count(f"hop{number}.signed.test", "A", count)

    @pytest.mark.parametrize("code", ["NOERROR", "NXDOMAIN"])
    def test_alias_loop(self, code: str) -> None:
        """Refuse a loop of signed CNAME records.

        Given two signed CNAME records that point at each other
        When a client asks for the address of the first name
        Then the reply is SERVFAIL and no AD flag
        """
        self.serve()
        self.upstream.zone.false_code = dns.rcode.from_text(code)
        self.when_query("loop1.signed.test", ad=True)
        self.then_code_is("SERVFAIL")
        self.then_authentic(False)

    def test_proof_of_an_alias_from_a_wildcard(self) -> None:
        """Keep the proof for a CNAME that comes from a wildcard.

        Given a signed wildcard CNAME to a name with only an IPv4 address
        When a client asks for the IPv6 address of a name below the wildcard
        Then the reply has the proof that no closer name exists
        And the proof that the target has no such type
        """
        self.serve()
        self.when_query("x.wlink.signed.test", "AAAA", ad=True, do=True)
        self.then_code_is("NOERROR")
        self.then_authentic(True)
        proofs = [
            rrset.name.to_text()
            for rrset in self.reply.authority
            if rrset.rdtype == dns.rdatatype.NSEC
        ]
        assert sorted(proofs) == ["*.wlink.signed.test.", "www.signed.test."]
        covered = [
            rrset.name.to_text()
            for rrset in self.reply.authority
            if rrset.rdtype == dns.rdatatype.RRSIG
            and rrset.covers == dns.rdatatype.NSEC
        ]
        assert sorted(covered) == sorted(proofs)

    def test_time_of_a_slow_chain(self) -> None:
        """Share one time limit between the names of a chain.

        Given signed CNAME records in zones with a slow server
        When a client asks for the first name
        Then the reply is SERVFAIL after the time limit of one validation
        """
        zone = SignedZone()
        for number in range(1, 6):
            zone.child(f"far{number}")
        self.given_upstream(zone=zone)
        self.given_file("anchor.key", zone.anchor())
        self.when_serving(config(self.upstream.port))
        self.upstream.delay = 1.5
        start = time.monotonic()
        self.reply = dns.query.udp(
            dns.message.make_query("next.far1.signed.test", "A"),
            "127.0.0.1",
            port=self.ports[0],
            timeout=90,
        )
        self.then_code_is("SERVFAIL")
        assert 18 < time.monotonic() - start < 23

    def test_alias_to_a_delegation(self) -> None:
        """Answer a DS query for a CNAME to a zone with wrong keys.

        Given a signed CNAME to a zone that has a DS set and a wrong key
        When a client asks for the DS set of the first name
        Then the reply has the CNAME and the same DS set as the zone
        """
        self.serve_child("child", keys="other")
        self.when_query("child.signed.test", "DS")
        self.then_code_is("NOERROR")
        (rrset,) = self.reply.answer
        expected = [data.to_text() for data in rrset]
        self.when_query("to-child.signed.test", "DS")
        self.then_code_is("NOERROR")
        self.then_answers_are("child.signed.test.", *expected)

    def test_alias_to_a_zone_without_signatures(self) -> None:
        """Give no AD flag if the target has no signature.

        Given a signed CNAME to a name in a zone that is not signed
        When a client asks for the first name and the reply has no target
        Then the client gets the address of the target without the AD flag
        """
        self.serve()
        self.when_query("to-plain.signed.test", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are("www.plain.signed.test.", ADDRESS)
        self.then_authentic(False)

    def test_alias_in_a_zone_without_signatures(self) -> None:
        """Ask no more queries for a CNAME that has no signature.

        Given a CNAME in a zone that is not signed
        When a client asks for an address and the reply has only the CNAME
        Then the reply goes to the client without the AD flag
        And the upstream got no query for the target
        """
        self.serve()
        self.when_query("link.plain.signed.test", ad=True)
        self.then_code_is("NOERROR")
        self.then_answers_are("none.signed.test.")
        self.then_authentic(False)
        self.then_upstream_count("none.signed.test", "A", 0)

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
