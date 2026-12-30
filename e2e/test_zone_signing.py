"""Scenarios of the DNSSEC signatures of the local zone."""

import socket

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import dns.rrset
import pytest

from base import E2ETestCase
from pihole_server import StubPihole

ZONE = "home.example."
SHA = "0123456789abcdef" * 4
NXNAME = 128

RECORDS = f"""
[[records]]
name = "nas.home.example"
ip = "192.0.2.10"

[[records]]
name = "nas.home.example"
sshfp = "4 2 {SHA}"

[[records]]
name = "files.home.example"
cname = "nas.home.example"

[[records]]
name = "*.apps.home.example"
ip = "192.0.2.20"

[[records]]
name = "_sip._tcp.home.example"
srv = {{ port = 5060, target = "nas.home.example" }}

[[records]]
name = "out.home.example"
cname = "ext.other.example"

[[records]]
name = "nas.other.example"
ip = "192.0.2.30"
"""


def config(zone_key: str = 'zone_key = "zone.key"', upstream: int = 9) -> str:
    """Return a config that signs home.example."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
local_domain = "home.example"
{zone_key}

[groups.default]
{RECORDS}
"""


class ZoneSigningCase(E2ETestCase):
    """Make a key, serve the zone and check its signatures."""

    def serve(self, upstream: int = 9, extra: str = "") -> None:
        """Make the zone key, then start the server."""
        self.when_run("zone-key", "zone.key", "home.example")
        self.then_exit_code(0)
        self.anchor = next(
            line
            for line in self.result.stdout.splitlines()
            if " IN DNSKEY " in line
        )
        self.when_serving(config(upstream=upstream) + extra)
        data = self.anchor.split(" IN DNSKEY ")[1]
        self.keys = {
            dns.name.from_text(ZONE): dns.rrset.from_text(
                ZONE, 3600, "IN", "DNSKEY", data
            )
        }

    def when_query_signed(self, name: str, kind: str = "A") -> None:
        """Ask with the DO flag."""
        self.when_query(name, kind, do=True, payload=1232, tcp=True)

    def then_signatures_are_valid(self, section: list) -> list[str]:
        """Check each record set of a section and return `owner type`."""
        signatures = {
            (s.name, s.covers): s
            for s in section
            if s.rdtype == dns.rdatatype.RRSIG
        }
        found = []
        for rrset in section:
            if rrset.rdtype == dns.rdatatype.RRSIG:
                continue
            signature = signatures[(rrset.name, rrset.rdtype)]
            dns.dnssec.validate(rrset, signature, self.keys)
            found.append(f"{rrset.name} {rrset.rdtype.name}")
        return sorted(found)

    def then_answer_is_signed(self, *sets: str) -> None:
        """Check the signed record sets of the answer."""
        found = self.then_signatures_are_valid(self.reply.answer)
        assert found == sorted(sets)

    def then_name_has_types(self, name: str, *kinds: str) -> None:
        """Check a signed proof that the name has only these types."""
        assert not self.reply.answer
        self.then_code_is("NOERROR")
        proof = self.then_signatures_are_valid(self.reply.authority)
        assert proof == sorted([f"{ZONE} SOA", f"{name} NSEC"])
        (nsec,) = [
            rrset[0]
            for rrset in self.reply.authority
            if rrset.rdtype == dns.rdatatype.NSEC
        ]
        assert nsec.next == dns.name.from_text(f"\\000.{name}")
        bits = {
            window * 256 + byte * 8 + bit
            for window, bitmap in nsec.windows
            for byte, value in enumerate(bitmap)
            for bit in range(8)
            if value & (0x80 >> bit)
        }
        expected = {
            NXNAME if k == "NXNAME" else dns.rdatatype.from_text(k)
            for k in (*kinds, "RRSIG", "NSEC")
        }
        assert bits == expected


class TestZoneSigning(ZoneSigningCase):
    """The answers for the local domain have signatures."""

    def test_signed_records(self) -> None:
        """Sign each local record.

        Given a server with a zone key
        When clients ask for local records with the DO flag
        Then each record set has a valid signature
        """
        self.serve()
        self.when_query_signed("nas.home.example")
        self.then_answer_is_signed("nas.home.example. A")
        self.when_query_signed("nas.home.example", "SSHFP")
        self.then_answer_is_signed("nas.home.example. SSHFP")
        self.when_query_signed("files.home.example")
        self.then_answer_is_signed(
            "files.home.example. CNAME", "nas.home.example. A"
        )
        self.when_query_signed("web.apps.home.example")
        self.then_answer_is_signed("web.apps.home.example. A")
        for kind in ("DNSKEY", "SOA", "NS"):
            self.when_query_signed("home.example", kind)
            self.then_answer_is_signed(f"{ZONE} {kind}")

    def test_signed_pihole(self, request: pytest.FixtureRequest) -> None:
        """Sign a record that comes from Pi-hole.

        Given a server with a zone key and a Pi-hole record
        When a client asks for the name with the DO flag
        Then the address has a valid signature
        And a type without data has a signed proof
        """
        pihole = StubPihole()
        request.addfinalizer(pihole.stop)
        pihole.hosts = ["192.0.2.40 tv.home.example"]
        source = f'[leases]\nsource = "pihole"\nurl = "{pihole.url}"\n'
        self.serve(extra=source)
        self.when_query_signed("tv.home.example")
        self.then_answer_is_signed("tv.home.example. A")
        self.when_query_signed("tv.home.example", "AAAA")
        self.then_name_has_types("tv.home.example.", "A")

    def test_missing_data_has_a_proof(self) -> None:
        """Prove that a name or a type does not exist.

        Given a server with a zone key
        When clients ask for data that does not exist
        Then a signed record lists the types of the name
        And a name without records has the NXNAME type
        """
        self.serve()
        self.when_query_signed("nas.home.example", "AAAA")
        self.then_name_has_types("nas.home.example.", "A", "SSHFP")
        self.when_query_signed("files.home.example", "TXT")
        assert self.then_signatures_are_valid(self.reply.answer) == [
            "files.home.example. CNAME"
        ]
        self.when_query_signed("none.home.example")
        self.then_name_has_types("none.home.example.", "NXNAME")
        # A name above a record exists.
        self.when_query_signed("_tcp.home.example")
        self.then_name_has_types("_tcp.home.example.")
        self.when_query_signed("home.example", "TXT")
        self.then_name_has_types(ZONE, "SOA", "NS", "DNSKEY")

    def test_without_the_do_flag(self) -> None:
        """Do not change the reply of a client without DNSSEC.

        Given a server with a zone key
        When a client asks without the DO flag
        Then the reply has no DNSSEC records
        And a name that does not exist gives NXDOMAIN
        """
        self.serve()
        self.when_query("nas.home.example")
        self.then_answers_are("192.0.2.10")
        assert len(self.reply.answer) == 1
        self.when_query("none.home.example")
        self.then_code_is("NXDOMAIN")

    def test_names_outside_the_zone(self) -> None:
        """Do not sign a record outside the local domain.

        Given a record of another domain
        When a client asks for it with the DO flag
        Then the reply has no signature
        """
        self.serve()
        self.when_query_signed("nas.other.example")
        assert [r.rdtype.name for r in self.reply.answer] == ["A"]

    @pytest.mark.parametrize("name", ["ext.other.example", "out.home.example"])
    def test_upstream_data_is_not_signed(self, name: str) -> None:
        """Sign only the records of the config.

        Given an upstream that gives a false address for a local name
        When a client asks for a name that leads there
        Then the false address has no signature
        """
        self.given_upstream(
            {
                ("ext.other.example", "CNAME"): ["nas.home.example."],
                ("nas.home.example", "A"): ["192.0.2.66"],
            }
        )
        self.serve(self.upstream.port)
        self.when_query_signed(name)
        signed = {
            (r.name.to_text(), dns.rdatatype.to_text(r.covers))
            for r in self.reply.answer
            if r.rdtype == dns.rdatatype.RRSIG
        }
        assert ("nas.home.example.", "A") not in signed
        assert signed <= {("out.home.example.", "CNAME")}

    def test_queries_for_dnssec_types(self) -> None:
        """Do not deny a type that the zone has.

        Given a server with a zone key
        When a client asks for NSEC, ANY or RRSIG of a local name
        Then no signed proof says that the answer is absent
        """
        self.serve()
        self.when_query_signed("nas.home.example", "NSEC")
        self.then_answer_is_signed("nas.home.example. NSEC")
        self.when_query_signed("nas.home.example", "ANY")
        self.then_answer_is_signed("nas.home.example. HINFO")
        self.when_query_signed("none.home.example", "NSEC")
        self.then_answer_is_signed("none.home.example. NSEC")
        self.when_query_signed("nas.home.example", "RRSIG")
        self.then_code_is("REFUSED")

    def test_names_that_exist_without_data(self) -> None:
        """Do not say that an existing name is absent.

        Given a server with a zone key
        When a client asks without DO for the apex or a name above a record
        Then the code is NOERROR
        And the apex has no DS record, without a proof of this key
        """
        self.serve()
        for name in ("home.example", "_tcp.home.example"):
            self.when_query(name)
            self.then_code_is("NOERROR")
        self.when_query_signed("home.example", "DS")
        self.then_code_is("NOERROR")
        assert not self.reply.answer and not self.reply.authority

    def test_signature_is_kept(self) -> None:
        """Use a signature again.

        Given a server that signed a record
        When a client asks for the record again
        Then the signature is the same
        """
        self.serve()
        found = []
        for _ in range(2):
            self.when_query_signed("nas.home.example")
            self.then_answer_is_signed("nas.home.example. A")
            found += [
                rrset.to_text()
                for rrset in self.reply.answer
                if rrset.rdtype == dns.rdatatype.RRSIG
            ]
        assert found[0] == found[1]

    def test_proof_for_two_forms_of_a_name(self) -> None:
        """Use a proof for a name in upper case and in lower case.

        Given a server that signed a proof for a name with some upper case
        When a client asks for the same name in lower case
        Then each proof has a valid signature
        """
        self.serve()
        for name in ("NaS.home.example", "nas.home.example"):
            self.when_query_signed(name, "AAAA")
            self.then_name_has_types(f"{name}.", "A", "SSHFP")

    def test_many_new_signatures(self) -> None:
        """Limit the new signatures for UDP queries.

        Given a client that asks for 900 names that do not exist at once
        When the server cannot sign all of them in time
        Then some replies are truncated and have no records
        And a client gets a signed proof over TCP
        And a record that was signed before still has an answer over UDP
        """
        self.serve()
        self.when_query_signed("nas.home.example")
        truncated = 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1)
            client.connect(("127.0.0.1", self.ports[0]))
            for part in range(30):
                for number in range(30):
                    query = dns.message.make_query(
                        f"n{part}-{number}.home.example",
                        "A",
                        want_dnssec=True,
                    )
                    client.send(query.to_wire())
                for _ in range(30):
                    wire = client.recv(4096)
                    if wire[2] & 2:
                        truncated += 1
                        reply = dns.message.from_wire(wire)
                        assert not reply.answer and not reply.authority
        assert truncated > 100
        self.when_query_signed("missing.home.example")
        self.then_name_has_types("missing.home.example.", "NXNAME")
        self.when_query("nas.home.example", do=True, payload=1232)
        self.then_answer_is_signed("nas.home.example. A")

    def test_key_stays(self) -> None:
        """Keep the key and print the trust anchor again.

        Given a key file
        When the user runs the command again
        Then the output is the same
        And only the owner can read the file
        """
        self.when_run("zone-key", "zone.key", "home.example")
        first = self.result.stdout
        self.when_run("zone-key", "zone.key", "home.example")
        self.then_output_is(first)
        assert " IN DS " in first
        assert (self.workdir / "zone.key").stat().st_mode & 0o777 == 0o600

    def test_config_without_a_key_file(self) -> None:
        """Reject a zone key that is absent.

        Given a config with a key file that does not exist
        When the user checks the config
        Then the error names the file
        """
        self.given_config(config('zone_key = "none.key"'))
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        self.then_error_has("none.key")

    def test_zone_key_without_local_domain(self) -> None:
        """Reject a zone key without a zone.

        Given a zone key and no local domain
        When the user checks the config
        Then the error tells what is wrong
        """
        self.given_config('[dns]\nzone_key = "zone.key"\n[groups.default]\n')
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        self.then_error_has("needs dns.local_domain")


class TestValidator(ZoneSigningCase):
    """A second namesieve validates the zone with the printed anchor."""

    def serve_behind_a_validator(self) -> None:
        """Start the signer, then a server that validates its answers."""
        self.serve()
        self.signer, port = self.server, self.ports[0]
        self.signer_log = (self.server_log, self.server_lines)
        self.given_file("anchor.key", f"{self.anchor}\n")
        self.when_serving(
            f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{port}"]
dnssec = true
trust_anchor = "anchor.key"

[groups.default]
"""
        )

    def teardown_method(self) -> None:
        """Stop the signer too, and keep its log for a failed test."""
        self.signer.kill()
        self.signer.wait(timeout=10)
        self.show_log("signer log", *self.signer_log)

    @pytest.mark.parametrize(
        "name, kind, code, count",
        [
            ("nas.home.example", "A", "NOERROR", 1),
            ("nas.home.example", "SSHFP", "NOERROR", 1),
            ("files.home.example", "A", "NOERROR", 2),
            ("web.apps.home.example", "A", "NOERROR", 1),
            ("_sip._tcp.home.example", "SRV", "NOERROR", 1),
            ("nas.home.example", "AAAA", "NOERROR", 0),
            ("none.home.example", "A", "NOERROR", 0),
        ],
    )
    def test_validated_answer(
        self, name: str, kind: str, code: str, count: int
    ) -> None:
        """Get an answer that a validator accepts.

        Given a server that validates with the trust anchor of the zone
        When a client asks it for local data or for absent data
        Then the answer is authentic
        """
        self.serve_behind_a_validator()
        self.when_query(name, kind, do=True, payload=1232, tcp=True)
        self.then_code_is(code)
        assert self.reply.flags & dns.flags.AD
        sets = [
            r for r in self.reply.answer if r.rdtype != dns.rdatatype.RRSIG
        ]
        assert len(sets) == count
