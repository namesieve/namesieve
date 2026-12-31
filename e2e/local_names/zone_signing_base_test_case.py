"""Shared steps of the zone signing scenarios."""

import dns.dnssec
import dns.name
import dns.rdatatype
import dns.rrset

from local_names.local_names_base_test_case import LocalNamesBaseTestCase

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


class ZoneSigningBaseTestCase(LocalNamesBaseTestCase):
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
