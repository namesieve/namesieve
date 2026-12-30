"""A small signed zone for the DNSSEC tests."""

import dns.dnssec
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

APEX = "signed.test."
SOA = f"ns.{APEX} admin.{APEX} 1 3600 600 86400 30"
ADDRESS = "192.0.2.80"


class SignedZone:
    """Serve signed.test with a new key.

    www has a good signature, bogus has a changed address, naked has no
    signature, plain is a delegation without DS and all other names do not
    exist.
    """

    def __init__(self) -> None:
        """Make the key of the zone."""
        # The TTL of the records, and the seconds that a signature is valid.
        self.ttl = 300
        self.lifetime = 3600
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.dnskey = dns.dnssec.make_dnskey(
            self.key.public_key(),
            dns.dnssec.Algorithm.ECDSAP256SHA256,
            flags=257,
        )

    def anchor(self) -> str:
        """Return the trust anchor of the zone."""
        return f"{APEX} 3600 IN DNSKEY {self.dnskey.to_text()}\n"

    def holds(self, name: str) -> bool:
        """Check if a name belongs to the zone."""
        return dns.name.from_text(name).is_subdomain(dns.name.from_text(APEX))

    def fill(self, reply: dns.message.Message, name: str, kind: str) -> None:
        """Put the records for a question in the reply."""
        owner = f"{name}."
        do = bool(reply.request_do)
        if owner.endswith(f".plain.{APEX}"):
            if kind == "A":
                reply.answer.append(self._set(owner, "A", ADDRESS))
        elif owner == f"plain.{APEX}" and kind != "DS":
            if kind == "NS":
                reply.answer.append(self._set(owner, "NS", f"ns.{APEX}"))
        elif owner == APEX and kind == "DNSKEY":
            key = self._set(APEX, "DNSKEY", self.dnskey.to_text())
            self._add(reply.answer, key, do)
        elif owner == f"alias.{APEX}":
            target = f"x.wild.{APEX}"
            self._add(reply.answer, self._set(owner, "CNAME", target), do)
            self._wildcard(reply, target, do)
        elif owner.endswith(f".wild.{APEX}") and kind == "A":
            self._wildcard(reply, owner, do)
        elif owner in (f"www.{APEX}", f"bogus.{APEX}", f"naked.{APEX}"):
            if kind != "A":
                self._deny(reply, owner, "A RRSIG NSEC", do)
                return
            record = self._set(owner, "A", ADDRESS)
            if owner.startswith("naked"):
                reply.answer.append(record)
                return
            self._add(reply.answer, record, do)
            if owner.startswith("bogus"):
                reply.answer[0] = self._set(owner, "A", "192.0.2.66")
        elif owner == f"plain.{APEX}":
            self._deny(reply, owner, "NS RRSIG NSEC", do)
        elif owner == APEX:
            self._deny(reply, APEX, "SOA DNSKEY RRSIG NSEC", do)
        else:
            reply.set_rcode(dns.rcode.NXDOMAIN)
            # One record from the apex to the apex covers all other names.
            self._deny(reply, APEX, "SOA NS DNSKEY RRSIG NSEC", do)

    def _wildcard(
        self, reply: dns.message.Message, owner: str, do: bool
    ) -> None:
        signed = []
        self._add(signed, self._set(f"*.wild.{APEX}", "A", ADDRESS), do)
        for rrset in signed:
            # The signature of the wildcard stays, the owner changes.
            copy = dns.rrset.RRset(
                dns.name.from_text(owner),
                rrset.rdclass,
                rrset.rdtype,
                rrset.covers,
            )
            copy.update_ttl(rrset.ttl)
            for data in rrset:
                copy.add(data)
            reply.answer.append(copy)
        # Proof that no record with the exact name exists.
        nsec = self._set(f"*.wild.{APEX}", "NSEC", f"{APEX} A RRSIG NSEC")
        self._add(reply.authority, nsec, do)

    def _deny(
        self, reply: dns.message.Message, owner: str, types: str, do: bool
    ) -> None:
        self._add(reply.authority, self._set(APEX, "SOA", SOA), do)
        nsec = self._set(owner, "NSEC", f"{APEX} {types}")
        self._add(reply.authority, nsec, do)

    def _set(self, owner: str, kind: str, value: str) -> dns.rrset.RRset:
        return dns.rrset.from_text(owner, self.ttl, "IN", kind, value)

    def _add(self, section: list, rrset: dns.rrset.RRset, do: bool) -> None:
        section.append(rrset)
        if do:
            signature = dns.dnssec.sign(
                rrset,
                self.key,
                dns.name.from_text(APEX),
                self.dnskey,
                lifetime=self.lifetime,
            )
            section.append(
                dns.rrset.from_rdata(rrset.name, rrset.ttl, signature)
            )
