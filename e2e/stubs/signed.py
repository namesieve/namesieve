"""A small signed zone for the DNSSEC tests."""

import time

import dns.dnssec
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec, ed448, rsa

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
        # The code of the replies that an attacker changed.
        self.false_code = dns.rcode.NOERROR
        self.apex = APEX
        self.children: list[ChildZone] = []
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
        apex = dns.name.from_text(self.apex)
        return dns.name.from_text(name).is_subdomain(apex)

    def child(self, label: str, **options) -> "ChildZone":
        """Delegate a name below the zone to a new zone."""
        self.children.append(ChildZone(self, label, **options))
        return self.children[-1]

    def fill_child(
        self, reply: dns.message.Message, name: str, kind: str
    ) -> bool:
        """Let the zone below answer. Return False if there is none."""
        for child in self.children:
            if child.holds(name):
                child.fill(reply, name, kind)
                return True
        return False

    def fill(self, reply: dns.message.Message, name: str, kind: str) -> None:
        """Put the records for a question in the reply."""
        if self.fill_child(reply, name, kind):
            return
        owner = f"{name}."
        do = bool(reply.request_do)
        if owner in (f"cut.{APEX}", f"lost.{APEX}", f"flipped.{APEX}"):
            self._attack(reply, owner, kind, do)
        elif owner in (f"loop1.{APEX}", f"loop2.{APEX}"):
            names = [f"loop1.{APEX}", f"loop2.{APEX}"]
            for name, target in zip(names, reversed(names), strict=True):
                alias = self._set(name, "CNAME", target)
                self._add(reply.answer, alias, do)
            reply.set_rcode(self.false_code)
        elif owner.endswith(f".wlink.{APEX}"):
            self._wildcard(reply, owner, do, "wlink", "CNAME", f"www.{APEX}")
        elif owner.startswith("hop"):
            # Each reply has one record of a chain that does not end.
            number = int(owner.split(".")[0].removeprefix("hop"))
            target = f"hop{number + 1}.{APEX}"
            self._add(reply.answer, self._set(owner, "CNAME", target), do)
        elif owner in (f"to-child.{APEX}", f"to-plain.{APEX}"):
            # Only the CNAME record, without the records of the target.
            label = "child" if owner.startswith("to-child") else "www.plain"
            target = f"{label}.{APEX}"
            self._add(reply.answer, self._set(owner, "CNAME", target), do)
        elif owner == f"hidden.{APEX}":
            # An attacker removed the records and the proof.
            reply.set_rcode(self.false_code)
        elif owner == f"link.plain.{APEX}":
            target = f"none.{APEX}"
            reply.answer.append(self._set(owner, "CNAME", target))
        elif owner.endswith(f".plain.{APEX}"):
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
        elif owner == f"dangling.{APEX}":
            target = f"none.{APEX}"
            self._add(reply.answer, self._set(owner, "CNAME", target), do)
            if kind != "CNAME":
                reply.set_rcode(dns.rcode.NXDOMAIN)
                self._deny(reply, APEX, "SOA NS DNSKEY RRSIG NSEC", do)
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

    def _attack(
        self, reply: dns.message.Message, owner: str, kind: str, do: bool
    ) -> None:
        """Answer with a signed CNAME and change the rest of the reply.

        cut and lost have no records of the target. flipped has all records,
        and only the code is false.
        """
        label = "hidden" if owner.startswith("lost") else "www"
        target = f"{label}.{APEX}"
        self._add(reply.answer, self._set(owner, "CNAME", target), do)
        if owner.startswith("flipped") and kind == "A":
            self._add(reply.answer, self._set(target, "A", ADDRESS), do)
        reply.set_rcode(self.false_code)

    def _wildcard(
        self,
        reply: dns.message.Message,
        owner: str,
        do: bool,
        label: str = "wild",
        kind: str = "A",
        value: str = ADDRESS,
    ) -> None:
        signed = []
        self._add(signed, self._set(f"*.{label}.{APEX}", kind, value), do)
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
        # Proof that no record with the exact name exists. The name zzz exists.
        exists = owner == f"zzz.wild.{APEX}"
        last = f"{'zzz' if exists else '*'}.{label}.{APEX}"
        nsec = self._set(last, "NSEC", f"{APEX} {kind} RRSIG NSEC")
        self._add(reply.authority, nsec, do)

    def _deny(
        self, reply: dns.message.Message, owner: str, types: str, do: bool
    ) -> None:
        self._add(reply.authority, self._set(self.apex, "SOA", SOA), do)
        nsec = self._set(owner, "NSEC", f"{self.apex} {types}")
        self._add(reply.authority, nsec, do)

    def _set(self, owner: str, kind: str, value: str) -> dns.rrset.RRset:
        return dns.rrset.from_text(owner, self.ttl, "IN", kind, value)

    def _add(self, section: list, rrset: dns.rrset.RRset, do: bool) -> None:
        section.append(rrset)
        if do:
            signature = dns.dnssec.sign(
                rrset,
                self.key,
                dns.name.from_text(self.apex),
                self.dnskey,
                lifetime=self.lifetime,
            )
            section.append(
                dns.rrset.from_rdata(rrset.name, rrset.ttl, signature)
            )


def make_key(algorithm: str) -> tuple:
    """Return a private key and its DNSKEY record."""
    if algorithm == "RSASHA1":
        key = rsa.generate_private_key(65537, 2048)
    elif algorithm == "ECDSAP384SHA384":
        key = ec.generate_private_key(ec.SECP384R1())
    elif algorithm == "ED448":
        key = ed448.Ed448PrivateKey.generate()
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    number = dns.dnssec.Algorithm.from_text(algorithm)
    record = dns.dnssec.make_dnskey(key.public_key(), number, flags=257)
    return key, record


class ChildZone(SignedZone):
    """A zone below another signed zone. Each name in it has an address.

    `digests` are the types of the right DS records, and `wrong` those of the
    DS records with a wrong digest. Without both, the delegation is not
    secure. `keys` is the state of the DNSKEY set: signed, unsigned, expired,
    or signed by an other key. `false` is the number of wrong signatures
    before the right one in each set. With `iterations`, the proof that a type
    does not exist is an NSEC3 record with this number of iterations.
    """

    def __init__(
        self,
        parent: SignedZone,
        label: str,
        *,
        algorithm: str = "ECDSAP256SHA256",
        digests: tuple[str, ...] = ("SHA256",),
        wrong: tuple[str, ...] = (),
        keys: str = "signed",
        false: int = 0,
        iterations: int | None = None,
    ) -> None:
        """Make the key of the zone."""
        super().__init__()
        self.parent, self.keys, self.false = parent, keys, false
        self.digests, self.wrong = digests, wrong
        self.iterations = iterations
        self.apex = f"{label}.{parent.apex}"
        self.key, self.dnskey = make_key(algorithm)
        # The parent forgot to sign the DS set, or an attacker changed it.
        self.ds_signed = True
        # The key of the parent signs the addresses of this zone.
        self.parent_signs = False

    def fill(self, reply: dns.message.Message, name: str, kind: str) -> None:
        """Put the records for a question in the reply."""
        if self.fill_child(reply, name, kind):
            return
        owner, do = f"{name}.", bool(reply.request_do)
        if owner != self.apex:
            if owner.startswith("next.far"):
                # A chain with one name in each zone: next.far1, next.far2...
                number = int(owner.split(".")[1].removeprefix("far"))
                target = f"next.far{number + 1}.{APEX}"
                self._add(reply.answer, self._set(owner, "CNAME", target), do)
            elif kind == "A":
                signer = self.parent if self.parent_signs else self
                signer._add(reply.answer, self._set(owner, "A", ADDRESS), do)
            else:
                self._deny(reply, owner, "A RRSIG NSEC", do)
        elif kind == "DS":
            self._delegate(reply, do)
        elif kind == "NS":
            reply.answer.append(self._set(owner, "NS", f"ns.{APEX}"))
        elif kind == "DNSKEY":
            self._add_keys(reply, do)
        else:
            self._deny(reply, owner, "NS SOA DNSKEY RRSIG NSEC", do)

    def _deny(
        self, reply: dns.message.Message, owner: str, types: str, do: bool
    ) -> None:
        if self.iterations is None:
            super()._deny(reply, owner, types, do)
            return
        self._add(reply.authority, self._set(self.apex, "SOA", SOA), do)
        label = dns.dnssec.nsec3_hash(owner, None, self.iterations, "SHA1")
        # The zone has one NSEC3 record, so the next name is the same name.
        kinds = types.removesuffix(" NSEC")
        value = f"1 0 {self.iterations} - {label} {kinds}"
        nsec3 = self._set(f"{label}.{self.apex}", "NSEC3", value)
        self._add(reply.authority, nsec3, do)

    def _delegate(self, reply: dns.message.Message, do: bool) -> None:
        name = dns.name.from_text(self.apex)
        records = [
            dns.dnssec.make_ds(
                name, self.dnskey, digest, policy=dns.dnssec.allow_all_policy
            )
            for digest in self.digests + self.wrong
        ]
        for index in range(len(self.digests), len(records)):
            size = len(records[index].digest)
            records[index] = records[index].replace(digest=bytes(size))
        if records:
            rrset = dns.rrset.from_rdata(name, self.ttl, *records)
            self.parent._add(reply.answer, rrset, do and self.ds_signed)
        else:
            self.parent._deny(reply, self.apex, "NS RRSIG NSEC", do)

    def _add_keys(self, reply: dns.message.Message, do: bool) -> None:
        rrset = self._set(self.apex, "DNSKEY", self.dnskey.to_text())
        if self.keys == "other":
            other = make_key("ECDSAP256SHA256")[1]
            wrong = self._set(self.apex, "DNSKEY", other.to_text())
            self._add(reply.answer, rrset, do)
            reply.answer[0] = wrong
        elif self.keys == "expired":
            lifetime, self.lifetime = self.lifetime, -60
            self._add(reply.answer, rrset, do)
            self.lifetime = lifetime
        else:
            self._add(reply.answer, rrset, do and self.keys == "signed")

    def _add(self, section: list, rrset: dns.rrset.RRset, do: bool) -> None:
        section.append(rrset)
        if not do:
            return
        now = int(time.time())
        signature = dns.dnssec.sign(
            rrset,
            self.key,
            dns.name.from_text(self.apex),
            self.dnskey,
            inception=now - 3600,
            expiration=now + self.lifetime,
            policy=dns.dnssec.allow_all_policy,
        )
        for number in range(self.false):
            data = bytearray(signature.signature)
            data[number] ^= 1
            false = signature.replace(signature=bytes(data))
            section.append(dns.rrset.from_rdata(rrset.name, rrset.ttl, false))
        section.append(dns.rrset.from_rdata(rrset.name, rrset.ttl, signature))
