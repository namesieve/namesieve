"""Scenarios of the answers that several RFCs ask for."""

import dns.flags
import dns.message
import dns.query
import dns.rdatatype

from server.server_base_test_case import ServerBaseTestCase

DHCP = {("cam.home.example", "A"): ["10.0.0.50"]}
RECORDS = {
    ("www.example.test", "A"): ["192.0.2.80"],
    ("x.invalid", "A"): ["192.0.2.81"],
    ("x.onion", "A"): ["192.0.2.82"],
    ("x.home.arpa", "A"): ["192.0.2.83"],
    ("x.localhost", "A"): ["192.0.2.84"],
    ("1.0.0.10.in-addr.arpa", "TXT"): ["up"],
    ("10.in-addr.arpa", "SOA"): ["ns.example. a.example. 1 3600 600 86400 30"],
    ("0.0.10.in-addr.arpa", "TXT"): ["up"],
    ("y.web.out.example", "A"): ["192.0.2.98"],
    ("web.out.example", "A"): ["192.0.2.97"],
}


def config(upstream: int, extra: str = "", forwards: str = "") -> str:
    """Return a config with a local domain and a few records."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
local_domain = "home.example"
{extra}
[groups.default]

[[lists]]
path = "lists/hosts.txt"
groups = ["default"]

[[records]]
name = "nas.home.example"
ip = "192.0.2.10"

[[records]]
name = "_http._tcp.nas.home.example"
srv = {{ priority = 10, weight = 5, port = 80, target = "nas.home.example" }}

[[records]]
name = "*.apps.home.example"
ip = "192.0.2.20"

[[records]]
name = "x.apps.home.example"
txt = "own"
{forwards}
"""


class TestStandardNames(ServerBaseTestCase):
    """The server follows the rules of the RFCs for the names that it makes."""

    def serve(self, extra: str = "", *, dhcp: bool = False) -> None:
        """Start an upstream and the server."""
        self.given_upstream(dict(RECORDS))
        forwards = ""
        if dhcp:
            self.given_dhcp(dict(DHCP))
            forwards = (
                f'[[forwards]]\nserver = "127.0.0.1:{self.dhcp.port}"\n'
                'domains = ["home.example"]\n'
            )
        self.given_file("lists/hosts.txt", "0.0.0.0 tracker.example\n")
        self.when_serving(config(self.upstream.port, extra, forwards))

    def ask(
        self, name: str, kind: str = "A", *, rd: bool = True, do: bool = False
    ) -> None:
        """Send a UDP query, with or without the RD flag."""
        query = dns.message.make_query(name, kind, want_dnssec=do)
        if not rd:
            query.flags &= ~dns.flags.RD
        self.reply = dns.query.udp(
            query, "127.0.0.1", port=self.ports[0], timeout=20
        )

    def then_soa_is_in_authority(self, ttl: int = 2) -> None:
        """Check for a SOA record with a short TTL in the authority."""
        found = [
            rrset
            for rrset in self.reply.authority
            if rrset.rdtype == dns.rdatatype.SOA
        ]
        assert found, self.reply
        assert found[0].ttl == ttl
        assert found[0][0].minimum == ttl

    def then_no_authority(self) -> None:
        """Check that the authority section is empty."""
        assert not self.reply.authority

    def test_name_with_records_below_exists(self) -> None:
        """Give no data, not NXDOMAIN, for a name that has names below it.

        Given records for a name, a service name below it and a wildcard
        When a client asks for the names above the records
        Then the reply is NOERROR without data
        And an unknown name of the domain is NXDOMAIN
        """
        self.serve()
        for name, kind in [
            ("_tcp.nas.home.example", "SRV"),
            ("home.example", "A"),
            ("home.example", "NS"),
            ("apps.home.example", "A"),
        ]:
            self.ask(name, kind)
            self.then_code_is("NOERROR")
            self.then_answers_are()
        self.ask("nothing.home.example")
        self.then_code_is("NXDOMAIN")

    def test_forward_gets_the_unknown_names(self) -> None:
        """Send a name that the server does not know to the forward.

        Given a local domain that also has a forward to a DHCP server
        When a client asks for a name that only the DHCP server knows
        Then the reply has the address of the DHCP server
        And a name with local records below it gets no data
        """
        self.serve(dhcp=True)
        self.ask("cam.home.example")
        self.then_answers_are("10.0.0.50")
        self.ask("_tcp.nas.home.example", "SRV")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.then_upstream_count("cam.home.example", "A", 0)

    def test_negative_replies_have_a_soa(self) -> None:
        """Add a short SOA record to a negative reply.

        Given a local name, a blocked name and a private address
        When a client asks for a type without data or a name that is not there
        Then the authority has the SOA record with a TTL of 2 seconds
        """
        self.serve()
        for name, kind, code in [
            ("nas.home.example", "MX", "NOERROR"),
            ("nothing.home.example", "A", "NXDOMAIN"),
            ("tracker.example", "MX", "NOERROR"),
            ("5.0.0.10.in-addr.arpa", "PTR", "NXDOMAIN"),
            ("x.onion", "A", "NXDOMAIN"),
        ]:
            self.ask(name, kind)
            self.then_code_is(code)
            self.then_soa_is_in_authority()

    def test_wildcard_stops_at_a_name_that_exists(self) -> None:
        """Stop a wildcard at a name that exists.

        Given a wildcard and a name below its domain with a TXT record
        When a client asks for the address of that name and a name below it
        Then the first reply has no data
        And the second reply is NXDOMAIN
        And another name below the wildcard has the address
        """
        self.serve()
        self.ask("x.apps.home.example")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.ask("y.x.apps.home.example")
        self.then_code_is("NXDOMAIN")
        self.ask("z.apps.home.example")
        self.then_answers_are("192.0.2.20")
        self.ask("a.b.apps.home.example")
        self.then_answers_are("192.0.2.20")

    def test_reserved_names_stay_home(self) -> None:
        """Answer the reserved names without the upstream.

        Given upstream data for names of reserved domains
        When a client asks for them
        Then the replies come from the server
        And the upstream gets no query
        """
        self.serve()
        for name in ["x.onion", "x.invalid", "onion", "x.home.arpa"]:
            self.ask(name)
            self.then_code_is("NXDOMAIN")
            self.then_upstream_count(name, "A", 0)
        self.ask("home.arpa", "TXT")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.ask("x.localhost")
        self.then_answers_are("127.0.0.1")
        self.ask("x.localhost", "AAAA")
        self.then_answers_are("::1")
        self.ask("x.localhost", "MX")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.then_upstream_count("x.localhost", "A", 0)

    def test_test_domain_has_a_switch(self) -> None:
        """Give NXDOMAIN for the test domain, unless the switch is off.

        Given an upstream with a name in the test domain
        When a client asks for it
        Then the reply is NXDOMAIN and the upstream gets no query
        And with the switch for the domain off the reply has the address
        """
        self.test_domain_local = True
        self.serve()
        self.ask("www.example.test")
        self.then_code_is("NXDOMAIN")
        self.then_upstream_count("www.example.test", "A", 0)
        self._stop()
        self.serve("\n[special_domains]\ntest_domain = false\n")
        self.ask("www.example.test")
        self.then_answers_are("192.0.2.80")

    def test_home_arpa_has_a_switch(self) -> None:
        """Send home.arpa to the upstream when the switch is off.

        Given the switch for home.arpa is off
        When a client asks for a name below it
        Then the upstream gets the query
        """
        self.serve("\n[special_domains]\nhome_arpa = false\n")
        self.ask("x.home.arpa")
        self.then_answers_are("192.0.2.83")

    def test_forward_has_priority_over_reserved_names(self) -> None:
        """Let a forward answer a reserved name.

        Given a forward for a domain that is below home.arpa
        When a client asks for a name in that domain
        Then the DHCP server answers
        """
        self.given_upstream(dict(RECORDS))
        self.given_dhcp({("cam.lab.home.arpa", "A"): ["10.0.0.51"]})
        forwards = (
            f'[[forwards]]\nserver = "127.0.0.1:{self.dhcp.port}"\n'
            'domains = ["lab.home.arpa"]\n'
        )
        self.when_serving(config(self.upstream.port, "", forwards))
        self.ask("cam.lab.home.arpa")
        self.then_answers_are("10.0.0.51")

    def test_private_reverse_zone_answers_all_types(self) -> None:
        """Answer all types in a private reverse zone.

        Given a name below 10.in-addr.arpa that the upstream knows
        When a client asks for TXT and SOA records
        Then the server answers and the upstream gets no query
        """
        self.serve()
        self.ask("1.0.0.10.in-addr.arpa", "TXT")
        self.then_code_is("NXDOMAIN")
        self.then_upstream_count("1.0.0.10.in-addr.arpa", "TXT", 0)
        self.ask("10.in-addr.arpa", "SOA")
        assert self.reply.answer[0][0].mname.to_text() == "localhost."
        self.ask("10.in-addr.arpa", "NS")
        self.then_answers_are("localhost.")
        self.ask("10.in-addr.arpa", "PTR")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        for name in ["23.10.in-addr.arpa", "0.0.10.in-addr.arpa"]:
            self.ask(name, "PTR")
            self.then_code_is("NOERROR")
        self.ask("0.f.c.f.ip6.arpa", "TXT")
        self.then_code_is("NOERROR")
        self.then_upstream_count("10.in-addr.arpa", "SOA", 0)

    def test_private_reverse_zone_has_switches(self) -> None:
        """Send a private reverse zone to the upstream on request.

        Given a switch for one zone and a switch for all zones
        When a client asks for a TXT record in the zone
        Then the upstream answers
        """
        self.serve('private_reverse_upstream = ["10.in-addr.arpa"]')
        self.ask("1.0.0.10.in-addr.arpa", "TXT")
        self.then_answers_are('"up"')
        self._stop()
        self.serve("\n[special_domains]\nprivate_reverse = false\n")
        self.ask("1.0.0.10.in-addr.arpa", "TXT")
        self.then_answers_are('"up"')

    def test_forward_network_gets_all_types(self) -> None:
        """Send each type for an address of a forward network to its server.

        Given a forward for a network and a server that has a TXT record
        When a client asks for the TXT record of an address
        Then the server of the forward answers
        And the public upstream gets no query
        """
        self.given_upstream(dict(RECORDS))
        self.given_dhcp({("5.2.0.192.in-addr.arpa", "TXT"): ["lan"]})
        forwards = (
            f'[[forwards]]\nserver = "127.0.0.1:{self.dhcp.port}"\n'
            'networks = ["192.0.2.0/24"]\n'
        )
        self.when_serving(config(self.upstream.port, "", forwards))
        self.ask("5.2.0.192.in-addr.arpa", "TXT")
        self.then_answers_are('"lan"')
        self.then_upstream_count("5.2.0.192.in-addr.arpa", "TXT", 0)

    def test_any_gets_hinfo(self) -> None:
        """Give an HINFO record for ANY.

        Given a local name with an address
        When a client asks for ANY, with and without DO
        Then the reply has one HINFO record
        """
        self.serve()
        for do in (False, True):
            self.ask("nas.home.example", "ANY", do=do)
            self.then_code_is("NOERROR")
            self.then_answers_are('"RFC8482" ""')

    def test_no_recursion_answers_from_local_data_and_cache(self) -> None:
        """Do not ask the upstream when the client does not want recursion.

        Given a name that is in the cache and a name that is not
        When a client asks without the RD flag
        Then the first reply comes from the cache
        And the second reply is REFUSED and the upstream gets no query
        And a local name still has its answer
        """
        self.serve()
        self.ask("www.example.test")
        self.then_answers_are("192.0.2.80")
        self.ask("www.example.test", rd=False)
        self.then_answers_are("192.0.2.80")
        assert not self.reply.flags & dns.flags.RD
        self.ask("x.invalid.example", rd=False)
        self.then_code_is("REFUSED")
        self.then_upstream_count("x.invalid.example", "A", 0)
        self.ask("nas.home.example", rd=False)
        self.then_answers_are("192.0.2.10")

    def test_types_for_queries_only(self) -> None:
        """Refuse the types that only a query can have.

        Given a running server
        When a client asks for type 128 (NXNAME) or AXFR
        Then the reply is FORMERR or REFUSED
        And the upstream gets no query
        """
        self.serve()
        self.ask("nas.home.example", "TYPE128")
        self.then_code_is("FORMERR")
        self.ask("www.example.test", "TYPE128")
        self.then_code_is("FORMERR")
        self.ask("www.example.test", "AXFR")
        self.then_code_is("REFUSED")
        self.then_upstream_count("www.example.test", "TYPE128", 0)

    def serve_text(self, body: str, *, domain: str = "home.example") -> None:
        """Start an upstream and a server with the records of `body`."""
        known = {("web.apps.example", "A"): ["192.0.2.99"]}
        self.given_upstream(dict(RECORDS) | known)
        text = f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{self.upstream.port}"]
local_domain = "{domain}"

[groups.default]
{body}
"""
        self.when_serving(text)

    def test_forward_keeps_a_name_with_local_names_below(self) -> None:
        """Ask the forward before the rule for names with names below them.

        Given a forward that knows app.home.example and a local record below it
        When a client asks for the address of app.home.example
        Then the reply has the address from the DHCP server
        """
        self.given_upstream(dict(RECORDS))
        self.given_dhcp({("app.home.example", "A"): ["10.0.0.9"]})
        forwards = (
            f'[[forwards]]\nserver = "127.0.0.1:{self.dhcp.port}"\n'
            'domains = ["home.example"]\n'
            '[[records]]\nname = "x.app.home.example"\nip = "192.0.2.5"\n'
        )
        self.when_serving(config(self.upstream.port, "", forwards))
        self.ask("app.home.example")
        self.then_answers_are("10.0.0.9")
        self.ask("x.app.home.example")
        self.then_answers_are("192.0.2.5")

    def test_wildcard_stop_outside_the_local_domain(self) -> None:
        """Give no data for a name that stops a wildcard, not the upstream.

        Given a wildcard and a TXT record below it, outside the local domain
        When a client asks for the address of the TXT name
        Then the reply has no data and the upstream gets no query
        And a name below the TXT name is NXDOMAIN
        """
        self.serve_text(
            '[[records]]\nname = "*.apps.example"\nip = "192.0.2.20"\n'
            '[[records]]\nname = "web.apps.example"\ntxt = "own"\n'
            '[[records]]\nname = "_x._tcp.nas.apps.example"\ntxt = "own"\n'
        )
        for name in ("web.apps.example", "nas.apps.example"):
            self.ask(name)
            self.then_code_is("NOERROR")
            self.then_answers_are()
            self.then_upstream_count(name, "A", 0)
        self.ask("y.web.apps.example")
        self.then_code_is("NXDOMAIN")
        self.ask("other.apps.example")
        self.then_answers_are("192.0.2.20")

    def test_two_wildcards_nested(self) -> None:
        """Give no address to the domain of the nested wildcard.

        Given a wildcard for the local domain and one for a name below it
        When a client asks for the name of the second wildcard
        Then the reply has no data
        """
        self.serve_text(
            '[[records]]\nname = "*.home.example"\nip = "192.0.2.30"\n'
            '[[records]]\nname = "*.apps.home.example"\nip = "192.0.2.31"\n'
        )
        self.ask("apps.home.example")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.ask("a.apps.home.example")
        self.then_answers_are("192.0.2.31")
        self.ask("b.home.example")
        self.then_answers_are("192.0.2.30")

    def test_ds_of_home_arpa_goes_up(self) -> None:
        """Send the DS query for home.arpa to the upstream.

        Given home.arpa as local domain with a record below it
        When a client asks for the DS record of home.arpa
        Then the upstream gets the query
        """
        self.serve_text(
            '[[records]]\nname = "nas.home.arpa"\nip = "192.0.2.10"\n',
            domain="home.arpa",
        )
        self.ask("home.arpa", "DS")
        assert self.upstream.queries[("home.arpa", "DS")] == 1

    def test_reserved_names_with_local_data_below(self) -> None:
        """Give no data for a reserved name that has local names.

        Given records below home.arpa and test, and a TXT record at a name
        When a client asks for the names above the records
        Then the reply is NOERROR without data
        """
        self.test_domain_local = True
        self.serve_text(
            '[[records]]\nname = "a.b.home.arpa"\nip = "192.0.2.1"\n'
            '[[records]]\nname = "t.home.arpa"\ntxt = "x"\n'
            '[[records]]\nname = "a.b.test"\nip = "192.0.2.2"\n'
        )
        for name in ("b.home.arpa", "t.home.arpa", "b.test"):
            self.ask(name)
            self.then_code_is("NOERROR")
            self.then_answers_are()
        self.ask("c.home.arpa")
        self.then_code_is("NXDOMAIN")

    def test_cname_without_data_has_a_soa(self) -> None:
        """Add the SOA record after a local CNAME without data.

        Given a local CNAME to a local name
        When a client asks for a type that the target has not
        Then the reply has the CNAME and the SOA record
        """
        self.serve_text(
            '[[records]]\nname = "nas.home.example"\nip = "192.0.2.10"\n'
            '[[records]]\nname = "alias.home.example"\n'
            'cname = "nas.home.example"\n'
        )
        self.ask("alias.home.example", "MX")
        self.then_code_is("NOERROR")
        self.then_soa_is_in_authority()

    def test_soa_of_the_local_domain(self) -> None:
        """Answer the SOA query for the local domain.

        Given an unsigned local domain
        When a client asks for its SOA record
        Then the answer section has the record
        """
        self.serve()
        self.ask("home.example", "SOA")
        assert self.reply.answer[0].rdtype == dns.rdatatype.SOA

    def test_no_recursion_uses_the_cache_for_a_cname_target(self) -> None:
        """Use the cache for the target of a local CNAME without RD.

        Given a local CNAME to a name that is in the cache
        When a client asks without RD
        Then the reply has the CNAME and the address
        """
        self.serve_text(
            '[[records]]\nname = "out.home.example"\n'
            'cname = "www.example.test."\n'
        )
        self.ask("www.example.test")
        self.ask("out.home.example", rd=False)
        self.then_code_is("NOERROR")
        self.then_answers_are("www.example.test.", "192.0.2.80")

    def test_cname_target_stops_the_wildcard(self) -> None:
        """Stop the wildcard for the target of a local CNAME.

        Given a wildcard, a TXT record below it and CNAMEs to names there
        When a client asks for the address of the aliases
        Then the CNAME has no data, or NXDOMAIN below the TXT name
        And the upstream gets no query
        """
        self.serve_text(
            '[[records]]\nname = "*.out.example"\nip = "10.0.0.3"\n'
            '[[records]]\nname = "web.out.example"\ntxt = "own"\n'
            '[[records]]\nname = "alias2.home.example"\n'
            'cname = "web.out.example."\n'
            '[[records]]\nname = "alias3.home.example"\n'
            'cname = "y.web.out.example."\n'
        )
        self.ask("alias2.home.example")
        self.then_code_is("NOERROR")
        self.then_answers_are("web.out.example.")
        self.ask("alias3.home.example")
        self.then_code_is("NXDOMAIN")
        self.then_answers_are("y.web.out.example.")
        self.then_upstream_count("web.out.example", "A", 0)
        self.then_upstream_count("y.web.out.example", "A", 0)

    def test_reverse_names_above_a_forward_network_stay_home(self) -> None:
        """Keep the names above a forward network at home.

        Given a forward for a network inside 10.in-addr.arpa
        When a client asks for TXT or SOA records of names above the network
        Then the server answers and the upstream gets no query
        """
        self.given_upstream(dict(RECORDS))
        self.given_dhcp({})
        forwards = (
            f'[[forwards]]\nserver = "127.0.0.1:{self.dhcp.port}"\n'
            'networks = ["10.0.0.0/24"]\n'
        )
        self.when_serving(config(self.upstream.port, "", forwards))
        self.ask("0.0.10.in-addr.arpa", "TXT")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.ask("10.in-addr.arpa", "SOA")
        assert self.reply.answer[0][0].mname.to_text() == "localhost."
        self.then_upstream_count("0.0.10.in-addr.arpa", "TXT", 0)
        self.then_upstream_count("10.in-addr.arpa", "SOA", 0)

    def test_alias_queries_have_no_soa(self) -> None:
        """Give no SOA record for a CNAME or ANY query of an alias.

        Given a local alias
        When a client asks for CNAME or ANY of it
        Then the reply has the CNAME record and no authority
        And a CNAME query for a name without an alias gets an SOA record
        """
        self.serve_text(
            '[[records]]\nname = "nas.home.example"\nip = "192.0.2.10"\n'
            '[[records]]\nname = "alias.home.example"\n'
            'cname = "nas.home.example"\n'
        )
        for kind in ("CNAME", "ANY"):
            self.ask("alias.home.example", kind)
            self.then_code_is("NOERROR")
            self.then_no_authority()
        # A name without an alias has no CNAME record: a negative reply.
        self.ask("nas.home.example", "CNAME")
        self.then_answers_are()
        self.then_soa_is_in_authority()

    def test_soa_of_the_domain_with_a_forward(self) -> None:
        """Answer the SOA query for the local domain, also with a forward.

        Given a forward for the local domain
        When a client asks for the SOA record of the domain
        Then the answer section has the record
        """
        self.serve(dhcp=True)
        self.ask("home.example", "SOA")
        assert self.reply.answer[0].rdtype == dns.rdatatype.SOA
