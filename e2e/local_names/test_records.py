"""Scenarios of the CNAME, TXT, SRV, wildcard and other records."""

import dns.flags
import dns.rdata
import pytest

from local_names.local_names_base_test_case import LocalNamesBaseTestCase

RECORDS = {
    ("outside.example.net", "A"): ["192.0.2.50"],
    ("ads.example.com", "A"): ["192.0.2.66"],
}

LOCAL = """
[[records]]
name = "nas.home.example"
ip = "192.0.2.10"

[[records]]
name = "files.home.example"
cname = "nas.home.example"

[[records]]
name = "docs.home.example"
cname = "Files.home.example."

[[records]]
name = "search.home.example"
cname = "outside.example.net"

[[records]]
name = "ads.home.example"
cname = "ads.example.com"

[[records]]
name = "*.apps.example"
ip = "192.0.2.20"

[[records]]
name = "*.dev.apps.example"
ip = "192.0.2.30"

[[records]]
name = "fixed.apps.example"
ip = "192.0.2.21"

[[records]]
name = "note.home.example"
txt = "first"

[[records]]
name = "note.home.example"
txt = "second"

[[records]]
name = "_sip._tcp.home.example"
srv = { priority = 10, weight = 5, port = 5060, target = "nas.home.example" }
"""

SHA = "0123456789abcdef" * 4

ZONE = f"""
[[records]]
name = "home.example"
mx = "10 mail.home.example."

[[records]]
name = "home.example"
caa = '0 issue "ca.example"'

[[records]]
name = "web.home.example"
https = '1 . alpn="h2,h3" port=8443 ipv4hint=192.0.2.10'

[[records]]
name = "_8443._foo.home.example"
svcb = "0 web.home.example."

[[records]]
name = "_443._tcp.web.home.example"
tlsa = "3 1 1 {SHA}"

[[records]]
name = "web.home.example"
sshfp = "4 2 {SHA}"
"""


def config(upstream: int, records: str = LOCAL) -> str:
    """Return a config with local records and a list that blocks."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
local_domain = "home.example"

[groups.default]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]
{records}
"""


class TestRecords(LocalNamesBaseTestCase):
    """Local records of the types that the config can have."""

    def serve(self) -> None:
        """Start an upstream and the server."""
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port))

    def then_reply_is(self, *records: str) -> None:
        """Check all answer records, each as `owner type data`."""
        found = [
            f"{rrset.name} {rrset.rdtype.name} {data.to_text()}"
            for rrset in self.reply.answer
            for data in rrset
        ]
        assert sorted(found) == sorted(records)

    def test_cname_chain(self) -> None:
        """Follow local CNAME records to an address.

        Given a CNAME record to another CNAME record to an address
        When a client asks for the address
        Then the reply has both CNAME records and the address
        """
        self.serve()
        self.when_query("docs.home.example")
        self.then_reply_is(
            "docs.home.example. CNAME files.home.example.",
            "files.home.example. CNAME nas.home.example.",
            "nas.home.example. A 192.0.2.10",
        )
        self.when_query("docs.home.example", "CNAME")
        self.then_reply_is("docs.home.example. CNAME files.home.example.")

    def test_cname_to_an_outside_name(self) -> None:
        """Resolve the target of a CNAME record at the upstream.

        Given a CNAME record to a name of the internet
        When a client asks for the address
        Then the reply has the CNAME record and the upstream address
        And a block list does not apply to the target
        """
        self.serve()
        self.when_query("search.home.example")
        self.then_reply_is(
            "search.home.example. CNAME outside.example.net.",
            "outside.example.net. A 192.0.2.50",
        )
        self.when_query("ads.home.example")
        self.then_reply_is(
            "ads.home.example. CNAME ads.example.com.",
            "ads.example.com. A 192.0.2.66",
        )

    def test_wildcard(self) -> None:
        """Answer all names below a wildcard record.

        Given wildcard records and one record for a name below them
        When clients ask for names below the domain
        Then the exact record wins, then the nearest wildcard
        And the domain itself has no record
        """
        self.serve()
        self.when_query("web.apps.example")
        self.then_reply_is("web.apps.example. A 192.0.2.20")
        self.when_query("a.b.apps.example")
        self.then_reply_is("a.b.apps.example. A 192.0.2.20")
        self.when_query("x.dev.apps.example")
        self.then_reply_is("x.dev.apps.example. A 192.0.2.30")
        self.when_query("fixed.apps.example")
        self.then_reply_is("fixed.apps.example. A 192.0.2.21")
        self.when_query("apps.example")
        self.then_code_is("NXDOMAIN")
        self.when_query("web.apps.example", "AAAA")
        self.then_code_is("NOERROR")
        self.then_reply_is()

    def test_txt_and_srv(self) -> None:
        """Answer TXT and SRV records.

        Given two TXT records and one SRV record
        When a client asks for them
        Then the reply has each record
        And another type of the name has no data
        """
        self.serve()
        self.when_query("note.home.example", "TXT")
        self.then_reply_is(
            'note.home.example. TXT "first"',
            'note.home.example. TXT "second"',
        )
        self.when_query("_sip._tcp.home.example", "SRV")
        self.then_reply_is(
            "_sip._tcp.home.example. SRV 10 5 5060 nas.home.example."
        )
        self.when_query("note.home.example")
        self.then_code_is("NOERROR")
        self.then_reply_is()

    @pytest.mark.parametrize(
        "name, kind, data",
        [
            ("home.example", "MX", "10 mail.home.example."),
            ("home.example", "CAA", '0 issue "ca.example"'),
            (
                "web.home.example",
                "HTTPS",
                '1 . alpn="h2,h3" port="8443" ipv4hint="192.0.2.10"',
            ),
            ("_8443._foo.home.example", "SVCB", "0 web.home.example."),
            ("_443._tcp.web.home.example", "TLSA", f"3 1 1 {SHA}"),
            ("web.home.example", "SSHFP", f"4 2 {SHA}"),
        ],
    )
    def test_zone_records(self, name: str, kind: str, data: str) -> None:
        """Answer records that the config gives in zone file form.

        Given MX, CAA, HTTPS, SVCB, TLSA and SSHFP records
        When a client asks for one of them
        Then the reply has that record
        And the address of the name has no data, not an error
        """
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port, ZONE))
        self.when_query(name, kind)
        found = [(r.rdtype.name, d) for r in self.reply.answer for d in r]
        expected = dns.rdata.from_text("IN", kind, data)
        assert found == [(kind, expected)]
        self.when_query(name)
        self.then_code_is("NOERROR")
        self.then_reply_is()

    def test_parameters_in_any_order(self) -> None:
        """Accept the parameters of an HTTPS record in any order.

        Given an HTTPS record with the port before the protocol
        When a client asks for it
        Then the reply has both parameters
        """
        record = (
            '[[records]]\nname = "web.home.example"\n'
            'https = "1 . port=8443 alpn=h2"\n'
        )
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port, record))
        self.when_query("web.home.example", "HTTPS")
        ((data,),) = self.reply.answer
        expected = '1 . alpn="h2" port="8443"'
        assert data == dns.rdata.from_text("IN", "HTTPS", expected)

    def test_long_txt(self) -> None:
        """Split a long TXT value into strings.

        Given a TXT value of 300 characters
        When a client asks for it
        Then the record has two strings with the full value
        """
        value = "k" * 300
        record = f'[[records]]\nname = "key.home.example"\ntxt = "{value}"\n'
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port, record))
        self.when_query("key.home.example", "TXT")
        (data,) = self.reply.answer[0]
        assert b"".join(data.strings) == value.encode()
        assert len(data.strings) == 2

    @pytest.mark.parametrize(
        "records, error",
        [
            ('name = "a.example"', "set exactly one value"),
            (
                'name = "a.example"\nip = "192.0.2.1"\ntxt = "x"',
                "set exactly one value",
            ),
            (
                'name = "a.example"\ncname = "b.example"\n'
                '[[records]]\nname = "a.example"\nip = "192.0.2.1"',
                "a CNAME record must be the only record of its name",
            ),
            (
                'name = "a.example"\ncname = "b.example"\n'
                '[[records]]\nname = "b.example"\ncname = "a.example"',
                "CNAME loop",
            ),
            (
                'name = "*.a.example"\ncname = "b.a.example"',
                "CNAME loop",
            ),
            ('name = "*"\nip = "192.0.2.1"', "records:"),
            (
                'name = "*.168.192.in-addr.arpa"\nip = "192.0.2.1"',
                "no wildcard under `arpa`",
            ),
            ('name = "a.example"\nmx = "10"', "not a valid `mx`"),
            (
                'name = "a.example"\nmx = "1 b.example. c.example."',
                "not a valid `mx`",
            ),
            ('name = "a.example"\nsshfp = "4"', "not a valid `sshfp`"),
            (
                'name = "a.example"\nhttps = "1 . alpn=h2 alpn=h3"',
                "not a valid `https`",
            ),
            (
                'name = "a.example"\nsvcb = "1 . alpn="',
                "not a valid `svcb`",
            ),
            (
                'name = "a.example"\ncaa = \'0 is-sue "x"\'',
                "CAA tag",
            ),
            (
                'name = "a.example"\ncaa = "0 issue ca.example;a=b"',
                "put it in quotes",
            ),
            (
                'name = "a.example"\nmx = "10 mail.example. ; backup"',
                "put it in quotes",
            ),
            (
                'name = "a.example"\ntlsa = "3 0 0 ' + "ab" * 9000 + '"',
                "has at most",
            ),
            (
                'name = "a.example"\ncaa = \'0 issue "ca.example" x\'',
                "not a valid `caa`",
            ),
            (
                'name = "a.example"\nhttps = "1 . mandatory=alpn port=1"',
                "has no `alpn`",
            ),
            (
                'name = "a.example"\nsvcb = "1 . mandatory=mandatory"',
                "in its own list",
            ),
            (
                'name = "a.example"\nmx = "0 ."\n'
                '[[records]]\nname = "a.example"\nmx = "10 b.example."',
                "null MX record must be the only",
            ),
            (
                'name = "a.example"\nhttps = "0 b.example. port=443"',
                "priority 0 takes no parameters",
            ),
            (
                'name = "a.example"\ncname = "b.example"\n'
                '[[records]]\nname = "a.example"\nmx = "1 c.example."',
                "a CNAME record must be the only record of its name",
            ),
        ],
    )
    def test_records_that_are_not_valid(
        self, records: str, error: str
    ) -> None:
        """Reject records that cannot work.

        Given records with a mistake
        When the user checks the config
        Then the error tells what is wrong
        """
        self.given_config(f"[groups.default]\n[[records]]\n{records}\n")
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        self.then_error_has(error)

    def test_outside_target_flags(self) -> None:
        """Report the upstream part of a CNAME reply as an upstream reply.

        Given a CNAME record to a name of the internet
        When a client asks for the address
        Then the reply is not authoritative
        And the query log shows that the query went upstream
        """
        self.serve()
        self.when_query("search.home.example")
        assert not self.reply.flags & dns.flags.AA
        assert '"result":"forwarded"' in self.query_log.get(timeout=5)
        self.when_query("files.home.example")
        assert self.reply.flags & dns.flags.AA

    def test_txt_does_not_hide_addresses(self) -> None:
        """Keep the other types of a name that has only TXT records.

        Given a TXT record for a name of the internet and one at home
        When a client asks for the address of each name
        Then the upstream answers the internet name
        And the home name has no data, not an error
        """
        records = "".join(
            f'[[records]]\nname = "{name}"\ntxt = "note"\n'
            for name in ("outside.example.net", "note.home.example")
        )
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port, records))
        self.when_query("outside.example.net")
        self.then_answers_are("192.0.2.50")
        self.when_query("outside.example.net", "TXT")
        self.then_reply_is('outside.example.net. TXT "note"')
        self.when_query("note.home.example")
        self.then_code_is("NOERROR")
        self.then_reply_is()
