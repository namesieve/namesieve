"""Scenarios of the serve command."""

import signal
import socket
import time

import dns.flags
import dns.message
import dns.query
import dns.rcode
import pytest

from server.server_base_test_case import ServerBaseTestCase

RECORDS = {
    ("www.example.test", "A"): ["192.0.2.80"],
    ("www.example.test", "AAAA"): ["2001:db8::80"],
    ("ads.example.com", "A"): ["192.0.2.66"],
    ("big.example.test", "A"): [f"192.0.2.{n}" for n in range(1, 60)],
}


def config(upstream: int, listen: str = '"127.0.0.1:0"') -> str:
    """Return a config with a block list for the default group."""
    return f"""
[dns]
listen = [{listen}]
upstreams = ["127.0.0.1:{upstream}"]

[groups.default]
[groups.adults]

[[clients]]
match = "127.0.0.2"
groups = ["adults"]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]

[[records]]
name = "nas.home.example"
ip = "192.0.2.10"
"""


class TestServe(ServerBaseTestCase):
    """The serve command answers DNS queries."""

    def serve(self) -> None:
        """Start an upstream and the server."""
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port))

    def test_forward(self) -> None:
        """Forward a query that nothing blocks.

        Given an upstream that knows a name
        When a client asks for the name
        Then the reply has the address of the upstream
        And recursion is available
        """
        self.serve()
        self.when_query("www.example.test")
        self.then_code_is("NOERROR")
        self.then_answers_are("192.0.2.80")
        assert self.reply.flags & dns.flags.RA

    def test_cache(self) -> None:
        """Answer the second query from the cache.

        Given a name that was asked before
        When a client asks for it again in another case
        Then the reply has the same address
        And the upstream got one query
        """
        self.serve()
        self.when_query("www.example.test")
        self.when_query("WWW.Example.Test")
        self.then_answers_are("192.0.2.80")
        self.then_upstream_count("www.example.test", "A", 1)

    def test_cache_by_type(self) -> None:
        """Keep the types of a name apart.

        Given a name that was asked for its A record
        When a client asks for its AAAA record
        Then the reply has the AAAA address
        """
        self.serve()
        self.when_query("www.example.test")
        self.when_query("www.example.test", "AAAA")
        self.then_answers_are("2001:db8::80")

    def test_nxdomain(self) -> None:
        """Pass on and cache a name that does not exist.

        Given a name that the upstream does not know
        When a client asks for it two times
        Then the reply is NXDOMAIN with the SOA record
        And the upstream got one query
        """
        self.serve()
        self.when_query("none.example.test")
        self.when_query("none.example.test")
        self.then_code_is("NXDOMAIN")
        assert self.reply.authority[0].name.to_text() == "example."
        self.then_upstream_count("none.example.test", "A", 1)

    def test_no_data(self) -> None:
        """Pass on a name that has no record of a type.

        Given a name that has only an A record
        When a client asks for its AAAA record
        Then the reply is NOERROR without answers
        """
        self.serve()
        self.when_query("ads.other.example.test", "AAAA")
        self.when_query("big.example.test", "AAAA")
        self.then_code_is("NOERROR")
        self.then_answers_are()

    def test_blocked(self) -> None:
        """Reply with the null address for a blocked name.

        Given a block list with ||example.com^
        When a client asks for a name below example.com
        Then the address is 0.0.0.0 or ::
        And the upstream gets no query
        """
        self.serve()
        self.when_query("ads.example.com")
        self.then_answers_are("0.0.0.0")
        assert self.reply.answer[0].ttl == 2
        self.when_query("ads.example.com", "AAAA")
        self.then_answers_are("::")
        self.when_query("ads.example.com", "MX")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.then_upstream_count("ads.example.com", "A", 0)
        self.then_upstream_count("ads.example.com", "MX", 0)

    def test_client_group(self) -> None:
        """Use the groups of the source address.

        Given a block list for the default group only
        When a client of another group asks for a listed name
        Then the query goes to the upstream
        """
        self.serve()
        self.when_query("ads.example.com", source="127.0.0.2")
        self.then_answers_are("192.0.2.66")

    def test_special_domain(self) -> None:
        """Tell Firefox not to use DoH.

        Given the default switches
        When a client asks for the canary domain
        Then the reply is NXDOMAIN
        """
        self.serve()
        self.when_query("use-application-dns.net")
        self.then_code_is("NXDOMAIN")

    def test_local_record(self) -> None:
        """Answer a local record without the upstream.

        Given a record for nas.home.example
        When a client asks for its A and AAAA records
        Then the A reply has the address
        And the AAAA reply has no answers
        """
        self.serve()
        self.when_query("NAS.home.example")
        self.then_answers_are("192.0.2.10")
        assert self.reply.flags & dns.flags.AA
        self.when_query("nas.home.example", "AAAA")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        self.then_upstream_count("nas.home.example", "A", 0)

    def test_tcp(self) -> None:
        """Answer over TCP.

        Given a running server
        When a client asks over TCP
        Then the reply has the address
        """
        self.serve()
        self.when_query("www.example.test", tcp=True)
        self.then_answers_are("192.0.2.80")

    def test_large_answer(self) -> None:
        """Fit a large answer to the client.

        Given an answer that is larger than 512 bytes
        When a client asks without and with a larger UDP size
        Then only the first reply is truncated
        """
        self.serve()
        self.when_query("big.example.test")
        assert self.reply.flags & dns.flags.TC
        self.when_query("big.example.test", payload=4096)
        assert not self.reply.flags & dns.flags.TC
        self.then_answers_are(*RECORDS[("big.example.test", "A")])

    def test_upstream_down(self) -> None:
        """Fail a query when no upstream answers.

        Given an upstream port that nothing listens on
        When a client asks for a name
        Then the reply is SERVFAIL
        """
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unused:
            unused.bind(("127.0.0.1", 0))
            port = unused.getsockname()[1]
        self.when_serving(config(port))
        self.when_query("www.example.test")
        self.then_code_is("SERVFAIL")

    def test_two_address_families(self) -> None:
        """Listen on IPv4 and IPv6 with the same port.

        Given a config with 0.0.0.0 and [::] on one port
        When the server starts
        Then it answers over both
        """
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unused:
            unused.bind(("0.0.0.0", 0))
            port = unused.getsockname()[1]
        self.given_upstream(RECORDS)
        listen = f'"0.0.0.0:{port}", "[::]:{port}"'
        self.when_serving(config(self.upstream.port, listen), listeners=2)
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.80")
        self.when_query("www.example.test", server="::1", source="::1")
        self.then_answers_are("192.0.2.80")

    def test_stop(self) -> None:
        """Stop without an error on SIGTERM.

        Given a running server
        When it gets SIGTERM
        Then the exit code is 0
        """
        self.serve()
        self.server.send_signal(signal.SIGTERM)
        assert self.server.wait(timeout=10) == 0

    def test_needs_upstream(self) -> None:
        """Do not start without an upstream.

        Given a config without upstreams
        When the user starts the server
        Then the exit code is 1
        """
        self.given_config(
            '[groups.default]\n[dns]\nlisten = ["127.0.0.1:0"]\n'
        )
        self.when_run("serve", "config.toml")
        self.then_exit_code(1)
        self.then_error_has("dns.upstreams")

    def test_needs_listen_address(self) -> None:
        """Do not start without an address.

        Given a config without listen addresses
        When the user starts the server
        Then the exit code is 1
        """
        self.given_config(
            '[groups.default]\n[dns]\nupstreams = ["192.0.2.1"]\n'
        )
        self.when_run("serve", "config.toml")
        self.then_exit_code(1)
        self.then_error_has("dns.listen")

    def test_forward_limit(self) -> None:
        """Refuse a query when 150 queries wait for the upstream.

        Given an upstream that does not reply
        When 200 queries arrive at once
        Then 50 replies are REFUSED at once
        """
        self.serve()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            for number in range(200):
                query = dns.message.make_query(f"silent{number}.test", "A")
                client.sendto(query.to_wire(), ("127.0.0.1", self.ports[0]))
            client.settimeout(2)
            codes = []
            try:
                while True:
                    reply = dns.message.from_wire(client.recv(4096))
                    codes.append(reply.rcode())
            except TimeoutError:
                pass
        assert codes == [dns.rcode.REFUSED] * 50

    def test_forward_limit_of_one_client(self) -> None:
        """Refuse a query above the limit of 100 for one client.

        Given an upstream that does not reply
        When a client that is not on loopback sends 120 queries at once
        Then 20 replies are REFUSED at once
        """
        try:
            address = socket.gethostbyname(socket.gethostname())
        except socket.gaierror:
            # A restricted sandbox cannot resolve the host name.
            address = "127.0.0.1"
        if address.startswith("127."):
            pytest.skip("the host has no address except loopback")
        self.given_upstream(RECORDS)
        text = config(self.upstream.port, '"0.0.0.0:0"')
        self.when_serving(text)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind((address, 0))
            for number in range(120):
                query = dns.message.make_query(f"silent{number}.test", "A")
                client.sendto(query.to_wire(), (address, self.ports[0]))
            client.settimeout(2)
            codes = []
            try:
                while True:
                    reply = dns.message.from_wire(client.recv(4096))
                    codes.append(reply.rcode())
            except TimeoutError:
                pass
        assert codes == [dns.rcode.REFUSED] * 20

    def test_forward_limit_survives_a_reload(self) -> None:
        """Keep the count of waiting queries across a reload.

        Given 100 queries that wait for the upstream
        When the server reloads and 100 more queries arrive
        Then 50 replies are REFUSED at once
        """
        self.serve()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            for number in range(100):
                query = dns.message.make_query(f"silent{number}.test", "A")
                client.sendto(query.to_wire(), ("127.0.0.1", self.ports[0]))
            time.sleep(0.5)
            self.server.send_signal(signal.SIGHUP)
            self.then_server_logs("config reloaded")
            for number in range(100, 200):
                query = dns.message.make_query(f"silent{number}.test", "A")
                client.sendto(query.to_wire(), ("127.0.0.1", self.ports[0]))
            client.settimeout(2)
            codes = []
            try:
                while True:
                    reply = dns.message.from_wire(client.recv(4096))
                    codes.append(reply.rcode())
            except TimeoutError:
                pass
        assert codes == [dns.rcode.REFUSED] * 50

    def test_upstream_error(self) -> None:
        """Do not pass an upstream error code to the client.

        Given an upstream that replies FORMERR
        When a client asks for a name
        Then the reply is SERVFAIL
        """
        self.serve()
        self.when_query("formerr.example.test")
        self.then_code_is("SERVFAIL")

    def test_edns_version(self) -> None:
        """Refuse an EDNS version that is not known.

        Given a running server
        When a client sends a query with EDNS version 1
        Then the reply is BADVERS with EDNS version 0
        """
        self.serve()
        query = dns.message.make_query("www.example.test", "A")
        query.use_edns(edns=1)
        self.reply = dns.query.udp(
            query, "127.0.0.1", port=self.ports[0], timeout=20
        )
        self.then_code_is("BADVERS")
        assert self.reply.edns == 0
        self.then_upstream_count("www.example.test", "A", 0)

    def test_private_reverse_lookup(self) -> None:
        """Keep reverse lookups of private addresses at home.

        Given a running server
        When a client asks for the name of a private address
        Then the reply is NXDOMAIN
        And the upstream gets no query
        """
        self.serve()
        self.when_query("1.1.168.192.in-addr.arpa", "PTR")
        self.then_code_is("NXDOMAIN")
        assert self.reply.flags & dns.flags.AA
        self.then_upstream_count("1.1.168.192.in-addr.arpa", "PTR", 0)

    def test_public_reverse_lookup(self) -> None:
        """Forward reverse lookups of public addresses.

        Given a running server
        When a client asks for the name of a public address
        Then the upstream gets the query
        """
        self.serve()
        self.when_query("8.8.8.8.in-addr.arpa", "PTR")
        self.then_upstream_count("8.8.8.8.in-addr.arpa", "PTR", 1)

    def test_checking_disabled_skips_cache(self) -> None:
        """Do not share the answer of a CD query.

        Given a client that asks with the CD flag
        When another client asks for the same name
        Then the upstream gets a second query
        """
        self.serve()
        self.when_query("www.example.test", cd=True)
        self.when_query("www.example.test")
        self.then_upstream_count("www.example.test", "A", 2)

    def serve_short_ttl(self, extra: str = "") -> None:
        """Start a server whose cache entries expire after one second."""
        self.given_upstream(dict(RECORDS))
        self.upstream.ttl = 1
        text = config(self.upstream.port)
        self.when_serving(text.replace("[dns]\n", f"[dns]\n{extra}\n"))
        self.when_query("www.example.test")

    def when_address_changes(self, after: float) -> None:
        """Give the name a new address and wait."""
        self.upstream.records[("www.example.test", "A")] = ["192.0.2.81"]
        time.sleep(after)

    def test_expired_answer_and_refresh(self) -> None:
        """Answer from an expired entry and refresh it.

        Given an answer in the cache that has expired
        When a client asks for the name again
        Then the reply is the old address with a TTL of 30
        And a later reply has the new address
        """
        self.serve_short_ttl()
        self.when_address_changes(after=2)
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.80")
        assert self.reply.answer[0].ttl == 30
        deadline = time.monotonic() + 10
        while self.reply.answer[0][0].to_text() != "192.0.2.81":
            assert time.monotonic() < deadline, "no refresh"
            time.sleep(0.05)
            self.when_query("www.example.test")

    def test_expired_answer_does_not_wait(self) -> None:
        """Do not let the client wait for the upstream.

        Given an expired answer and an upstream that is silent
        When a client asks for the name two times
        Then each reply has the old address at once
        And the upstream got only one refresh query
        """
        self.serve_short_ttl()
        self.upstream.silent = True
        time.sleep(2)
        start = time.monotonic()
        self.when_query("www.example.test")
        self.when_query("www.example.test")
        assert time.monotonic() - start < 1
        self.then_answers_are("192.0.2.80")
        time.sleep(0.2)
        self.then_upstream_count("www.example.test", "A", 2)

    @pytest.mark.parametrize("limit, wait", [(0, 2), (1, 3)])
    def test_no_expired_answer(self, limit: int, wait: int) -> None:
        """Do not use an entry that is past the limit.

        Given `serve_stale_seconds` of 0, or of 1 and an older entry
        When a client asks for the name again
        Then the reply has the new address
        """
        self.serve_short_ttl(f"serve_stale_seconds = {limit}")
        self.when_address_changes(after=wait)
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.81")
