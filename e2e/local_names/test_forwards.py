"""Scenarios of the forwards of LAN names to the DHCP server."""

import signal
import time
import urllib.request

import dns.reversename
import pytest

from local_names.local_names_base_test_case import LocalNamesBaseTestCase
from stubs.pihole_server import StubPihole

OWNER = "02:00:00:00:00:01"
GUEST = "02:00:00:00:00:02"

RECORDS = {("www.example.test", "A"): ["192.0.2.80"]}
DHCP = {
    ("cam.home.example", "A"): ["10.0.0.50"],
    ("wpad.home.example", "A"): ["10.0.0.66"],
    ("printer.lab.example", "A"): ["10.0.0.67"],
    ("bad.home.example", "A"): ["10.0.0.68"],
    ("nas.home.example", "A"): ["10.0.0.69"],
    ("70.100.51.198.in-addr.arpa", "PTR"): ["cam.home.example."],
    ("nas2.home.example", "A"): ["10.0.0.99"],
    ("77.2.0.192.in-addr.arpa", "PTR"): ["nas2.home.example."],
    ("10.2.0.192.in-addr.arpa", "PTR"): ["other.home.example."],
}
FORWARDS = """
[[forwards]]
server = "127.0.0.1:{port}"
domains = ["home.example", "lab.example"]
networks = ["198.51.100.64/26", "192.0.2.0/24"]
"""


def config(upstream: int, dhcp: int | None = None, extra: str = "") -> str:
    """Return a config with a local domain, and forwards if there is a port."""
    forwards = FORWARDS.format(port=dhcp) if dhcp else ""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
local_domain = "home.example"

[metrics]
listen = "127.0.0.1:0"

[groups.default]
{forwards}
[[records]]
name = "nas.home.example"
ip = "192.0.2.10"

[[records]]
name = "printer.lab.example"
txt = "kept"

[[rules]]
action = "deny"
exact = "bad.home.example"
groups = ["default"]
{extra}
"""


class TestForwards(LocalNamesBaseTestCase):
    """The DHCP server answers the LAN names and the private PTR queries."""

    @pytest.fixture(autouse=True)
    def pihole_server(self):
        """Serve the Pi-hole API for each scenario."""
        self.pihole = StubPihole()
        yield
        self.pihole.stop()

    def serve(self, *, tcp: bool = False) -> None:
        """Start an upstream, a DHCP server and the server."""
        self.given_upstream(RECORDS)
        self.given_dhcp(dict(DHCP), tcp=tcp)
        self.when_serving(config(self.upstream.port, self.dhcp.port))

    def reverse(self, address: str) -> None:
        """Send a PTR query for an address."""
        self.when_query(dns.reversename.from_address(address).to_text(), "PTR")

    def then_dhcp_count(self, name: str, kind: str, count: int) -> None:
        """Check how often the DHCP server got a query."""
        assert self.dhcp.queries[(name, kind)] == count

    def then_upstream_got_nothing(self) -> None:
        """Check that no query went to the upstream."""
        assert not self.upstream.queries

    def then_metric(self, line: str) -> None:
        """Wait for a line of the metrics page."""
        url = next(x for x in self.server_log if x.startswith("metrics on "))
        end = time.monotonic() + 5
        while True:
            with urllib.request.urlopen(url.split()[-1], timeout=5) as page:
                lines = page.read().decode().splitlines()
            if line in lines:
                return
            assert time.monotonic() < end, lines
            time.sleep(0.1)

    def test_lan_name(self) -> None:
        """Send a name of a forwarded domain to the DHCP server.

        Given a forward for home.example
        When a client asks for a name that no record has
        Then the reply has the private address from the DHCP server
        And the upstream got no query
        """
        self.serve()
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")
        self.then_dhcp_count("cam.home.example", "A", 1)
        self.then_upstream_got_nothing()

    def test_server_that_changes_the_case(self) -> None:
        """Send the name to a DHCP server as it is.

        Given a DHCP server that has only UDP and answers in lower case
        When a client asks for a name of a forward
        Then the reply has the address, and the server got one query
        And the name had no random case
        """
        self.serve()
        self.dhcp.fold = True
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")
        assert self.dhcp.raw_names == ["cam.home.example"]

    def test_plain_name(self) -> None:
        """Add the local domain to a name without a dot.

        Given a forward for the local domain
        When a client asks for the name cam
        Then the DHCP server gets the name with the local domain
        And the reply has the name of the query
        """
        self.serve()
        self.when_query("cam")
        self.then_answers_are("10.0.0.50")
        assert self.reply.answer[0].name.to_text() == "cam."
        self.then_dhcp_count("cam.home.example", "A", 1)
        self.then_upstream_got_nothing()

    def test_unknown_name(self) -> None:
        """Keep an unknown name away from the upstream.

        Given a forward for home.example
        When a client asks for a name that the DHCP server does not know
        Then the reply is NXDOMAIN from the DHCP server
        And the upstream got no query
        """
        self.serve()
        self.when_query("none.home.example")
        self.then_code_is("NXDOMAIN")
        self.then_dhcp_count("none.home.example", "A", 1)
        self.then_upstream_got_nothing()

    def test_pointer(self) -> None:
        """Send the PTR query of a forwarded network to the DHCP server.

        Given a forward with the network 198.51.100.64/26
        When a client asks for an address in the network and one outside it
        Then the DHCP server answers the first one
        And the second one is NXDOMAIN without a query to a server
        """
        self.serve()
        self.reverse("198.51.100.70")
        self.then_answers_are("cam.home.example.")
        self.reverse("198.51.100.10")
        self.then_code_is("NXDOMAIN")
        assert sum(self.dhcp.queries.values()) == 1
        self.then_upstream_got_nothing()

    def test_local_data_wins(self) -> None:
        """Answer from a local record before the forward.

        Given a local record that the DHCP server also has
        When a client asks for the name and for the PTR record of its address
        Then the reply is from the record
        And the DHCP server got no query
        """
        self.serve()
        self.when_query("nas.home.example")
        self.then_answers_are("192.0.2.10")
        self.reverse("192.0.2.10")
        self.then_answers_are("nas.home.example.")
        assert not self.dhcp.queries

    def test_names_that_the_lease_rules_refuse(self) -> None:
        """Keep a name that the lease rules refuse from the DHCP server.

        Given a DHCP server that has wpad and a name that a record keeps
        When a client asks for wpad and for the other name
        Then wpad is NXDOMAIN
        And the name of the record has no data
        And the DHCP server got no query
        """
        self.serve()
        for name in ["wpad.home.example", "wpad"]:
            self.when_query(name)
            self.then_code_is("NXDOMAIN")
        self.when_query("printer.lab.example")
        self.then_code_is("NOERROR")
        self.then_answers_are()
        assert not self.dhcp.queries
        self.then_upstream_got_nothing()

    def test_reserved_name_of_an_offline_device(self) -> None:
        """Keep the name of a reservation from a guest.

        Given a reservation with a name and no address, and a guest lease
        And the guest uses the name, and the DHCP server has it
        When a client asks for the name and for the PTR record of the guest
        Then each reply is NXDOMAIN
        And the DHCP server got no query
        """
        self.pihole.reservations = [f"{OWNER},nas2"]
        self.pihole.lease("192.0.2.77", GUEST, "nas2")
        self.given_upstream(RECORDS)
        self.given_dhcp(dict(DHCP))
        leases = f'[leases]\nsource = "pihole"\nurl = "{self.pihole.url}"\n'
        self.when_serving(config(self.upstream.port, self.dhcp.port, leases))
        for name in ["nas2.home.example", "nas2"]:
            self.when_query(name)
            self.then_code_is("NXDOMAIN")
        self.reverse("192.0.2.77")
        self.then_code_is("NXDOMAIN")
        assert not self.dhcp.queries

    def test_block_decision(self) -> None:
        """Apply a block decision before the forward.

        Given a deny rule for a name that the DHCP server has
        When a client asks for the name
        Then the reply has the null address
        And the DHCP server got no query
        """
        self.serve()
        self.when_query("bad.home.example")
        self.then_answers_are("0.0.0.0")
        assert not self.dhcp.queries

    def test_dead_server(self) -> None:
        """Reply NXDOMAIN when the DHCP server is down.

        Given a DHCP server that is stopped
        When a client asks for a LAN name
        Then the reply is NXDOMAIN, as without a forward
        And the upstream got no query
        And the metrics count a LAN failure, not a failed upstream
        """
        self.serve()
        self.dhcp.stop()
        self.when_query("cam.home.example")
        self.then_code_is("NXDOMAIN")
        self.then_upstream_got_nothing()
        self.then_metric(
            'namesieve_queries_total{type="A",result="lan_failed"} 1'
        )
        assert "failed" not in self.result_values()

    def test_silent_server(self) -> None:
        """Do not make clients wait for a DHCP server that is silent.

        Given a DHCP server that does not reply
        When a client asks for 20 LAN names
        Then each reply is NXDOMAIN
        And all replies together take less than 4 seconds
        And only the first name went to the DHCP server
        And the server gets queries again after the pause
        """
        self.serve()
        self.dhcp.silent = True
        started = time.monotonic()
        for number in range(20):
            self.when_query(f"host{number}.home.example")
            self.then_code_is("NXDOMAIN")
        assert time.monotonic() - started < 4
        names = {name for name, kind in self.dhcp.queries if kind == "A"}
        assert names == {"host0.home.example"}
        self.then_server_logs("is down")
        self.dhcp.silent = False
        time.sleep(10.5)
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")

    def test_silent_for_one_name(self) -> None:
        """Continue to ask a DHCP server that is silent for one name.

        Given a DHCP server that does not reply for one name
        When a client asks for this name and then for a different one
        Then the first reply is NXDOMAIN
        And the second one has the address from the DHCP server
        """
        self.serve()
        self.when_query("silent.home.example")
        self.then_code_is("NXDOMAIN")
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")

    def test_lost_packet(self) -> None:
        """Ask again after a lost packet, also after many unknown names.

        Given a DHCP server that replied NXDOMAIN for 40 names
        When the first packet of the next name gets lost
        Then the reply has the address from the DHCP server
        """
        self.serve()
        for number in range(40):
            self.when_query(f"host{number}.home.example")
            self.then_code_is("NXDOMAIN")
        self.dhcp.lose = 1
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")
        assert self.dhcp.lose == 0

    def test_error_of_one_name(self) -> None:
        """Continue to ask a DHCP server that has an error for one name.

        Given a DHCP server that replies FORMERR for one name
        When a client asks for this name and then for a different one
        Then the first reply is NXDOMAIN
        And the second one has the address from the DHCP server
        """
        self.serve()
        self.when_query("formerr.home.example")
        self.then_code_is("NXDOMAIN")
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")

    def result_values(self) -> list[str]:
        """Return the result labels of the metrics page."""
        url = next(x for x in self.server_log if x.startswith("metrics on "))
        with urllib.request.urlopen(url.split()[-1], timeout=5) as page:
            lines = page.read().decode().splitlines()
        return [
            line.split('result="')[1].split('"')[0]
            for line in lines
            if line.startswith("namesieve_queries_total{")
        ]

    def test_metrics(self) -> None:
        """Count the answers of the DHCP server with their own result.

        Given a forward
        When a client asks for the same LAN name two times
        Then the metrics have one lan result and one lan_cached result
        """
        self.serve()
        self.when_query("cam.home.example")
        self.when_query("cam.home.example")
        self.then_metric('namesieve_queries_total{type="A",result="lan"} 1')
        self.then_metric(
            'namesieve_queries_total{type="A",result="lan_cached"} 1'
        )
        self.then_dhcp_count("cam.home.example", "A", 1)

    def test_ttl_without_stale_answers(self) -> None:
        """Follow the TTL of the DHCP server and never use an old answer.

        Given a DHCP server with a TTL of 1 second
        When the address changes and the TTL ends
        Then the next query gets the new address
        """
        self.serve()
        self.dhcp.ttl = 1
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")
        self.dhcp.records[("cam.home.example", "A")] = ["10.0.0.51"]
        time.sleep(2.5)
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.51")

    def test_truncated_reply(self) -> None:
        """Ask again over TCP after a truncated UDP reply.

        Given a DHCP server that truncates each UDP reply
        When a client asks for a LAN name
        Then the reply has the answer
        """
        self.serve(tcp=True)
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")

    def test_reload(self) -> None:
        """Add a forward on SIGHUP.

        Given a running server without forwards
        When the config gets a forward and the server gets SIGHUP
        Then a LAN name has an address
        """
        self.given_upstream(RECORDS)
        self.given_dhcp(dict(DHCP))
        self.when_serving(config(self.upstream.port))
        self.when_query("cam.home.example")
        self.then_code_is("NXDOMAIN")
        self.given_config(config(self.upstream.port, self.dhcp.port))
        self.server.send_signal(signal.SIGHUP)
        self.then_server_logs("config reloaded")
        self.when_query("cam.home.example")
        self.then_answers_are("10.0.0.50")

    def test_loop(self) -> None:
        """Reject a DHCP server that is the address of this server.

        Given a forward to an address of dns.listen
        When the user checks the config
        Then the exit code is 1
        And the error names dns.listen
        """
        self.given_config(
            '[dns]\nlisten = ["192.0.2.1:53"]\n[groups.default]\n'
            '[[forwards]]\nserver = "192.0.2.1"\ndomains = ["a.example"]\n'
        )
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        self.then_error_has("dns.listen")

    def test_explain(self) -> None:
        """Show the forward of a name.

        Given a forward for home.example
        When the user explains a name of the domain
        Then the output has the DHCP server
        """
        self.given_config(config(53, 5353))
        self.when_run("explain", "cam.home.example", "--config", "config.toml")
        self.then_exit_code(0)
        self.then_output_has("forward: 127.0.0.1:5353")

    def test_explain_plain_name(self) -> None:
        """Show the forward of a name without a dot.

        Given a forward for the local domain
        When the user explains a name without a dot
        Then the output has the DHCP server
        """
        self.given_config(config(53, 5353))
        self.when_run("explain", "cam", "--config", "config.toml")
        self.then_exit_code(0)
        self.then_output_has("forward: 127.0.0.1:5353")

    def test_reserved_name_of_an_online_device(self) -> None:
        """Resolve the name of a reservation while the device is online.

        Given a reservation with a name and an address
        And the device has a lease
        When a client asks for the name
        Then the reply has the address of the device
        And the DHCP server got no query
        """
        self.pihole.reservations = [f"{OWNER},192.0.2.88,nas3"]
        self.pihole.lease("192.0.2.88", OWNER, "nas3")
        self.given_upstream(RECORDS)
        self.given_dhcp(dict(DHCP))
        leases = f'[leases]\nsource = "pihole"\nurl = "{self.pihole.url}"\n'
        self.when_serving(config(self.upstream.port, self.dhcp.port, leases))
        for name in ["nas3.home.example", "nas3"]:
            self.when_query(name)
            self.then_answers_are("192.0.2.88")
        assert not self.dhcp.queries
