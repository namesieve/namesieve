"""Scenarios of the metrics and the query log."""

import json
import re
import signal
import time
import urllib.request
from pathlib import Path

import pytest

from operations.operations_base_test_case import OperationsBaseTestCase
from stubs.list_server import ListServer
from stubs.pihole_server import StubPihole

RECORDS = {("www.example.test", "A"): ["192.0.2.80"]}
DASHBOARD = Path(__file__).parents[2] / "deploy/grafana/namesieve.json"


def config(upstream: int, extra: str = "") -> str:
    """Return a config with metrics and one block list."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]

[metrics]
listen = "127.0.0.1:0"

[groups.default]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]

[[records]]
name = "nas.home.example"
ip = "192.0.2.10"
{extra}
"""


class TestMetrics(OperationsBaseTestCase):
    """The server counts and logs its queries."""

    def serve(self, extra: str = "") -> None:
        """Start an upstream and the server."""
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port, extra))

    def metrics(self) -> str:
        """Read the metrics page of the server."""
        line = next(x for x in self.server_log if x.startswith("metrics on "))
        with urllib.request.urlopen(line.split()[-1], timeout=5) as reply:
            return reply.read().decode()

    def then_metric(self, line: str) -> None:
        """Wait for a line of the metrics page."""
        end = time.monotonic() + 5
        while line not in self.metrics().splitlines():
            assert time.monotonic() < end, self.metrics()
            time.sleep(0.1)

    def ask(self) -> None:
        """Send one query for each result."""
        for name in [
            "ads.example.com",
            "www.example.test",
            "www.example.test",
            "nas.home.example",
        ]:
            self.when_query(name)

    def test_queries(self) -> None:
        """Count queries by client, type and result.

        Given a running server
        When a client sends queries
        Then the metrics page counts each result
        And it has no domain name
        """
        self.serve()
        self.ask()
        for result, count in [
            ("blocked", 1),
            ("forwarded", 1),
            ("cached", 1),
            ("local", 1),
        ]:
            self.then_metric(
                'namesieve_queries_total{type="A",'
                f'result="{result}"}} {count}'
            )
        self.then_metric(
            'namesieve_client_queries_total{client="127.0.0.1"} 4'
        )
        self.then_metric('namesieve_blocks_total{source="lists/abp.txt"} 1')
        self.then_metric("namesieve_cache_hits_total 1")
        self.then_metric("namesieve_cache_misses_total 1")
        self.then_metric("namesieve_cache_entries 1")
        self.then_metric('namesieve_answer_seconds_count{from="upstream"} 1')
        assert "example.com" not in self.metrics()
        assert "example.test" not in self.metrics()

    def test_blocked_by_client(self) -> None:
        """Count the blocked queries of each client.

        Given a running server
        When two clients ask and one of them asks for a blocked name
        Then the metrics page has the blocked queries of each client
        """
        self.serve()
        self.when_query("ads.example.com")
        self.when_query("www.example.test", source="127.0.0.2")
        blocked = "namesieve_client_blocked_total"
        self.then_metric(f'{blocked}{{client="127.0.0.1"}} 1')
        self.then_metric(f'{blocked}{{client="127.0.0.2"}} 0')

    def test_transports(self) -> None:
        """Count queries by protocol and IP version.

        Given a running server
        When a client asks over UDP and over TCP
        Then the metrics page counts each protocol
        """
        self.serve()
        self.when_query("nas.home.example")
        self.when_query("nas.home.example", tcp=True)
        for protocol in ["udp", "tcp"]:
            self.then_metric(
                "namesieve_transport_queries_total"
                f'{{protocol="{protocol}",family="ipv4"}} 1'
            )

    def test_client_names(self) -> None:
        """Show the names of the clients.

        Given a client with a lease and a client without one
        When both send a query
        Then the metrics page has the name of the first client
        And the address of the second client as its name
        """
        pihole = StubPihole()
        pihole.lease("127.0.0.2", "02:00:00:00:00:02", "Desk")
        self.serve(f'[leases]\nsource = "pihole"\nurl = "{pihole.url}"\n')
        self.when_query("nas.home.example", source="127.0.0.2")
        self.when_query("nas.home.example", source="127.0.0.3")
        info = "namesieve_client_info"
        self.then_metric(f'{info}{{client="127.0.0.2",name="desk"}} 1')
        self.then_metric(f'{info}{{client="127.0.0.3",name="127.0.0.3"}} 1')
        pihole.stop()

    def test_build(self) -> None:
        """Show the version and the start time.

        Given a running server
        When the metrics page is read
        Then it has the version, the commit and the start time
        """
        self.serve()
        page = self.metrics()
        assert re.search(
            r'^namesieve_build_info\{version="[^"]+",commit="[^"]+"\} 1$',
            page,
            re.MULTILINE,
        )
        start = re.search(r"^namesieve_start_time_seconds (\d+)$", page, re.M)
        assert start
        assert 0 <= time.time() - int(start[1]) < 60

    def test_expired_hits(self) -> None:
        """Count the hits that had expired.

        Given an answer in the cache
        When a client asks before and after it expires
        Then the metrics count two hits and one expired hit
        """
        self.serve()
        self.upstream.ttl = 2
        self.when_query("www.example.test")
        self.when_query("www.example.test")
        time.sleep(3)
        self.when_query("www.example.test")
        self.then_metric("namesieve_cache_hits_total 2")
        self.then_metric("namesieve_cache_stale_hits_total 1")

    def test_lists_and_leases(self) -> None:
        """Show the state of lists, leases and reloads.

        Given a list with a URL and a lease source
        When the server has read both and a reload fails
        Then the metrics page shows their state
        """
        lists = ListServer("||ads.example.net^\n")
        pihole = StubPihole()
        url = lists.url
        self.serve(
            f'[[lists]]\nurl = "{url}"\ngroups = ["default"]\n'
            f'[leases]\nsource = "pihole"\nurl = "{pihole.url}"\n'
        )
        self.then_metric(f'namesieve_list_entries{{list="{url}"}} 1')
        self.then_metric(f'namesieve_list_download_ok{{list="{url}"}} 1')
        assert f'namesieve_list_age_seconds{{list="{url}"}} ' in self.metrics()
        assert "namesieve_lease_age_seconds " in self.metrics()
        self.then_metric("namesieve_lease_read_errors_total 0")
        self.given_config("nonsense")
        self.server.send_signal(signal.SIGHUP)
        self.then_metric('namesieve_reloads_total{result="failed"} 1')
        lists.stop()
        pihole.stop()

    def test_query_log(self) -> None:
        """Log each query as JSON.

        Given a running server
        When a client asks for a blocked name
        Then standard output has one JSON line with the reason
        """
        self.serve()
        self.when_query("ads.example.com")
        line = json.loads(self.query_log.get(timeout=5))
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", line["time"])
        assert line["client"] == "127.0.0.1"
        assert line["name"] == "ads.example.com"
        assert line["type"] == "A"
        assert line["result"] == "blocked"
        assert "lists/abp.txt" in line["reason"]

    def test_query_log_at_a_stop(self) -> None:
        """Write the log lines that wait at a stop.

        Given a server that has answered a query
        When it gets SIGTERM at once
        Then the query is in the log
        """
        self.serve()
        self.when_query("ads.example.com")
        self.server.send_signal(signal.SIGTERM)
        assert self.server.wait(timeout=5) == 0
        line = json.loads(self.query_log.get(timeout=5))
        assert line["name"] == "ads.example.com"

    def test_query_log_off(self) -> None:
        """Turn the query log off.

        Given a config without the query log
        When a client asks for a name
        Then standard output has no line
        """
        self.serve("[log]\nqueries = false")
        self.when_query("ads.example.com")
        time.sleep(1)
        assert self.query_log.empty()

    @pytest.mark.skipif(not DASHBOARD.exists(), reason="no dashboard")
    def test_dashboard(self) -> None:
        """Keep the dashboard and the metrics the same.

        Given the Grafana dashboard of the repository
        When the server has answered queries
        Then each metric of the dashboard is on the metrics page
        """
        self.serve()
        self.ask()
        used = set(re.findall(r"namesieve_[a-z_]+", DASHBOARD.read_text()))
        assert used
        page = self.metrics()
        for name in used:
            base = re.sub(r"_(bucket|count|sum)$", "", name)
            assert f"# TYPE {base} " in page
