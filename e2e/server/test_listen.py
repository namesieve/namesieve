"""Scenarios of the DNS listeners."""

import contextlib
import os
import re
import select
import signal
import socket
import subprocess
import time
import urllib.request

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import pytest

from server.server_base_test_case import ServerBaseTestCase

RECORDS = {("www.example.test", "A"): ["192.0.2.80"]}


def config(upstream: int, listen: str, extra: str = "") -> str:
    """Return a config with one listen address."""
    return f"""
[dns]
listen = ["{listen}"]
upstreams = ["127.0.0.1:{upstream}"]
{extra}

[groups.default]
"""


class TestListen(ServerBaseTestCase):
    """The listeners of the serve command."""

    def serve(self, listen: str = "127.0.0.1:0", extra: str = "") -> None:
        """Start an upstream and the server."""
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port, listen, extra))

    def connect(self) -> socket.socket:
        """Open a TCP connection to the server."""
        return socket.create_connection(("127.0.0.1", self.ports[0]), 5)

    def udp(self, packet: bytes) -> bytes | None:
        """Send a packet and return the reply, if there is one."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(packet, ("127.0.0.1", self.ports[0]))
            try:
                return client.recv(4096)
            except TimeoutError:
                return None

    def when_networks_change(self, networks: str) -> None:
        """Replace the permitted networks and reload."""
        path = self.workdir / "config.toml"
        lines = path.read_text(encoding="utf-8").splitlines()
        text = "\n".join(
            f"allow_clients = {networks}" if x.startswith("allow_") else x
            for x in lines
        )
        path.write_text(text, encoding="utf-8")
        self.server.send_signal(signal.SIGHUP)
        self.then_server_logs("config reloaded")

    def test_reply_source(self) -> None:
        """Reply from the address that got the query.

        Given a server that listens on the wildcard address
        When a client sends a query to the second address of the host
        Then the reply comes from that address
        """
        self.serve("0.0.0.0:0")
        self.when_query("www.example.test", server="127.0.0.2")
        self.then_answers_are("192.0.2.80")

    def when_waiting(self, client: socket.socket, name: str) -> None:
        """Send a query, and wait until the upstream has it."""
        wire = dns.message.make_query(name, "A").to_wire()
        client.sendall(len(wire).to_bytes(2, "big") + wire)
        end = time.monotonic() + 5
        while not self.upstream.queries[(name, "A")]:
            assert time.monotonic() < end
            time.sleep(0.01)

    def test_connection_limit(self) -> None:
        """Limit the TCP connections.

        Given a limit of two connections that wait for a reply
        When a client opens one more connection
        Then the server closes it
        And UDP queries continue
        """
        self.serve(extra="tcp_connections = 2")
        with self.connect() as first, self.connect() as second:
            self.when_waiting(first, "silent1.example.test")
            self.when_waiting(second, "silent2.example.test")
            with self.connect() as third:
                assert third.recv(1) == b""
        self.when_query("www.example.test")
        self.then_answers_are("192.0.2.80")

    def test_two_queries_on_one_connection(self) -> None:
        """Keep a TCP connection open.

        Given a TCP connection
        When the client sends two queries on it
        Then it gets two replies
        """
        self.serve()
        with self.connect() as found, found.makefile("rwb") as client:
            for _ in range(2):
                query = dns.message.make_query("www.example.test", "A")
                wire = query.to_wire()
                client.write(len(wire).to_bytes(2, "big") + wire)
                client.flush()
                size = int.from_bytes(client.read(2), "big")
                assert dns.message.from_wire(client.read(size)).answer

    def test_tcp_keepalive_option(self) -> None:
        """Send the idle time to a client that asks for it (RFC 7828).

        Given a server with `tcp_idle_seconds` of 7
        When a client sends an empty keepalive option over TCP or UDP
        Then the TCP reply has the option with the time in units of 100 ms
        And the UDP reply has no option
        And a TCP reply to a query without the option has none
        """
        self.serve(extra="tcp_idle_seconds = 7")
        asked = dns.message.make_query(
            "www.example.test",
            "A",
            use_edns=0,
            options=[dns.edns.GenericOption(11, b"")],
        )
        address = ("127.0.0.1", self.ports[0])
        reply = dns.query.tcp(asked, address[0], port=address[1], timeout=5)
        found = [(o.otype, o.data) for o in reply.options]
        assert found == [(11, b"\x00\x46")]
        reply = dns.query.udp(asked, address[0], port=address[1], timeout=5)
        assert not reply.options
        plain = dns.message.make_query("www.example.test", "A", use_edns=0)
        reply = dns.query.tcp(plain, address[0], port=address[1], timeout=5)
        assert not reply.options

    def test_idle_connection_closes(self) -> None:
        """Close a connection after the idle time.

        Given a server with `tcp_idle_seconds` of 1
        When a client sends no query on a TCP connection
        Then the server closes it
        """
        self.serve(extra="tcp_idle_seconds = 1")
        with self.connect() as client:
            client.settimeout(4)
            assert client.recv(1) == b""

    def test_slow_query_does_not_delay_the_next(self) -> None:
        """Answer the queries of one connection concurrently.

        Given a query that the upstream does not answer
        When the client sends a second query on the same connection
        Then the second reply comes first
        And the first reply comes after it, also after the client stops to send
        """
        self.serve()
        names = ["silent.example.test", "www.example.test"]
        queries = [dns.message.make_query(name, "A") for name in names]
        with self.connect() as found, found.makefile("rwb") as client:
            found.settimeout(20)
            for query in queries:
                wire = query.to_wire()
                client.write(len(wire).to_bytes(2, "big") + wire)
            client.flush()
            found.shutdown(socket.SHUT_WR)
            ids = []
            for _ in queries:
                size = int.from_bytes(client.read(2), "big")
                ids.append(dns.message.from_wire(client.read(size)).id)
        assert ids == [queries[1].id, queries[0].id]

    def test_pipeline_limit_of_one_connection(self) -> None:
        """Read at most 16 queries in work from one connection.

        Given 16 queries in work that the upstream does not answer
        When the client sends a 17th query
        Then the server reads it only after the first reply
        And all 17 queries get a reply
        """
        self.serve()
        names = [f"silent{n}.example.test" for n in range(16)]
        names.append("www.example.test")
        queries = [dns.message.make_query(name, "A") for name in names]
        with self.connect() as found, found.makefile("rwb") as client:
            found.settimeout(20)
            for query in queries:
                wire = query.to_wire()
                client.write(len(wire).to_bytes(2, "big") + wire)
            client.flush()
            ids = []
            answers = []
            for _ in queries:
                size = int.from_bytes(client.read(2), "big")
                reply = dns.message.from_wire(client.read(size))
                ids.append(reply.id)
                answers.append(bool(reply.answer))
        # The server reads the 17th query only when a slot is free.
        assert ids.index(queries[16].id) > 0
        assert sorted(ids) == sorted(q.id for q in queries)
        assert answers.count(True) == 1

    def test_no_reply_keeps_the_other_replies(self) -> None:
        """Keep the replies in work after a message that gets no reply.

        Given a query that the upstream does not answer
        When the client then sends a message that is too short
        Then it still gets the reply to the query
        And the server closes the connection
        """
        self.serve()
        wire = dns.message.make_query("silent.example.test", "A").to_wire()
        with self.connect() as found, found.makefile("rwb") as client:
            found.settimeout(20)
            client.write(len(wire).to_bytes(2, "big") + wire)
            client.write(b"\x00\x01x")
            client.flush()
            size = int.from_bytes(client.read(2), "big")
            assert dns.message.from_wire(client.read(size)).answer == []
            assert client.read(1) == b""

    def test_bad_query(self) -> None:
        """Refuse a message that is not valid.

        Given a message with a header and a broken question
        When the server gets it
        Then the reply is FORMERR
        """
        self.serve()
        header = b"\x12\x34\x01\x00\x00\x01" + bytes(6)
        reply = self.udp(header + b"\x07x")
        assert reply is not None
        assert reply[:2] == b"\x12\x34"
        assert dns.rcode.to_text(reply[3] & 15) == "FORMERR"

    def test_bad_opt_record(self) -> None:
        """Send an OPT record with a FORMERR reply for a wrong OPT record.

        Given a query with a correct question and two OPT records
        When the server gets it
        Then the reply is FORMERR
        And the reply has the question and an empty OPT record
        """
        self.serve()
        question = b"\x03www\x07example\x04test\x00\x00\x01\x00\x01"
        opt = b"\x00\x00\x29\x04\xd0" + bytes(6)
        header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x02"
        reply = self.udp(header + question + opt + opt)
        assert reply is not None
        message = dns.message.from_wire(reply)
        assert message.rcode() == dns.rcode.FORMERR
        assert message.id == 0x1234
        assert message.question[0].name.to_text() == "www.example.test."
        assert message.edns == 0

    def test_reply_is_not_answered(self) -> None:
        """Ignore a reply.

        Given a message that is a reply
        When the server gets it
        Then the server sends nothing
        """
        self.serve()
        query = dns.message.make_query("www.example.test", "A")
        wire = dns.message.make_response(query).to_wire()
        assert self.udp(wire) is None

    def test_connections_of_one_client(self) -> None:
        """Limit the connections of one client.

        Given a client with sixteen connections that wait for a reply
        When it opens one more
        Then the server closes it
        And another client can connect
        """
        self.serve()
        held = [self.connect() for _ in range(16)]
        for number, found in enumerate(held):
            self.when_waiting(found, f"silent{number}.example.test")
        with self.connect() as extra:
            assert extra.recv(1) == b""
        self.when_query("www.example.test", source="127.0.0.2", tcp=True)
        self.then_answers_are("192.0.2.80")
        for found in held:
            found.close()

    def test_idle_connections_of_one_client(self) -> None:
        """Give the place of an idle connection to the same client.

        Given a client with sixteen idle connections
        And an older idle connection of another client
        When the first client opens one more and asks for a name
        Then it gets the answer
        And only its oldest connection closes
        """
        self.serve()
        address = ("127.0.0.1", self.ports[0])
        other = socket.create_connection(address, 5, ("127.0.0.2", 0))
        held = [self.connect() for _ in range(16)]
        self.when_query("www.example.test", tcp=True)
        self.then_answers_are("192.0.2.80")
        assert held[0].recv(1) == b""
        for found in [other, *held[1:]]:
            found.settimeout(0.05)
            with pytest.raises(TimeoutError):
                found.recv(1)
        for found in [other, *held]:
            found.close()

    def test_all_connections_are_in_use(self) -> None:
        """Give the place of an idle connection to a new client.

        Given a limit of two connections
        And one that waits for a reply and a later one that is idle
        When another client connects and asks for a name
        Then it gets the answer
        And the idle connection closes
        And the other connection still gets its reply
        """
        self.serve(extra="tcp_connections = 2\n")
        with self.connect() as busy, self.connect() as idle:
            busy.settimeout(20)
            self.when_waiting(busy, "silent.example.test")
            self.when_query("www.example.test", source="127.0.0.2", tcp=True)
            self.then_answers_are("192.0.2.80")
            assert idle.recv(1) == b""
            assert len(busy.recv(2)) == 2

    def test_client_of_another_network(self) -> None:
        """Do not answer a client that is not permitted.

        Given a config that permits only 127.0.0.1
        When 127.0.0.2 sends a query over UDP and opens a TCP connection
        Then it gets no reply, and the server closes the connection
        And 127.0.0.1 gets its answers
        And the metrics count both without the address
        """
        self.serve(
            extra='allow_clients = ["127.0.0.1"]\n'
            '[metrics]\nlisten = "127.0.0.1:0"'
        )
        with pytest.raises(dns.exception.Timeout):
            self.when_query("www.example.test", source="127.0.0.2", timeout=2)
        address = ("127.0.0.1", self.ports[0])
        with socket.create_connection(address, 5, ("127.0.0.2", 0)) as other:
            assert other.recv(1) == b""
        for tcp in (False, True):
            self.when_query("www.example.test", tcp=tcp)
            self.then_answers_are("192.0.2.80")
        line = next(x for x in self.server_log if x.startswith("metrics on "))
        with urllib.request.urlopen(line.split()[-1], timeout=5) as reply:
            page = reply.read().decode()
        assert 'namesieve_clients_refused_total{protocol="udp"} 1\n' in page
        assert 'namesieve_clients_refused_total{protocol="tcp"} 1\n' in page
        assert "127.0.0.2" not in page

    def test_reload_changes_the_networks(self) -> None:
        """Use new permitted networks after a reload.

        Given a server that does not permit 127.0.0.2
        When the config permits it and the server gets SIGHUP
        Then 127.0.0.2 gets an answer
        """
        self.serve(extra='allow_clients = ["127.0.0.1"]')
        self.when_networks_change('["127.0.0.0/8"]')
        self.when_query("www.example.test", source="127.0.0.2")
        self.then_answers_are("192.0.2.80")

    def test_reply_rate(self) -> None:
        """Limit the UDP replies to one address.

        Given a limit of one UDP reply for each second
        When a client sends six queries at once
        Then the last reply is truncated and has no answer
        And the client gets the answer over TCP
        And another client gets its answer over UDP
        """
        self.serve(extra="udp_replies_per_second = 1")
        for _ in range(5):
            self.when_query("www.example.test", payload=1232)
            self.then_answers_are("192.0.2.80")
        self.when_query("www.example.test", payload=1232)
        assert self.reply.flags & dns.flags.TC
        assert self.reply.edns == 0
        self.then_answers_are()
        self.when_query("www.example.test", tcp=True)
        self.then_answers_are("192.0.2.80")
        self.when_query("www.example.test", source="127.0.0.2")
        self.then_answers_are("192.0.2.80")

    @pytest.mark.parametrize("closed", [False, True])
    def test_standard_error_does_not_work(self, closed: bool) -> None:
        """Answer queries when nobody reads standard error.

        Given a server whose standard error is a full or a closed pipe
        When a client asks for names that the upstream does not resolve
        Then each query gets a reply
        And the server stops after SIGTERM
        """
        self.given_upstream(RECORDS)
        text = config(self.upstream.port, "127.0.0.1:0")
        self.given_config(text.replace(f":{self.upstream.port}", ":9"))
        read, write = self.serve_with_pipe(subprocess.DEVNULL)
        if closed:
            os.close(read)
        else:
            self.fill(write)
        os.close(write)
        for number in range(2):
            self.when_query(f"n{number}.example.test", timeout=10)
            self.then_code_is("SERVFAIL")
        self.server.terminate()
        self.server.wait(timeout=5)
        if not closed:
            os.close(read)

    def test_standard_output_is_full(self) -> None:
        """Stop when nobody reads the query log.

        Given a server whose standard output is a full pipe
        When a client asks for names and the server then gets SIGTERM
        Then each query gets a reply
        And the server stops
        """
        self.given_upstream(RECORDS)
        self.given_config(config(self.upstream.port, "127.0.0.1:0"))
        read, write = os.pipe()
        self.fill(write)
        errors = self.serve_with_pipe(write)
        for _ in range(2):
            self.when_query("www.example.test", timeout=10)
            self.then_answers_are("192.0.2.80")
        self.server.terminate()
        self.server.wait(timeout=5)
        for end in (read, write, *errors):
            os.close(end)

    def serve_with_pipe(self, stdout: int) -> tuple[int, int]:
        """Start the server and return the ends of its standard error."""
        read, write = os.pipe()
        self.server = subprocess.Popen(
            [os.environ["NAMESIEVE_BIN"], "serve", "config.toml"],
            cwd=self.workdir,
            stdout=stdout,
            stderr=write,
        )
        log = b""
        while not (found := re.search(rb"listening on .*:(\d+)\n", log)):
            ready, _, _ = select.select([read], [], [], 10)
            assert ready, f"the server does not listen: {log}"
            log += os.read(read, 4096)
        self.ports = [int(found[1])]
        return read, write

    @staticmethod
    def fill(pipe: int) -> None:
        """Write to a pipe until it is full."""
        os.set_blocking(pipe, False)
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(pipe, b"x")
        os.set_blocking(pipe, True)

    def test_reload_ends_a_connection(self) -> None:
        """Do not answer on the open connection of a client that must go.

        Given a client with an open TCP connection
        When a reload does not permit the client any more
        Then the server closes the connection at the next query
        """
        self.serve(extra='allow_clients = ["127.0.0.0/8"]')
        query = dns.message.make_query("www.example.test", "A")
        address = ("127.0.0.1", self.ports[0])
        with socket.create_connection(address, 5, ("127.0.0.2", 0)) as other:
            dns.query.send_tcp(other, query)
            assert dns.query.receive_tcp(other)[0].answer
            self.when_networks_change('["127.0.0.1"]')
            dns.query.send_tcp(other, query)
            assert other.recv(1) == b""
