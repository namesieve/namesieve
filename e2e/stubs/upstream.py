"""A small upstream DNS server for the tests."""

import collections
import errno
import socket
import threading
import time

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from stubs.signed import SignedZone

SOA = "ns.example. admin.example. 1 3600 600 86400 30"


def bind_sockets(*, tcp: bool) -> tuple[socket.socket, socket.socket | None]:
    """Return a UDP socket, and with `tcp` a TCP socket on the same port.

    The system finds a port that is free for UDP. Another program can use
    that port for TCP, so try more than one port.
    """
    for _ in range(20):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        if not tcp:
            return udp, None
        try:
            return udp, socket.create_server(udp.getsockname())
        except OSError as error:
            udp.close()
            if error.errno != errno.EADDRINUSE:
                raise
    raise RuntimeError("found no port that is free for UDP and TCP")


class StubUpstream:
    """Answer queries from a table, over UDP on a free port.

    A CNAME record applies to all types of its name.
    A name that starts with "silent" gets no reply.
    The next `lose` queries get no reply.
    A name that starts with "formerr" gets FORMERR.
    With `legacy`, a query with an OPT record gets FORMERR.
    With `fold`, the reply has the name in lower case.
    A name that starts with "optformerr" gets FORMERR if the query has OPT.
    """

    def __init__(
        self,
        records: dict[tuple[str, str], list[str]],
        zone: SignedZone | None = None,
        *,
        tcp: bool = False,
    ) -> None:
        """Start to serve the records, keyed by name and type.

        With `tcp`, the server also listens on TCP, and a UDP reply is
        truncated, so that a client must ask again over TCP.
        """
        self.records = records
        self.zone = zone
        # The TTL of the answers, and a switch to send no reply at all.
        self.ttl = 300
        self.silent = False
        self.lose = 0
        # Seconds before each reply.
        self.delay = 0.0
        # Reply FORMERR to a query with an OPT record, as an old server does.
        self.legacy = False
        # Answer with a lower case name, as a server that does not keep case.
        self.fold = False
        # For each query: its name and if it had an OPT record.
        self.opt_seen = []
        # The names of the queries as they came, with their case.
        self.raw_names = []
        self.queries = collections.Counter()
        # The questions that came without the CD flag.
        self.checked = set()
        self.socket, self.tcp = bind_sockets(tcp=tcp)
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.stopped = threading.Event()
        if self.tcp:
            self.tcp.settimeout(0.1)
            self.tcp_thread = threading.Thread(
                target=self._serve_tcp, daemon=True
            )
            self.tcp_thread.start()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.stopped.is_set():
            try:
                data, client = self.socket.recvfrom(4096)
            except TimeoutError:
                continue
            reply = self._reply(data)
            if reply:
                self.socket.sendto(reply, client)

    def _serve_tcp(self) -> None:
        while not self.stopped.is_set():
            try:
                client, _ = self.tcp.accept()
            except TimeoutError:
                continue
            with client:
                client.settimeout(2)
                size = int.from_bytes(client.recv(2), "big")
                reply = self._reply(client.recv(size), tcp=True)
                client.sendall(len(reply).to_bytes(2, "big") + reply)

    def _reply(self, data: bytes, tcp: bool = False) -> bytes | None:
        query = dns.message.from_wire(data)
        question = query.question[0]
        self.raw_names.append(question.name.to_text(omit_final_dot=True))
        if self.fold:
            question.name = question.name.canonicalize()
        name = question.name.to_text(omit_final_dot=True).lower()
        kind = dns.rdatatype.to_text(question.rdtype)
        self.queries[(name, kind)] += 1
        self.opt_seen.append((name, query.edns >= 0))
        if not query.flags & dns.flags.CD:
            self.checked.add((name, kind))
        # A name with this start gets FORMERR if the query has an OPT record.
        refuse = name.startswith("optformerr") and query.edns >= 0
        if (self.legacy or refuse) and query.edns >= 0:
            reply = dns.message.make_response(query)
            reply.set_rcode(dns.rcode.FORMERR)
            return reply.to_wire()
        if self.lose:
            self.lose -= 1
            return None
        if self.silent or name.startswith("silent"):
            return None
        time.sleep(self.delay)
        reply = dns.message.make_response(query)
        if self.tcp and not tcp:
            reply.flags |= dns.flags.TC
            return reply.to_wire()
        if self.zone and self.zone.holds(name):
            reply.request_do = query.ednsflags & dns.flags.DO
            self.zone.fill(reply, name, kind)
            return reply.to_wire(max_size=65535)
        if name.startswith("formerr"):
            reply.set_rcode(dns.rcode.FORMERR)
            return reply.to_wire()
        owner = question.name
        while (name, kind) not in self.records and (
            target := self.records.get((name, "CNAME"))
        ):
            reply.answer.append(
                dns.rrset.from_text(owner, 300, "IN", "CNAME", target[0])
            )
            owner = dns.name.from_text(target[0])
            name = owner.to_text(omit_final_dot=True)
        values = self.records.get((name, kind))
        if values:
            reply.answer.append(
                dns.rrset.from_text(owner, self.ttl, "IN", kind, *values)
            )
        else:
            if not any(known == name for known, _ in self.records):
                reply.set_rcode(dns.rcode.NXDOMAIN)
            reply.authority.append(
                dns.rrset.from_text("example.", 30, "IN", "SOA", SOA)
            )
        return reply.to_wire(max_size=65535)

    def stop(self) -> None:
        """Stop the server."""
        self.stopped.set()
        self.thread.join(timeout=5)
        if self.tcp:
            self.tcp_thread.join(timeout=5)
            self.tcp.close()
        self.socket.close()
