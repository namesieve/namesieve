"""Scenarios of DNS over TLS for clients."""

import contextlib
import signal
import socket
import ssl
import threading

import dns.edns
import dns.exception
import dns.message
import dns.query
import pytest

from server.hello_server import HelloServer
from server.server_base_test_case import ServerBaseTestCase
from stubs.pihole_server import make_certificates

TLS = """
tls_listen = ["127.0.0.1:0"]
tls_certificate = "server.pem"
tls_key = "server.key"
"""

RECORD = """
[groups.default]

[[records]]
name = "nas.home.example"
ip = "192.0.2.10"

[[rules]]
action = "deny"
exact = "ads.example.com"
groups = ["default"]
"""


def config(tls: str = TLS) -> str:
    """Return a config with a TLS listener."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:9"]
{tls}
{RECORD}
"""


def read_framed(tls: ssl.SSLSocket) -> bytes:
    """Read one message with its two byte length."""

    def read(size: int) -> bytes:
        data = b""
        while len(data) < size:
            part = tls.recv(size - len(data))
            assert part, "the TLS session ended before the reply"
            data += part
        return data

    return read(int.from_bytes(read(2), "big"))


class TestTls(ServerBaseTestCase):
    """DNS over TLS on port 853 for clients."""

    def serve(self) -> None:
        """Start the server with new certificates."""
        make_certificates(self.workdir)
        self.when_serving(config())

    def context(self) -> ssl.SSLContext:
        """Trust only the test CA."""
        path = self.workdir / "ca.pem"
        context = ssl.create_default_context(cafile=path)
        context.set_alpn_protocols(["dot"])
        # The test certificates have no key identifiers.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        return context

    def when_query_over_tls(self, name: str) -> None:
        """Send one query over TLS."""
        self.reply = dns.query.tls(
            dns.message.make_query(name, "A"),
            "127.0.0.1",
            port=self.tls_ports[0],
            ssl_context=self.context(),
            server_hostname="127.0.0.1",
            timeout=10,
        )

    def handshake(self, context: ssl.SSLContext) -> tuple[str, str]:
        """Connect and return the TLS version and the ALPN protocol."""
        address = ("127.0.0.1", self.tls_ports[0])
        with socket.create_connection(address, timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=address[0]) as tls:
                return tls.version(), tls.selected_alpn_protocol()

    def test_query_over_tls(self) -> None:
        """Answer a client that uses TLS.

        Given a server with a certificate
        When a client asks over TLS for a local and a blocked name
        Then each reply is the same as without TLS
        And the connection uses TLS 1.3 and the `dot` protocol
        """
        self.serve()
        self.when_query_over_tls("nas.home.example")
        self.then_answers_are("192.0.2.10")
        self.when_query_over_tls("ads.example.com")
        self.then_answers_are("0.0.0.0")
        assert self.handshake(self.context()) == ("TLSv1.3", "dot")

    def test_padding(self) -> None:
        """Pad a reply to a client that asks for it (RFC 8467).

        Given a server with a certificate
        When a client asks over TLS with the padding option
        Then the size of the reply is a multiple of 468 bytes
        And a reply to a query without the option has no padding
        """
        self.serve()
        host = "127.0.0.1"
        names = ["nas.home.example", "ads.example.com", "x.example.net"]
        with socket.create_connection((host, self.tls_ports[0]), 10) as raw:
            with self.context().wrap_socket(raw, server_hostname=host) as tls:
                for name in names:
                    for padded in (True, False):
                        options = [dns.edns.GenericOption(12, b"")]
                        query = dns.message.make_query(
                            name,
                            "A",
                            use_edns=0,
                            options=options if padded else None,
                        )
                        wire = query.to_wire()
                        tls.sendall(len(wire).to_bytes(2, "big") + wire)
                        reply = read_framed(tls)
                        found = dns.message.from_wire(reply).options
                        if padded:
                            assert len(reply) % 468 == 0, name
                            assert [o.otype for o in found] == [12]
                        else:
                            assert not found

    def test_pipelined_queries_and_a_clean_close(self) -> None:
        """Answer queries that share one TLS connection.

        Given a TLS connection
        When the client sends a slow and a fast query, then stops to send
        Then the fast reply comes first, and the slow reply after it
        And the server ends the TLS session after the last reply
        """
        self.given_upstream({("www.example.test", "A"): ["192.0.2.80"]})
        make_certificates(self.workdir)
        port = self.upstream.port
        text = config().replace("127.0.0.1:9", f"127.0.0.1:{port}")
        self.when_serving(text)
        names = ["silent.example.test", "www.example.test"]
        queries = [dns.message.make_query(name, "A") for name in names]
        host = "127.0.0.1"
        context = self.context()
        with socket.create_connection((host, self.tls_ports[0]), 20) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                for query in queries:
                    wire = query.to_wire()
                    tls.sendall(len(wire).to_bytes(2, "big") + wire)
                # Stop to send, but keep the TLS session to read the replies.
                kind = socket.SOCK_STREAM
                with socket.fromfd(tls.fileno(), socket.AF_INET, kind) as tcp:
                    tcp.shutdown(socket.SHUT_WR)
                ids = [
                    dns.message.from_wire(read_framed(tls)).id for _ in queries
                ]
                assert ids == [queries[1].id, queries[0].id]
                # A clean end: the server sent close_notify, so no error.
                assert tls.recv(1) == b""

    def test_old_tls_is_refused(self) -> None:
        """Refuse a client that has only TLS 1.2.

        Given a server with a certificate
        When a client connects with TLS 1.2 at most
        Then the handshake fails
        """
        self.serve()
        context = self.context()
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        with pytest.raises(ssl.SSLError):
            self.handshake(context)

    def test_idle_connection_closes_cleanly(self) -> None:
        """End an idle connection with a TLS close message.

        Given a client that connects and sends nothing
        When the idle time ends
        Then the client gets a TLS close, not a cut connection
        """
        self.serve()
        address = ("127.0.0.1", self.tls_ports[0])
        with socket.create_connection(address, timeout=20) as raw:
            with self.context().wrap_socket(
                raw,
                server_hostname=address[0],
                suppress_ragged_eofs=False,
            ) as tls:
                assert tls.recv(1) == b""

    def test_new_certificate_after_reload(self) -> None:
        """Use a new certificate without a restart.

        Given a server with a certificate
        When the certificate files change and the user sends SIGHUP
        Then a new connection gets the new certificate
        """
        self.serve()
        old = self.context()
        make_certificates(self.workdir)
        self.server.send_signal(signal.SIGHUP)
        self.then_server_logs("config reloaded")
        self.when_query_over_tls("nas.home.example")
        self.then_answers_are("192.0.2.10")
        with pytest.raises(ssl.SSLCertVerificationError):
            self.handshake(old)

    @pytest.mark.parametrize(
        "tls, error",
        [
            ('tls_listen = ["127.0.0.1:0"]', "needs dns.tls_certificate"),
            ('tls_key = "server.key"', "needs dns.tls_listen"),
            (TLS.replace("server.pem", "none.pem"), "none.pem"),
            (TLS.replace("server.key", "server.pem"), "server.pem"),
            (TLS.replace("127.0.0.1:0", "853"), "dns.tls_listen"),
        ],
    )
    def test_tls_config_that_is_not_valid(self, tls: str, error: str) -> None:
        """Reject a TLS config that cannot work.

        Given a TLS config with a mistake
        When the user checks the config
        Then the error tells what is wrong
        """
        make_certificates(self.workdir)
        self.given_config(config(tls))
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        self.then_error_has(error)

    def test_classical_key_exchange_is_refused(self) -> None:
        """Refuse a client without a post-quantum key exchange.

        Given a server with a certificate
        When a client connects with TLS 1.3 and only a classical group
        Then the handshake fails
        """
        self.serve()
        context = self.context()
        context.set_ecdh_curve("prime256v1")
        with pytest.raises(ssl.SSLError):
            self.handshake(context)

    def test_places_of_tcp_clients(self) -> None:
        """Count the TLS connections separately.

        Given a limit of one connection and an open TCP connection
        When a client asks over TLS
        Then it gets the answer
        And the TCP connection stays open
        """
        make_certificates(self.workdir)
        self.when_serving(config(TLS + "tcp_connections = 1\n"))
        address = ("127.0.0.1", self.ports[0])
        with socket.create_connection(address, 5) as held:
            self.when_query_over_tls("nas.home.example")
            self.then_answers_are("192.0.2.10")
            held.settimeout(1)
            with pytest.raises(TimeoutError):
                held.recv(1)

    def test_client_of_another_network(self) -> None:
        """Do not start TLS with a client that is not permitted.

        Given a config that permits only 127.0.0.1
        When 127.0.0.2 connects to the TLS port
        Then the server closes the connection
        """
        make_certificates(self.workdir)
        allow = 'allow_clients = ["127.0.0.1"]\n'
        self.when_serving(config(TLS + allow))
        address = ("127.0.0.1", self.tls_ports[0])
        with socket.create_connection(address, 5, ("127.0.0.2", 0)) as other:
            assert other.recv(1) == b""
        self.when_query_over_tls("nas.home.example")
        self.then_answers_are("192.0.2.10")


class TestTlsClients(ServerBaseTestCase):
    """The TLS connections that the server opens."""

    @pytest.mark.parametrize("use", ["upstream", "list", "leases"])
    def test_offers_only_tls_13_and_post_quantum(self, use: str) -> None:
        """Offer only TLS 1.3, and post-quantum groups first.

        Given a server that uses TLS for one connection
        When the connection starts
        Then it offers only TLS 1.3
        And it offers hybrid ML-KEM key exchange groups first
        And only a list download also offers classical groups
        """
        other = HelloServer()
        url = f"https://127.0.0.1:{other.port}/"
        upstream = "127.0.0.1:9"
        extra = ""
        if use == "upstream":
            upstream = f"tls://127.0.0.1:{other.port}"
        elif use == "list":
            extra = f"""
[downloads]
start_wait_seconds = 1

[[lists]]
url = "{url}"
groups = ["default"]
"""
        else:
            extra = f'[leases]\nsource = "pihole"\nurl = "{url}api"\n'
        self.when_serving(
            f'[dns]\nlisten = ["127.0.0.1:0"]\nupstreams = ["{upstream}"]\n'
            f"[groups.default]\n{extra}"
        )
        if use == "upstream":
            # The reply comes late or not at all: only the offer counts.
            query = dns.message.make_query("example.com", "A")
            with contextlib.suppress(dns.exception.Timeout):
                dns.query.udp(query, "127.0.0.1", 1, self.ports[0])
        versions, groups = other.offers.get(timeout=20)
        other.close()
        assert versions == [0x0304]
        # X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024.
        hybrid = [0x11EC, 0x11EB, 0x11ED]
        # X25519, secp256r1 and secp384r1.
        classical = [0x001D, 0x0017, 0x0018] if use == "list" else []
        assert groups == hybrid + classical

    def test_list_host_without_post_quantum(self) -> None:
        """Download a list from a host that has only a classical group.

        Given a list host with TLS 1.3 and no post-quantum exchange
        When the server downloads the list
        Then the key exchange passes
        And the download stops only at the certificate of the test CA
        """
        make_certificates(self.workdir)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            self.workdir / "server.pem", self.workdir / "server.key"
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_ecdh_curve("prime256v1")
        with socket.create_server(("127.0.0.1", 0)) as host:

            def shake() -> None:
                with contextlib.suppress(OSError):
                    while True:
                        connection, _ = host.accept()
                        with contextlib.suppress(OSError):
                            context.wrap_socket(connection, server_side=True)

            threading.Thread(target=shake, daemon=True).start()
            port = host.getsockname()[1]
            self.when_serving(
                '[dns]\nlisten = ["127.0.0.1:0"]\n'
                'upstreams = ["127.0.0.1:9"]\n'
                "[downloads]\nstart_wait_seconds = 1\n[groups.default]\n"
                f'[[lists]]\nurl = "https://127.0.0.1:{port}/"\n'
                'groups = ["default"]\n'
            )
            self.then_server_logs("invalid peer certificate")
            # See HelloServer.close.
            host.shutdown(socket.SHUT_RDWR)
