"""Shared steps of the DNS over TLS scenarios."""

import socket
import ssl

import dns.message
import dns.query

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


class TlsBaseTestCase(ServerBaseTestCase):
    """A server with a TLS listener."""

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
