"""A stub of the Pi-hole API for the lease and compare tests."""

import datetime
import http.server
import ipaddress
import json
import ssl
import threading
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

# The devices of the lease tests. ADULT is in the group adults.
ADULT = "02:00:00:00:00:01"
OTHER = "02:00:00:00:00:02"


def leases_config(url: str, upstream: int, interval: int, extra: str) -> str:
    """Return a config that gets leases from Pi-hole."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]
local_domain = "home.example"

[downloads]
directory = "cache"

[leases]
source = "pihole"
url = "{url}"
interval_seconds = {interval}
{extra}

[groups.default]
[groups.adults]

[[clients]]
match = "{ADULT}"
groups = ["adults"]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]
"""


def make_certificates(directory: Path) -> None:
    """Write `ca.pem`, `server.pem` and `server.key` for 127.0.0.1.

    Pi-hole also has its own CA and signs its server certificate with it.
    """
    now = datetime.datetime.now(datetime.UTC)

    def build(subject, issuer, key, signer, extension):
        builder = x509.CertificateBuilder().subject_name(subject)
        builder = builder.issuer_name(issuer).public_key(key.public_key())
        builder = builder.serial_number(x509.random_serial_number())
        builder = builder.not_valid_before(now - datetime.timedelta(days=1))
        builder = builder.not_valid_after(now + datetime.timedelta(days=30))
        builder = builder.add_extension(extension, critical=False)
        return builder.sign(signer, hashes.SHA256())

    def name(text: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    ca_key = ec.generate_private_key(ec.SECP384R1())
    key = ec.generate_private_key(ec.SECP384R1())
    ca_name = name("pi.hole CA")
    is_ca = x509.BasicConstraints(ca=True, path_length=None)
    ca = build(ca_name, ca_name, ca_key, ca_key, is_ca)
    address = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    names = x509.SubjectAlternativeName([address])
    server = build(name("pi.hole"), ca_name, key, ca_key, names)
    pem = serialization.Encoding.PEM
    (directory / "ca.pem").write_bytes(ca.public_bytes(pem))
    (directory / "server.pem").write_bytes(server.public_bytes(pem))
    (directory / "server.key").write_bytes(
        key.private_bytes(
            pem,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


class StubPihole:
    """Serve leases, groups, clients and domains.

    A test can change the data.
    """

    def __init__(self, certificates: Path | None = None) -> None:
        """Start to serve the API on a free port.

        With `certificates`, serve HTTPS with the files of that directory.
        """
        self.leases: list[dict] = []
        self.reservations: list[str] = []
        self.hosts: list[str] = []
        self.cnames: list[str] = []
        # A reply of `/api/config/dns` in place of these names.
        self.dns: dict | None = None
        self.password: str | None = None
        self.status = 200
        self.logins = 0
        self.attempts = 0
        self.groups = [{"id": 0, "name": "Default", "enabled": True}]
        self.clients: list[dict] = []
        self.entries: dict[str, dict[str, list[dict]]] = {}
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, status: int, body: dict) -> None:
                text = json.dumps(body)
                # Pi-hole puts `type` two times in a gravity result.
                for kind in ('"type": "block"', '"type": "allow"'):
                    text = text.replace(kind, f"{kind}, {kind}")
                data = text.encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self) -> None:
                size = int(self.headers["Content-Length"])
                sent = json.loads(self.rfile.read(size))
                stub.attempts += 1
                if (
                    self.path != "/api/auth"
                    or sent["password"] != stub.password
                ):
                    self.reply(401, {})
                    return
                stub.logins += 1
                self.reply(200, {"session": {"valid": True, "sid": "s1"}})

            def do_GET(self) -> None:
                if stub.password and self.headers["X-FTL-SID"] != "s1":
                    self.reply(401, {})
                elif self.path == "/api/dhcp/leases":
                    self.reply(stub.status, {"leases": stub.leases})
                elif self.path == "/api/config/dhcp":
                    hosts = {"hosts": stub.reservations}
                    self.reply(stub.status, {"config": {"dhcp": hosts}})
                elif self.path == "/api/config/dns":
                    names = {"hosts": stub.hosts, "cnameRecords": stub.cnames}
                    reply = stub.dns or {"config": {"dns": names}}
                    self.reply(stub.status, reply)
                elif self.path == "/api/groups":
                    self.reply(stub.status, {"groups": stub.groups})
                elif self.path == "/api/clients":
                    self.reply(stub.status, {"clients": stub.clients})
                elif self.path.startswith("/api/search/"):
                    name = self.path[len("/api/search/") :].split("?")[0]
                    empty: dict = {"domains": [], "gravity": []}
                    found = stub.entries.get(name, empty)
                    self.reply(stub.status, {"search": found})
                else:
                    self.reply(404, {})

            def log_message(self, *args: object) -> None:
                pass

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.daemon_threads = True
        scheme = "http"
        if certificates:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(
                certificates / "server.pem", certificates / "server.key"
            )
            self.http.socket = context.wrap_socket(
                self.http.socket, server_side=True
            )
            scheme = "https"
        self.url = f"{scheme}://127.0.0.1:{self.http.server_port}/api"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def lease(self, ip: str, mac: str, name: str = "*") -> None:
        """Add a lease that is active for one hour."""
        expires = int(time.time()) + 3600
        self.leases.append(
            {"expires": expires, "hwaddr": mac, "ip": ip, "name": name}
        )

    def group(self, number: int, name: str) -> None:
        """Add a group that is active."""
        self.groups.append({"id": number, "name": name, "enabled": True})

    def client(self, client: str, *groups: int) -> None:
        """Add a configured client."""
        self.clients.append({"client": client, "groups": list(groups)})

    def entry(
        self,
        name: str,
        table: str,
        kind: str,
        *groups: int,
        enabled: bool = True,
        form: str = "exact",
    ) -> None:
        """Add a search result.

        `table` is `gravity` or `domains`. `kind` is `allow`, `block` or
        `deny`, as in Pi-hole. `form` is `exact` or `regex` for `domains`.
        """
        found = self.entries.setdefault(name, {"domains": [], "gravity": []})
        item = {"type": kind, "enabled": enabled, "groups": list(groups)}
        if table == "domains":
            item["kind"] = form
        found[table].append(item)

    def stop(self) -> None:
        """Stop the server."""
        self.http.shutdown()
        self.http.server_close()
