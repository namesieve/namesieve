"""A stub of the GitHub API with signed releases."""

import hashlib
import http.server
import json
import threading
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

ARCHS = ("x86_64", "aarch64")


class Releases:
    """Serve the releases that a test adds. The last one is the latest."""

    def __init__(self) -> None:
        """Start the server with a new signing key."""
        self.key = mldsa.MLDSA87PrivateKey.generate()
        self.files: dict[int, bytes] = {}
        self.releases: list[dict] = []
        # The path and the token of each request.
        self.requests: list[tuple[str, str | None]] = []
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            # The client can use a connection before it sees its end.
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                stub.requests.append(
                    (self.path, self.headers.get("Authorization"))
                )
                self.reply(*stub.answer(self.path))

            def reply(self, status: int, body: bytes, location: str) -> None:
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.daemon_threads = True
        self.port = self.http.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def answer(self, path: str) -> tuple[int, bytes, str]:
        """Return the status, the body and the location for a path."""
        base = "/repos/home/dns/releases/"
        if path.startswith("/files/"):
            return 200, self.files[int(path.rsplit("/", 1)[1])], ""
        if path.startswith(f"{base}assets/"):
            # A different host, the same as at GitHub.
            number = path.rsplit("/", 1)[1]
            return 302, b"", f"http://localhost:{self.port}/files/{number}"
        for release in reversed(self.releases):
            if path in (f"{base}latest", f"{base}tags/{release['tag_name']}"):
                return 200, json.dumps(release).encode(), ""
        return 404, b"", ""

    def add(self, version: str, program: str, named: str = "") -> None:
        """Publish a release. Its files can have the name of another one."""
        files = {
            f"namesieve-{named or version}-{arch}-linux-gnu": program.encode()
            for arch in ARCHS
        }
        sums = "".join(
            f"{hashlib.sha256(data).hexdigest()}  {name}\n"
            for name, data in files.items()
        ).encode()
        files["SHA256SUMS"] = sums
        files["SHA256SUMS.sig"] = self.key.sign(sums)
        assets = []
        for name, data in files.items():
            number = len(self.files) + 1
            self.files[number] = data
            assets.append({"id": number, "name": name})
        self.releases.append({"tag_name": f"v{version}", "assets": assets})

    def write(self, directory: Path) -> None:
        """Write the files of the latest release, as a delivery does."""
        directory.mkdir(exist_ok=True)
        for asset in self.releases[-1]["assets"]:
            (directory / asset["name"]).write_bytes(self.files[asset["id"]])

    def change(self, name: str) -> None:
        """Change a file of the latest release after the signature.

        The names in SHA256SUMS stay the same, so that each computer finds
        its program and then refuses the signature. The signature keeps its
        length, so that the updater must check its content.
        """
        for asset in self.releases[-1]["assets"]:
            if asset["name"].endswith(name):
                data = self.files[asset["id"]]
                if name == "SHA256SUMS.sig":
                    data = data[:-1] + bytes([data[-1] ^ 1])
                else:
                    data += b"#"
                self.files[asset["id"]] = data

    def write_key(self, file: Path) -> None:
        """Write the public key."""
        file.write_bytes(
            self.key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    def stop(self) -> None:
        """Stop the server."""
        self.http.shutdown()
        self.http.server_close()
