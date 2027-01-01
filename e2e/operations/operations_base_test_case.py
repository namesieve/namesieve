"""Shared steps of the operations scenarios."""

import contextlib
import datetime
import socket
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from base_test_case import BaseTestCase


def make_certificate(directory: Path, name: str) -> None:
    """Write a self-signed `<name>.pem` and its `<name>.key`."""
    now = datetime.datetime.now(datetime.UTC)
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = x509.CertificateBuilder().subject_name(subject)
    builder = builder.issuer_name(subject).public_key(key.public_key())
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(now - datetime.timedelta(days=2))
    # The pin decides, not the end time.
    builder = builder.not_valid_after(now - datetime.timedelta(days=1))
    certificate = builder.sign(key, hashes.SHA384())
    pem = serialization.Encoding.PEM
    (directory / f"{name}.pem").write_bytes(certificate.public_bytes(pem))
    secret = key.private_bytes(
        pem,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (directory / f"{name}.key").write_bytes(secret)
    (directory / f"{name}.key").chmod(0o600)


def free_ports(count: int) -> list[int]:
    """Return ports that no program uses now."""
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


class OperationsBaseTestCase(BaseTestCase):
    """Shared steps of the operations scenarios."""

    def ask(self) -> None:
        """Send one query for each result."""
        for name in [
            "ads.example.com",
            "www.example.test",
            "www.example.test",
            "nas.home.example",
        ]:
            self.when_query(name)

    def modes(self) -> dict[str, int]:
        """Return the mode of each file in the directory of the copies.

        Ignore a new file that the server renames during the read.
        """
        modes = {}
        for file in (self.workdir / "list-cache").iterdir():
            with contextlib.suppress(FileNotFoundError):
                modes[file.name] = file.stat().st_mode & 0o777
        return modes
