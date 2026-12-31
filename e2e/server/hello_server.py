"""A TCP server that records what a TLS client offers."""

import queue
import socket
import struct
import threading

VERSIONS, GROUPS = 43, 10


class HelloServer:
    """Read the first message of each client, then close the connection."""

    def __init__(self) -> None:
        """Listen on a free port."""
        self.offers = queue.Queue()
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self) -> None:
        """Stop the server."""
        # `close` alone leaves the thread in `accept`. After a restart of that
        # call, it takes the clients of the next socket with the same number.
        self.socket.shutdown(socket.SHUT_RDWR)
        self.socket.close()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            with connection, connection.makefile("rb") as stream:
                connection.settimeout(10)
                (size,) = struct.unpack("!3xH", stream.read(5))
                self.offers.put(_offer(stream.read(size)))


def _offer(hello: bytes) -> tuple[list[int], list[int]]:
    """Return the TLS versions and key exchange groups of a ClientHello."""
    # Type, length, version and random, then three lists to pass.
    at = 38
    at += 1 + hello[at]
    at += 2 + int.from_bytes(hello[at : at + 2])
    at += 1 + hello[at] + 2
    found = {}
    while at < len(hello):
        kind, size = struct.unpack_from("!HH", hello, at)
        found[kind] = hello[at + 4 : at + 4 + size]
        at += 4 + size

    def numbers(data: bytes) -> list[int]:
        return [n for (n,) in struct.iter_unpack("!H", data)]

    return numbers(found[VERSIONS][1:]), numbers(found[GROUPS][2:])
