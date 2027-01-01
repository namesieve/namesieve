"""Change the IPv6 addresses and the neighbor table of the test container."""

import socket
import struct

NEW_LINK, NEW_ADDRESS, NEW_NEIGHBOR = 16, 20, 28
# The interface of the neighbors. Docker can turn off IPv6 on its own one.
INTERFACE = "neighbors"
# Request, acknowledge, create, and replace.
FLAGS = 0x1 | 0x4 | 0x400 | 0x100
PERMANENT = 0x80


def attribute(kind: int, value: bytes) -> bytes:
    """Return one attribute. Its size is a multiple of 4 bytes."""
    size = 4 + len(value)
    return struct.pack("=HH", size, kind) + value + bytes(-size % 4)


def change(kind: int, body: bytes) -> None:
    """Send one request to the kernel."""
    header = struct.pack("=IHHII", 16 + len(body), kind, FLAGS, 1, 0)
    with socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE
    ) as link:
        link.sendto(header + body, (0, 0))
        code = -struct.unpack_from("=i", link.recv(4096), 16)[0]
    if code:
        raise OSError(code, "the kernel refused the change")


def add_interface() -> int:
    """Return the number of the interface. Make it if it does not exist."""
    names = [name for _, name in socket.if_nameindex()]
    if INTERFACE not in names:
        # Change only the first flag: the interface is up.
        body = struct.pack("=BxHiII", socket.AF_UNSPEC, 0, 0, 1, 1)
        kind = attribute(18, attribute(1, b"veth"))
        change(
            NEW_LINK, body + attribute(3, INTERFACE.encode() + b"\0") + kind
        )
    return socket.if_nametoindex(INTERFACE)


def add_address(address: str) -> None:
    """Give the container one more IPv6 address."""
    body = struct.pack("=BBBBI", socket.AF_INET6, 128, 0, 0, 1)
    change(
        NEW_ADDRESS,
        body + attribute(1, socket.inet_pton(socket.AF_INET6, address)),
    )


def add_neighbor(address: str, mac: str) -> None:
    """Write an entry of the neighbor table."""
    body = struct.pack(
        "=BxxxiHBB",
        socket.AF_INET6,
        add_interface(),
        PERMANENT,
        0,
        1,
    )
    change(
        NEW_NEIGHBOR,
        body
        + attribute(1, socket.inet_pton(socket.AF_INET6, address))
        + attribute(2, bytes.fromhex(mac.replace(":", ""))),
    )
