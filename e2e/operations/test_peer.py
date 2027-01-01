"""Scenarios of the sync between two instances."""

import datetime
import json
import socket
import ssl
import time
import urllib.request
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from operations.operations_base_test_case import OperationsBaseTestCase

PINNED = """
[update]
repository = "home/dns"
token_file = "token"
order = "second"
pin = "0.1.9"
check_allowed = "allowed.example"
check_blocked = "ads.example.com"
check_local = "nas.home.example"
"""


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


class Instance(OperationsBaseTestCase):
    """One of the two servers, with its own directory."""

    # pytest must not collect this class.
    __test__ = False

    def __init__(self, directory: Path, name: str, other: str) -> None:
        """Make the directory of the server."""
        directory.mkdir()
        self.workdir = directory
        self.name, self.other = name, other
        self.result = self.upstream = self.server = self.reply = None
        self.metrics = free_ports(1)[0]
        self.interval = 1

    def serve(self, listen: int, address: int, extra: str = "") -> None:
        """Start the server with the other one as its peer."""
        self.when_serving(f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:9"]

[metrics]
listen = "127.0.0.1:{self.metrics}"

[peer]
listen = "127.0.0.1:{listen}"
address = "127.0.0.1:{address}"
certificate = "{self.name}.pem"
key = "{self.name}.key"
peer_certificate = "{self.other}.pem"
interval_seconds = {self.interval}

[groups.default]
[groups.kids]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]
{extra}
""")

    def switch(self, group: str, on: bool) -> None:
        """Change lights out of one group."""
        flag = "--enable" if on else "--disable"
        self.when_run("lights-out", "--config", "config.toml", flag, group)
        self.then_exit_code(0)

    def then_status_becomes(self, *lines: str) -> None:
        """Wait until the switches have this state."""
        end = time.monotonic() + 10
        while time.monotonic() < end:
            self.when_run("lights-out", "--config", "config.toml")
            if self.result.stdout.splitlines() == list(lines):
                return
            time.sleep(0.2)
        pytest.fail(f"not {lines}: {self.result.stdout}")

    def then_metric_becomes(self, line: str) -> None:
        """Wait until the metrics page has this line."""
        url = f"http://127.0.0.1:{self.metrics}/metrics"
        end = time.monotonic() + 10
        while time.monotonic() < end:
            with urllib.request.urlopen(url, timeout=5) as page:
                text = page.read().decode()
            if line in text.splitlines():
                return
            time.sleep(0.2)
        pytest.fail(f"no {line}: {text}")


class TestPeer(OperationsBaseTestCase):
    """Two instances have the same switches and see their differences."""

    @pytest.fixture(autouse=True)
    def instances(self, tmp_path: Path):
        """Make two instances that know the certificate of each other."""
        self.one = Instance(tmp_path / "one", "one", "two")
        self.two = Instance(tmp_path / "two", "two", "one")
        make_certificate(tmp_path, "one")
        make_certificate(tmp_path, "two")
        for instance in (self.one, self.two):
            for name in (
                f"{instance.name}.pem",
                f"{instance.name}.key",
                f"{instance.other}.pem",
            ):
                (tmp_path / name).copy(instance.workdir / name)
        self.ports_of_peers = free_ports(2)
        yield
        self.one._stop()
        self.two._stop()

    def start_one(self, extra: str = "") -> None:
        """Start the first instance."""
        listen, address = self.ports_of_peers
        self.one.serve(listen, address, extra)

    def start_two(self, extra: str = "") -> None:
        """Start the second instance."""
        address, listen = self.ports_of_peers
        self.two.serve(listen, address, extra)

    def test_a_change_goes_to_the_peer(self) -> None:
        """Copy each change of lights out to the peer.

        Given two instances that are peers
        When the administrator changes a group on the first one
        Then the second one has the change
        And a change on the second one goes back to the first one
        And no change waits for the interval
        """
        self.one.interval = self.two.interval = 60
        self.start_one()
        self.start_two()
        self.one.switch("kids", on=True)
        self.two.then_status_becomes("default: off", "kids: on")
        self.two.then_server_logs("lights out is on for kids, from the peer")
        self.two.switch("kids", on=False)
        self.one.then_status_becomes("default: off", "kids: off")
        self.one.then_metric_becomes("namesieve_peer_up 1")
        self.one.then_metric_becomes('namesieve_peer_differs{what="config"} 0')

    def test_a_change_while_the_peer_is_down(self) -> None:
        """Send a change to a peer that was down.

        Given two instances, and the second one stops
        When the administrator changes a group on the first one
        Then the first one answers DNS queries and reports the problem
        And the second one gets the change after its start
        And it keeps the change after a start without the first one
        """
        self.start_one()
        self.start_two()
        self.one.then_metric_becomes("namesieve_peer_up 1")
        self.two._stop()
        self.one.switch("kids", on=True)
        self.one.then_server_logs("warning: cannot sync with the peer")
        self.one.then_metric_becomes("namesieve_peer_up 0")
        self.one.when_query("ads.example.com")
        self.one.then_answers_are("0.0.0.0")
        self.start_two()
        self.two.then_status_becomes("default: off", "kids: on")
        self.one.then_server_logs("the peer answers again")
        self.one._stop()
        self.two._stop()
        self.start_two()
        self.two.then_status_becomes("default: off", "kids: on")

    def test_changes_on_both_sides(self) -> None:
        """End in one state after changes on both sides.

        Given two instances that do not run at the same time
        When the administrator changes the same group on the two
        And other groups on each of them
        Then the two have the same state, with the newest change
        """
        self.start_one()
        self.one.switch("kids", on=True)
        self.one.switch("default", on=True)
        self.one._stop()
        self.start_two()
        self.two.switch("kids", on=False)
        self.start_one()
        for instance in (self.one, self.two):
            instance.then_status_becomes("default: on", "kids: off")

    def test_wrong_certificate(self) -> None:
        """Refuse a peer that has a different certificate.

        Given a second instance with a certificate that the first one does
        not know
        When the administrator changes a group on each of them
        Then no instance takes the change of the other
        And the first one reports the problem
        """
        make_certificate(self.two.workdir, "two")
        self.start_one()
        self.start_two()
        self.one.switch("kids", on=True)
        self.two.switch("default", on=True)
        self.one.then_server_logs("warning: cannot sync with the peer")
        self.two.then_server_logs("warning: cannot sync with the peer")
        time.sleep(2)
        self.one.then_status_becomes("default: off", "kids: on")
        self.two.then_status_becomes("default: on", "kids: off")

    def test_differences(self) -> None:
        """Report a different config and a different list.

        Given two instances with different rules and lists
        When they compare their state
        Then the log and the metrics show the differences
        And the log shows when the difference ends
        """
        rule = '[[rules]]\naction = "deny"\nexact = "x.example"\n'
        self.two.given_file("lists/abp.txt", "||example.net^\n")
        self.start_one()
        self.start_two(f'{rule}groups = ["default"]\n')
        self.one.then_server_logs("warning: the peer has a different config")
        self.one.then_metric_becomes('namesieve_peer_differs{what="config"} 1')
        self.one.then_metric_becomes('namesieve_peer_differs{what="list"} 1')
        self.one.then_metric_becomes(
            'namesieve_peer_differs{what="version"} 0'
        )
        self.two._stop()
        self.start_two()
        self.one.then_server_logs("the peer has the same config again")
        self.one.then_metric_becomes('namesieve_peer_differs{what="list"} 1')

    def test_silent_peer(self) -> None:
        """Answer DNS queries while the peer is slow.

        Given a program at the address of the peer that sends no answer
        When a client asks for a name
        Then the reply comes at once
        And the server stops the call after some seconds
        """
        with socket.create_server(("127.0.0.1", self.ports_of_peers[1])):
            self.start_one()
            started = time.monotonic()
            self.one.when_query("ads.example.com")
            self.one.then_answers_are("0.0.0.0")
            assert time.monotonic() - started < 1
            self.one.then_server_logs("no answer in time", timeout=10)

    def test_not_a_peer(self) -> None:
        """Stay in operation after data that is not from a peer.

        Given two instances
        When another program sends data to the port of the peer
        Then it gets no data of the home
        And the sync still works
        """
        self.start_one()
        address = ("127.0.0.1", self.ports_of_peers[0])
        with socket.create_connection(address, timeout=10) as stream:
            stream.sendall(json.dumps({"lights_out": {}}).encode() + b"\n")
            received = b""
            while part := stream.recv(4096):
                received += part
        assert b"lights" not in received
        self.start_two()
        self.one.switch("kids", on=True)
        self.two.then_status_becomes("default: off", "kids: on")

    def test_state_for_the_updater(self) -> None:
        """Tell the updater the state of the peer.

        Given two instances
        When the updater asks the first one
        Then it gets the version, the uptime and the pin of the second one
        And the metrics show that the pins are different
        """
        self.start_two(PINNED)
        self.start_one()
        self.one.then_metric_becomes("namesieve_peer_up 1")
        path = self.one.workdir / "list-cache/control.sock"
        with socket.socket(socket.AF_UNIX) as stream:
            stream.connect(str(path))
            stream.sendall(b"peer\n")
            state = json.loads(stream.makefile().read())
        assert state["up"]
        assert state["uptime"] < 60
        assert state["pin"] == "0.1.9"
        self.one.then_metric_becomes('namesieve_peer_differs{what="pin"} 1')
        self.two.when_run("--version")
        self.two.then_output_is(f"namesieve {state['version']}\n")

    def test_check(self) -> None:
        """Check the files of the peer section.

        Given a config whose certificate of the peer is missing
        When the user checks the config
        Then the check shows the file
        """
        self.start_one()
        self.one._stop()
        (self.one.workdir / "two.pem").unlink()
        self.one.when_run("check", "config.toml")
        self.one.then_exit_code(1)
        self.one.then_error_has("two.pem")

    def test_sync_that_cannot_start(self) -> None:
        """Show in the metrics that the sync does not work.

        Given an instance without the certificate of its peer
        When it starts
        Then it answers DNS queries
        And the metrics show that the peer is down
        """
        (self.one.workdir / "two.pem").unlink()
        self.start_one()
        self.one.then_server_logs("warning: the sync does not work")
        self.one.then_metric_becomes("namesieve_peer_up 0")
        self.one.when_query("ads.example.com")
        self.one.then_answers_are("0.0.0.0")

    def test_a_probe_changes_nothing(self) -> None:
        """Answer the updater of the peer host and take nothing from it.

        Given one instance
        When a client with the key of the peer sends a probe with a switch
        Then it gets the state of the instance
        And the instance does not take the switch
        And a normal message with the same switch is taken
        """
        self.start_one()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.load_cert_chain(
            self.one.workdir.parent / "two.pem",
            self.one.workdir.parent / "two.key",
        )
        context.set_alpn_protocols(["namesieve-peer/1"])
        address = ("127.0.0.1", self.ports_of_peers[0])

        def exchange(probe: bool) -> dict:
            message = {
                "version": "0.0.1",
                "config": "",
                "lists": {},
                "lights_out": {
                    "kids": {"version": int(time.time() * 1000), "on": True}
                },
            }
            if probe:
                message["probe"] = True
            with context.wrap_socket(socket.create_connection(address)) as s:
                s.sendall(json.dumps(message).encode() + b"\n")
                return json.loads(s.makefile("rb").readline())

        state = exchange(probe=True)
        assert state["version"]
        assert "probe" not in state
        self.one.then_status_becomes("default: off", "kids: off")
        time.sleep(1)
        exchange(probe=False)
        self.one.then_status_becomes("default: off", "kids: on")
