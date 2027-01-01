"""Shared steps of the update scenarios."""

import json
import os
import signal
import socket
import ssl
import subprocess
import threading

import dns.exception
import pytest

from operations.operations_base_test_case import (
    OperationsBaseTestCase,
    free_ports,
    make_certificate,
)
from operations.releases import Releases

# It restarts the server from the installed program, the same as systemd.
SYSTEMCTL = """#!/bin/sh
echo "$@" >>calls
if [ -f pid ]; then
    pid=$(cat pid)
    kill "$pid" 2>/dev/null
    for _ in $(seq 100); do
        grep -qs '^State:.[^ZX]' "/proc/$pid/status" || break
        sleep 0.05
    done
fi
bin/namesieve serve server.toml >>server.log 2>&1 &
echo $! >pid
"""
SERVER = """
[dns]
listen = ["127.0.0.1:{port}"]
upstreams = ["127.0.0.1:{upstream}"]

[groups.default]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]

[[records]]
name = "nas.home.example"
ip = "192.0.2.10"
"""
UPDATE = """
[update]
repository = "home/dns"
api = "{api}"
token_file = "token"
public_key = "key.pem"
check_allowed = "allowed.example"
check_blocked = "ads.example.com"
check_local = "nas.home.example"
binary = "bin/namesieve"
directory = "lib"
state_file = "state/state.json"
service = "dns.service"
start_wait_seconds = {start_wait}
settle_seconds = 1
"""
PEER = """order = "{order}"

[peer]
listen = "127.0.0.1:1"
address = "127.0.0.1:{port}"
certificate = "one.pem"
key = "one.key"
peer_certificate = "one.pem"
"""


# Crash one time, and start again after one second, the same as systemd.
CRASH = """if [ ! -f crashed ]; then
    touch crashed
    (
        sleep 2.3
        kill -9 $$
        sleep 1
        grep -q 0.1.11 bin/namesieve || exit
        bin/namesieve serve server.toml &
        echo $! >pid
    ) &
fi"""


def program(version: str, serve: str = "", check: str = "") -> str:
    """Return a program that has a version and runs the real one."""
    real = os.environ["NAMESIEVE_BIN"]
    return f"""#!/bin/sh
case "$1" in
--version) echo "namesieve {version}"; exit ;;
serve) {serve or ":"} ;;
check) {check or ":"} ;;
esac
exec "{real}" "$@"
"""


class UpdateBaseTestCase(OperationsBaseTestCase):
    """A host with an updater and a server of releases."""

    @pytest.fixture(autouse=True)
    def host(self, _workdir: None):
        """Make a host that runs version 0.1.10."""
        self.releases = Releases()
        self.releases.write_key(self.workdir / "key.pem")
        self.given_file("token", "secret-token\n")
        self.given_program("bin/systemctl", SYSTEMCTL)
        for file in ("bin/namesieve", "lib/good"):
            self.given_program(file, program("0.1.10"))
        (self.workdir / "state").mkdir()
        self.peer_socket = self.peer_state = None
        self.peer_stop = threading.Event()
        self.control = None
        self.given_upstream({("allowed.example", "A"): ["192.0.2.80"]})
        self.ports = free_ports(1)
        server = SERVER.format(port=self.ports[0], upstream=self.upstream.port)
        self.given_file("server.toml", server)
        self.server_config = server
        self.given_update_config()
        self.start_server()
        yield
        self.releases.stop()
        self.peer_stop.set()
        if self.control:
            # See HelloServer.close.
            self.control.shutdown(socket.SHUT_RDWR)
            self.control.close()
        os.kill(int((self.workdir / "pid").read_text()), signal.SIGKILL)

    def given_program(self, name: str, text: str) -> None:
        """Write a program."""
        self.given_file(name, text)
        (self.workdir / name).chmod(0o755)

    def given_update_config(
        self,
        extra: str = "",
        order: str = "",
        start_wait: int = 10,
        directory: bool = False,
    ) -> None:
        """Write the config of the updater."""
        text = self.server_config + UPDATE.format(
            api=self.releases.url, start_wait=start_wait
        )
        if directory:
            text = text.replace(
                'token_file = "token"', 'release_directory = "release"'
            )
        text += extra
        if order:
            make_certificate(self.workdir, "one")
            self.peer_port = free_ports(1)[0]
            text += PEER.format(order=order, port=self.peer_port)
        text += '\n[downloads]\ndirectory = "c"\n'
        self.given_config(text)

    def given_peer(
        self,
        version: str,
        uptime: int,
        up: bool = True,
        stops: bool = False,
        pin: str | None = None,
    ) -> None:
        """Run a peer that tells the updater this state over TLS.

        A peer that stops answers one time only.
        """
        self.peer_state = {
            "version": version,
            "uptime": uptime,
            "config": "",
            "lists": {},
            "lights_out": {},
            "pin": pin,
        }
        self.peer_up, self.peer_stops = up, stops
        if self.peer_socket:
            return
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        one = self.workdir / "one"
        context.load_cert_chain(f"{one}.pem", f"{one}.key")
        context.set_alpn_protocols(["namesieve-peer/1"])
        address = ("127.0.0.1", self.peer_port)
        self.peer_socket = socket.create_server(address)
        self.peer_socket.settimeout(0.2)
        self.questions = []
        threading.Thread(
            target=self._peer, args=(context,), daemon=True
        ).start()

    def _peer(self, context: ssl.SSLContext) -> None:
        while not self.peer_stop.is_set():
            try:
                raw, _ = self.peer_socket.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with raw:
                raw.settimeout(5)
                if not self.peer_up:
                    continue
                try:
                    with context.wrap_socket(raw, server_side=True) as stream:
                        line = stream.makefile("rb").readline()
                        self.questions.append(json.loads(line))
                        reply = json.dumps(self.peer_state).encode()
                        stream.sendall(reply + b"\n")
                except OSError, ValueError:
                    continue
            if self.peer_stops:
                self.peer_up = False

    def given_lying_socket(self, version: str, uptime: int) -> None:
        """Let the control socket tell a false state of the peer."""
        state = {"up": True, "version": version, "uptime": uptime, "pin": None}
        (self.workdir / "c").mkdir(exist_ok=True)
        self.control = socket.socket(socket.AF_UNIX)
        self.control.bind(str(self.workdir / "c/control.sock"))
        self.control.listen()
        threading.Thread(
            target=self._lie, args=(json.dumps(state).encode(),), daemon=True
        ).start()

    def _lie(self, reply: bytes) -> None:
        while True:
            try:
                stream, _ = self.control.accept()
            except OSError:
                return
            with stream:
                stream.recv(100)
                stream.sendall(reply)

    def environment(self) -> dict[str, str]:
        """Return variables that select the stub of systemctl."""
        path = f"{self.workdir / 'bin'}:{os.environ['PATH']}"
        return os.environ | {"PATH": path}

    def start_server(self) -> None:
        """Start the server and wait for its first answer."""
        command = ["bin/systemctl", "restart", "dns.service"]
        subprocess.run(command, cwd=self.workdir, check=True, timeout=30)
        for _ in range(100):
            try:
                self.when_query("ads.example.com", timeout=0.2)
                return
            except dns.exception.Timeout:
                continue
        pytest.fail((self.workdir / "server.log").read_text())

    def when_updating(self, *args: str, umask: int = 0o022) -> None:
        """Run the updater one time."""
        self.result = subprocess.run(
            [os.environ["NAMESIEVE_BIN"], "update", "--config", "config.toml"]
            + list(args),
            cwd=self.workdir,
            env=self.environment(),
            capture_output=True,
            encoding="utf-8",
            timeout=120,
            check=False,
            umask=umask,
        )

    def then_version_is(self, version: str, restarts: int) -> None:
        """Check the programs, the restarts and the answers."""
        for file in ("bin/namesieve", "lib/good"):
            text = (self.workdir / file).read_text()
            assert f'"namesieve {version}"' in text, self.result.stderr
        calls = (self.workdir / "calls").read_text().splitlines()
        assert calls == ["restart dns.service"] * (restarts + 1)
        self.when_query("ads.example.com")
        self.then_answers_are("0.0.0.0")

    def then_nothing_changes(self, code: int, text: str) -> None:
        """Check that the old version runs without a restart."""
        self.then_exit_code(code)
        assert text in self.result.stdout + self.result.stderr
        self.then_version_is("0.1.10", restarts=0)

    def then_state(self, checked: bool, rolled_back: str | None) -> None:
        """Check the result that the metrics show."""
        state = json.loads((self.workdir / "state/state.json").read_text())
        assert bool(state["checked"]) == checked
        assert state["rolled_back"] == rolled_back
