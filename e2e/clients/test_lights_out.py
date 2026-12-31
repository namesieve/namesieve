"""Scenarios of the lights out mode."""

import socket
import threading

from clients.clients_base_test_case import ClientsBaseTestCase

RECORDS = {
    ("school.example.test", "A"): ["192.0.2.80"],
    ("games.example.test", "A"): ["192.0.2.81"],
}
KID = "127.0.0.2"
BOTH = "127.0.0.3"


def config(upstream: int, kids: str) -> str:
    """Return a config with a group for children."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]

[groups.default]
[groups.adults]
[groups.kids]
{kids}

[[clients]]
match = "{KID}"
groups = ["kids"]

[[clients]]
match = "{BOTH}"
groups = ["adults", "kids"]

[[rules]]
action = "allow"
exact = "school.example.test"
groups = ["kids"]

[[records]]
name = "nas.home.example"
ip = "192.0.2.10"
"""


class TestLightsOut(ClientsBaseTestCase):
    """A group in lights out gets only its allowed names."""

    def serve(self, kids: str = "lights_out = true") -> None:
        """Start an upstream and the server."""
        if not self.upstream:
            self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port, kids))

    def restart(self, kids: str = "") -> None:
        """Stop the server and start it again."""
        self.server.terminate()
        self.server.wait(timeout=10)
        self.serve(kids)

    def switch(self, *args: str) -> None:
        """Run the lights out command."""
        self.when_run("lights-out", "--config", "config.toml", *args)

    def then_reply(self, source: str, name: str, address: str) -> None:
        """Check the address that a client gets."""
        self.when_query(name, source=source)
        self.then_answers_are(address)

    def then_open(self, source: str = KID) -> None:
        """Check that a client gets a name that is not listed."""
        self.then_reply(source, "games.example.test", "192.0.2.81")

    def then_dark(self, source: str = KID) -> None:
        """Check that a client does not get a name that is not listed."""
        self.then_reply(source, "games.example.test", "0.0.0.0")

    def test_only_allowed_names(self) -> None:
        """Block all names but the allowed ones.

        Given a group in lights out with one allow rule
        When a client of the group sends queries
        Then only the allowed name and local records have an address
        And other clients are not affected
        """
        self.serve()
        self.then_reply(KID, "school.example.test", "192.0.2.80")
        self.then_dark()
        self.then_reply(KID, "nas.home.example", "192.0.2.10")
        self.then_open("127.0.0.1")

    def test_lights_out_wins(self) -> None:
        """Use the strictest group.

        Given a client in a group with lights out and in a group without it
        When it asks for a name that is not allowed
        Then the name is blocked
        """
        self.serve()
        self.then_dark(BOTH)

    def test_switch_at_run_time(self) -> None:
        """Switch a running server.

        Given a running server without lights out
        When lights out is enabled and then disabled for a group
        Then the replies change at once
        """
        self.serve("")
        self.then_open()
        self.switch("--enable", "kids")
        self.then_exit_code(0)
        self.then_dark()
        self.switch()
        assert "kids: on" in self.result.stdout
        self.switch("--disable", "kids")
        self.then_open()

    def test_switch_survives_restart(self) -> None:
        """Keep the switch after a restart.

        Given a group that the command switched
        When the server starts again
        Then the switch has priority over the config
        """
        self.serve("")
        self.switch("--enable", "kids")
        self.restart()
        self.then_dark()
        self.switch("--disable", "kids")
        self.restart("lights_out = true")
        self.then_open()

    def test_explain(self) -> None:
        """Explain a blocked name.

        Given a group that the command switched to lights out
        When the user asks about a name for a client of the group
        Then the reason is lights out
        """
        self.serve("")
        self.switch("--enable", "kids")
        self.when_run(
            "explain",
            "games.example.test",
            "--config",
            "config.toml",
            "--client",
            KID,
        )
        assert "BLOCKED" in self.result.stdout
        assert "lights out" in self.result.stdout

    def test_unknown_group(self) -> None:
        """Refuse a group that does not exist.

        Given a running server
        When lights out is enabled for an unknown group
        Then the command fails with the name
        """
        self.serve()
        self.switch("--enable", "guests")
        self.then_exit_code(1)
        assert "guests" in self.result.stderr

    def test_no_server(self) -> None:
        """Fail without a running server.

        Given no server
        When lights out is enabled
        Then the command says that serve does not run
        """
        self.given_config(config(53, ""))
        self.switch("--enable", "kids")
        self.then_exit_code(1)
        assert "serve is not running" in self.result.stderr

    def test_bad_switch_file(self) -> None:
        """Keep DNS up when the saved switches are damaged.

        Given a switch file that is not valid
        When the server starts
        Then it logs a warning
        And the config decides
        """
        self.given_file("list-cache/lights-out.json", '{"kids": "y')
        self.serve("lights_out = true")
        self.then_server_logs("ignore the saved switches")
        self.then_dark()
        self.then_open("127.0.0.1")

    def test_older_switch_file(self) -> None:
        """Keep the switches of an older version after an update.

        Given a switch file from before the sync between two instances
        When the server starts
        Then the switch has priority over the config
        """
        self.given_file("list-cache/lights-out.json", '{"kids": true}')
        self.serve("")
        self.then_dark()

    def test_control_characters_of_the_server(self) -> None:
        """Do not print control characters of the server.

        Given a server that sends control characters in its replies
        When root runs the lights out command
        Then the output of the command has no control character
        """
        self.given_config(config(53, ""))
        self.given_file("list-cache/x", "")
        path = self.workdir / "list-cache/control.sock"
        replies = [b"error: \x1b[2J bad\n", b"kids: \x1b[2J off\n"]
        with socket.socket(socket.AF_UNIX) as control:
            control.bind(str(path))
            control.listen()

            def answer() -> None:
                for reply in replies:
                    stream, _ = control.accept()
                    with stream:
                        stream.recv(100)
                        stream.sendall(reply)

            thread = threading.Thread(target=answer, daemon=True)
            thread.start()
            self.switch("--enable", "kids")
            self.then_exit_code(1)
            assert "bad" in self.result.stderr
            assert "\x1b" not in self.result.stderr
            self.switch()
            self.then_exit_code(0)
            assert "kids: ?[2J off" in self.result.stdout
            thread.join(timeout=5)
