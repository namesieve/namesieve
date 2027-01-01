"""Scenarios of the modes of files."""

import contextlib
import os

import pytest

from operations.operations_base_test_case import OperationsBaseTestCase
from stubs.list_server import ListServer
from stubs.pihole_server import StubPihole

CONFIG = """
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:53"]
[groups.default]
[[lists]]
url = "{list_url}"
groups = ["default"]
[leases]
source = "pihole"
url = "{pihole_url}"
"""


class TestFileModes(OperationsBaseTestCase):
    """Other local users cannot read the devices of the home."""

    @pytest.fixture(autouse=True)
    def sources(self):
        """Serve a list and leases, with the usual umask."""
        old = os.umask(0o022)
        self.lists = ListServer("||ads.example.net^\n")
        self.pihole = StubPihole()
        yield
        self.pihole.stop()
        self.lists.stop()
        os.umask(old)

    def serve(self, extra: str = "") -> None:
        """Start the server with a list and with leases."""
        text = CONFIG.format(
            list_url=self.lists.url, pihole_url=self.pihole.url
        )
        self.when_serving(text + extra)

    def modes(self) -> dict[str, int]:
        """Return the mode of each file in the directory of the copies.

        Ignore a new file that the server renames during the read.
        """
        modes = {}
        for file in (self.workdir / "list-cache").iterdir():
            with contextlib.suppress(FileNotFoundError):
                modes[file.name] = file.stat().st_mode & 0o777
        return modes

    def test_new_files(self) -> None:
        """Make files that only the user of the server can read.

        Given the umask 022
        When the server saves a list, the leases and a switch
        Then the directory has the mode 0700
        And each file has the mode 0600
        """
        self.serve()
        self.when_run(
            "lights-out", "--config", "config.toml", "--enable", "default"
        )
        self.then_exit_code(0)
        mode = (self.workdir / "list-cache").stat().st_mode & 0o777
        assert mode == 0o700
        modes = self.modes()
        assert {"pihole-leases.json", "pihole-dhcp.json"} < modes.keys()
        assert "lights-out.json" in modes
        assert any(name.endswith(".list") for name in modes)
        assert set(modes.values()) == {0o600}, modes

    def test_old_files(self) -> None:
        """Correct the files of an older version.

        Given copies that each local user can read
        When the server starts
        Then only the user of the server can read the copies
        And a file of the user in the same directory does not change
        """
        self.serve()
        self.server.terminate()
        self.server.wait(timeout=10)
        self.given_file("list-cache/notes.txt", "")
        self.given_file("list-cache/pihole-leases.new0", "")
        for file in (self.workdir / "list-cache").iterdir():
            file.chmod(0o644)
        self.serve()
        modes = self.modes()
        assert modes.pop("notes.txt") == 0o644
        assert set(modes.values()) == {0o600}, modes

    @pytest.mark.parametrize(
        ("mode", "warns"), [(0o644, True), (0o640, False)]
    )
    def test_secret_that_all_can_read(self, mode: int, warns: bool) -> None:
        """Warn about a secret that each local user can read.

        Given a password file with a mode
        When the server starts
        Then it writes a warning only if each local user can read the file
        """
        self.given_file("password", "x")
        (self.workdir / "password").chmod(mode)
        self.serve('password_file = "password"\n')
        warning = "leases.password_file: each local user can read password"
        assert (warning in "".join(self.server_log)) == warns
        self.when_run("check", "config.toml")
        self.then_exit_code(0)
        assert (warning in self.result.stderr) == warns
