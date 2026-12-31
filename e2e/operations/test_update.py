"""Scenarios of the update with a way back."""

import os
import urllib.request

import pytest

from operations.operations_base_test_case import free_ports
from operations.update_base_test_case import CRASH, UpdateBaseTestCase, program


class TestUpdate(UpdateBaseTestCase):
    """A host installs a new release, and goes back if it is not healthy."""

    def test_new_release(self) -> None:
        """Install a new release.

        Given a host with an older version
        When the updater runs
        Then the server runs the new version
        And only the API gets the token
        And a second run changes nothing
        """
        self.releases.add("0.1.11", program("0.1.11"))
        self.when_updating()
        self.then_exit_code(0)
        self.then_output_is("updated from 0.1.10 to 0.1.11\n")
        self.then_version_is("0.1.11", restarts=1)
        self.then_state(checked=True, rolled_back=None)
        for path, token in self.releases.requests:
            is_api = path.startswith("/repos/")
            assert token == ("Bearer secret-token" if is_api else None)
        self.when_updating()
        self.then_output_is("0.1.11 stays: it is up to date\n")
        self.then_version_is("0.1.11", restarts=1)

    @pytest.mark.parametrize("serve", ["exit 1", ": >lists/abp.txt"])
    def test_bad_program(self, serve: str) -> None:
        """Go back to the old version.

        Given a release that does not start, or does not block
        When the updater runs
        Then the old version runs again, and the updater reports an error
        And the next run does not try the bad version
        And a newer release is installed
        """
        restore = "echo '||example.com^' >lists/abp.txt"
        self.given_program("bin/namesieve", program("0.1.10", restore))
        self.given_program("lib/good", program("0.1.10", restore))
        self.given_update_config(start_wait=3)
        self.releases.add("0.1.11", program("0.1.11", serve))
        self.when_updating()
        self.then_exit_code(1)
        self.then_error_has("0.1.11 is not healthy, the old version is back")
        self.then_version_is("0.1.10", restarts=2)
        self.then_state(checked=False, rolled_back="0.1.11")
        self.when_updating()
        self.then_exit_code(0)
        self.then_output_has("0.1.11 was not healthy before")
        self.then_version_is("0.1.10", restarts=2)
        self.releases.add("0.1.12", program("0.1.12", restore))
        self.when_updating()
        self.then_exit_code(0)
        self.then_version_is("0.1.12", restarts=3)
        self.then_state(checked=True, rolled_back=None)

    def test_crash_after_the_start(self) -> None:
        """Go back from a release that crashes one time.

        Given a release that starts, then crashes and starts again
        When the updater runs
        Then the old version runs again, and the updater reports an error
        """
        config = self.workdir / "config.toml"
        text = config.read_text()
        text = text.replace("settle_seconds = 1", "settle_seconds = 5")
        config.write_text(text)
        self.releases.add("0.1.11", program("0.1.11", CRASH))
        self.when_updating()
        self.then_exit_code(1)
        self.then_error_has("0.1.11 is not healthy, the old version is back")
        self.then_version_is("0.1.10", restarts=2)

    @pytest.mark.parametrize(
        ("file", "text"),
        [
            ("SHA256SUMS", "the signature of the release 0.1.11"),
            ("SHA256SUMS.sig", "the signature of the release 0.1.11"),
            ("linux-gnu", "the checksum of namesieve-0.1.11"),
        ],
    )
    def test_changed_file(self, file: str, text: str) -> None:
        """Refuse a release with a file that changed after the signature.

        Given a new release
        When one of its files is not the signed one
        Then the updater reports an error
        And nothing changes
        """
        self.releases.add("0.1.11", program("0.1.11"))
        self.releases.change(file)
        self.when_updating()
        self.then_nothing_changes(1, text)

    def test_old_files_with_a_new_name(self) -> None:
        """Refuse the signed files of an old release.

        Given a release that has the files of an older one
        When the updater runs
        Then the updater reports an error
        And nothing changes
        """
        self.releases.add("0.1.11", program("0.1.9"), named="0.1.9")
        self.when_updating()
        self.then_nothing_changes(1, "has no signed checksum")

    def test_config_that_the_release_refuses(self) -> None:
        """Test the config before the restart.

        Given a release that does not accept the config
        When the updater runs
        Then the updater reports an error
        And nothing changes
        """
        self.releases.add("0.1.11", program("0.1.11", check="exit 1"))
        self.when_updating()
        self.then_nothing_changes(1, "does not accept the config")

    def test_unhealthy_before(self) -> None:
        """Do not update a server that has a problem.

        Given a server that gets no address for the allowed name
        When the updater runs
        Then the updater reports an error
        And nothing changes
        """
        self.upstream.records.clear()
        self.releases.add("0.1.11", program("0.1.11"))
        self.when_updating()
        self.then_nothing_changes(1, "is not healthy, so there is no update")

    def test_local_release(self) -> None:
        """Install a release from a local directory.

        Given a config with a directory for the files of a release
        When the updater runs before the delivery
        Then nothing changes
        And after the delivery, the server runs the new version
        And the updater does not ask GitHub
        """
        self.given_update_config(directory=True)
        self.when_updating()
        self.then_nothing_changes(0, "the directory has no release")
        self.releases.add("0.1.11", program("0.1.11"))
        self.releases.write(self.workdir / "release")
        self.when_updating()
        self.then_output_is("updated from 0.1.10 to 0.1.11\n")
        self.then_version_is("0.1.11", restarts=1)
        assert not self.releases.requests

    @pytest.mark.parametrize(
        ("file", "text"),
        [
            ("SHA256SUMS", "the signature of the release 0.1.11"),
            ("SHA256SUMS.sig", "the signature of the release 0.1.11"),
            ("linux-gnu", "the checksum of namesieve-0.1.11"),
        ],
    )
    def test_changed_local_file(self, file: str, text: str) -> None:
        """Refuse a local release that changed after the signature.

        Given a delivery with a file that is not the signed one
        When the updater runs
        Then the updater reports an error
        And nothing changes
        """
        self.given_update_config(directory=True)
        self.releases.add("0.1.11", program("0.1.11"))
        self.releases.change(file)
        self.releases.write(self.workdir / "release")
        self.when_updating()
        self.then_nothing_changes(1, text)

    @pytest.mark.parametrize("kind", ["link", "pipe"])
    def test_local_file_is_not_regular(self, kind: str) -> None:
        """Do not follow a link or wait for a pipe in the local directory.

        Given a delivery whose list of checksums is a symbolic link or a pipe
        When the updater runs
        Then the updater reports an error
        And nothing changes
        """
        self.given_update_config(directory=True)
        self.releases.add("0.1.11", program("0.1.11"))
        directory = self.workdir / "release"
        self.releases.write(directory)
        (directory / "SHA256SUMS").rename(self.workdir / "sums")
        if kind == "link":
            (directory / "SHA256SUMS").symlink_to(self.workdir / "sums")
        else:
            os.mkfifo(directory / "SHA256SUMS")
        self.when_updating()
        self.then_nothing_changes(1, "release/SHA256SUMS: ")

    def test_second_instance_with_a_local_release(self) -> None:
        """Install only the version of the first instance.

        Given the second of two instances with a local release
        When the first instance has a different new version
        Then nothing changes
        And the update comes when the first one has the version
        """
        self.given_update_config(order="second", directory=True)
        self.releases.add("0.1.12", program("0.1.12"))
        self.releases.write(self.workdir / "release")
        self.given_peer("0.1.11", uptime=90_000)
        self.when_updating()
        self.then_nothing_changes(0, "does not have 0.1.11")
        self.given_peer("0.1.12", uptime=90_000)
        self.when_updating()
        self.then_exit_code(0)
        self.then_version_is("0.1.12", restarts=1)

    def test_older_release(self) -> None:
        """Install an older version only for a pin.

        Given a latest release that is older than the program
        When the updater runs
        Then nothing changes
        And with a pin on this version, the updater installs it
        And it stays, also when there is a newer release
        """
        self.releases.add("0.1.9", program("0.1.9"))
        self.when_updating()
        self.then_nothing_changes(0, "the release 0.1.9 is older")
        self.given_update_config('pin = "0.1.9"\n')
        self.when_updating()
        self.then_exit_code(0)
        self.then_version_is("0.1.9", restarts=1)
        self.releases.add("0.1.11", program("0.1.11"))
        self.when_updating()
        self.then_output_is("0.1.9 stays: it is the pinned version\n")

    def test_first_instance(self) -> None:
        """Update the first instance when the two are the same.

        Given the first of two instances and a new release
        When the peer has an older version, or started a short time ago
        Then nothing changes
        And the age of the last good run in the metrics continues
        And the update comes when the peer runs the same version
        """
        self.given_update_config(order="first")
        self.releases.add("0.1.11", program("0.1.11"))
        self.given_peer("0.1.9", uptime=90_000)
        self.when_updating()
        self.then_nothing_changes(0, "the peer has 0.1.9")
        self.given_peer("0.1.10", uptime=10)
        self.when_updating()
        self.then_nothing_changes(0, "the peer started a short time ago")
        self.then_state(checked=False, rolled_back=None)
        self.given_peer("0.1.10", uptime=100)
        self.when_updating()
        self.then_exit_code(0)
        self.then_version_is("0.1.11", restarts=1)

    def test_second_instance(self) -> None:
        """Update the second instance to the version of the first one.

        Given the second of two instances, and two new releases
        When the first instance has the same version, an older one, or a new
        one for a short time
        Then nothing changes
        And after one day, the second one gets the version of the first one
        """
        self.given_update_config(order="second")
        self.releases.add("0.1.11", program("0.1.11"))
        self.releases.add("0.1.12", program("0.1.12"))
        self.given_peer("0.1.10", uptime=90_000)
        self.when_updating()
        self.then_nothing_changes(0, "0.1.10 stays: the peer has 0.1.10")
        self.then_state(checked=True, rolled_back=None)
        (self.workdir / "state/state.json").unlink()
        self.given_peer("0.1.9", uptime=90_000)
        self.when_updating()
        self.then_nothing_changes(0, "0.1.10 waits: the peer has 0.1.9")
        self.then_state(checked=False, rolled_back=None)
        self.given_peer("0.1.11", uptime=86_000)
        self.when_updating()
        self.then_nothing_changes(0, "for a short time")
        self.then_state(checked=False, rolled_back=None)
        self.given_peer("0.1.11", uptime=90_000)
        self.when_updating()
        self.then_exit_code(0)
        self.then_version_is("0.1.11", restarts=1)

    def test_first_instance_follows(self) -> None:
        """Update the first instance when the second one is newer.

        Given the first of two instances and a new release
        When an operator installed this release on the second instance
        Then the first one also installs it
        """
        self.given_update_config(order="first")
        self.releases.add("0.1.11", program("0.1.11"))
        self.given_peer("0.1.11", uptime=1000)
        self.when_updating()
        self.then_exit_code(0)
        self.then_version_is("0.1.11", restarts=1)

    def test_first_instance_goes_back(self) -> None:
        """Take the first instance back with a pin.

        Given the first of two instances, with a newer version than its peer
        When the pin names the older version
        Then the updater installs it
        """
        self.given_update_config('pin = "0.1.9"\n', order="first")
        self.releases.add("0.1.9", program("0.1.9"))
        self.given_peer("0.1.9", uptime=90_000, pin="0.1.9")
        self.when_updating()
        self.then_exit_code(0)
        self.then_version_is("0.1.9", restarts=1)

    @pytest.mark.parametrize("order", ["first", "second"])
    @pytest.mark.parametrize(
        ("ours", "theirs"), [("0.1.9", None), (None, "0.1.9")]
    )
    def test_different_pins(
        self, order: str, ours: str | None, theirs: str | None
    ) -> None:
        """Wait while only one of the two instances has a pin.

        Given one of two instances, whose peer has a different pin
        When the updater runs
        Then nothing changes
        And the age of the last good run in the metrics continues
        """
        pin = f'pin = "{ours}"\n' if ours else ""
        self.given_update_config(pin, order=order)
        self.releases.add("0.1.9", program("0.1.9"))
        self.releases.add("0.1.11", program("0.1.11"))
        peer = "0.1.9" if ours else "0.1.11"
        self.given_peer(peer, uptime=90_000, pin=theirs)
        self.when_updating()
        self.then_nothing_changes(0, "the peer has a different pin")
        self.then_state(checked=False, rolled_back=None)

    @pytest.mark.parametrize(
        ("order", "peer"), [("first", "0.1.10"), ("second", "0.1.11")]
    )
    def test_peer_stops(self, order: str, peer: str) -> None:
        """Ask for the peer again before the restart.

        Given one of two instances and a new release
        When the peer stops during the download
        Then nothing changes
        """
        self.given_update_config(order=order)
        self.releases.add("0.1.11", program("0.1.11"))
        self.given_peer(peer, uptime=90_000, stops=True)
        self.when_updating()
        self.then_nothing_changes(0, "the peer does not answer")
        assert any("assets" in path for path, _ in self.releases.requests)

    def test_server_user_cannot_skip_the_wait(self) -> None:
        """Take the state of the peer from the peer, not from the server.

        Given the second of two instances, and a peer with a new version
        And the peer runs it for a short time, but the socket tells a long time
        When the updater runs
        Then it waits, and asks the peer with a probe
        """
        self.given_update_config(order="second")
        self.releases.add("0.1.11", program("0.1.11"))
        self.given_peer("0.1.11", uptime=10)
        self.given_lying_socket("0.1.11", uptime=90_000)
        self.when_updating()
        self.then_nothing_changes(0, "for a short time")
        assert self.questions[0]["probe"] is True
        assert self.questions[0]["lights_out"] == {}

    def test_wrong_version_of_the_peer(self) -> None:
        """Do not print control characters of the peer.

        Given a peer that sends a version with a control character
        When the updater runs
        Then it reports an error without this character
        """
        self.given_update_config(order="second")
        self.given_peer("0.1.11\x1b[2J", uptime=90_000)
        self.when_updating()
        self.then_nothing_changes(1, "the peer has a wrong version")
        assert "\x1b" not in self.result.stderr

    def test_error_code_in_the_health_check(self) -> None:
        """Show the DNS error of a health check.

        Given a server that has an error for the allowed name
        When the updater runs
        Then the updater reports the error code
        And nothing changes
        """
        config = self.workdir / "config.toml"
        text = config.read_text().replace("allowed.example", "formerr.example")
        config.write_text(text)
        self.releases.add("0.1.11", program("0.1.11"))
        self.when_updating()
        self.then_nothing_changes(1, "the server replies ServFail")

    def test_umask(self) -> None:
        """Give the server the right to run the new program.

        Given a shell of root that gives no rights to other users
        When an operator runs the updater in it
        Then all users can run the new program
        """
        self.releases.add("0.1.11", program("0.1.11"))
        self.when_updating(umask=0o077)
        self.then_exit_code(0)
        for file in ("bin/namesieve", "lib/good", "state/state.json"):
            mode = (self.workdir / file).stat().st_mode & 0o777
            assert mode == (0o644 if "json" in file else 0o755)

    @pytest.mark.parametrize("order", ["first", "second"])
    def test_peer_is_down(self, order: str) -> None:
        """Do not update while the peer is down.

        Given one of two instances, whose peer does not answer
        When the updater runs
        Then nothing changes
        And an operator can force the update
        """
        self.given_update_config(order=order)
        self.releases.add("0.1.11", program("0.1.11"))
        self.given_peer("0.1.10", uptime=90_000, up=False)
        self.when_updating()
        self.then_nothing_changes(0, "the peer does not answer")
        self.then_state(checked=False, rolled_back=None)
        self.when_updating("--force")
        self.then_exit_code(0)
        self.then_version_is("0.1.11", restarts=1)

    @pytest.mark.parametrize(
        ("serve", "version", "restarts"),
        [("", "0.1.11", 1), ("exit 1", "0.1.10", 2)],
    )
    def test_stopped_update(
        self, serve: str, version: str, restarts: int
    ) -> None:
        """Complete an update that a power loss stopped.

        Given a program that is not the last good one
        When the updater runs
        Then it keeps the program if this is healthy
        And it puts the good one back if not
        """
        self.given_update_config(start_wait=3 if serve else 10)
        self.given_program("bin/namesieve", program("0.1.11", serve))
        self.releases.add("0.1.11", program("0.1.11", serve))
        self.when_updating()
        self.then_exit_code(1 if serve else 0)
        self.then_version_is(version, restarts)

    def test_metrics(self) -> None:
        """Show the result of the updater in the metrics.

        Given a server and a result of the updater
        When a monitor reads the metrics
        Then the page shows the age of the last good run
        And it shows that a version went back
        """
        state = '{"checked": 0, "rolled_back": "0.1.11", "bad": []}'
        self.given_file("state/state.json", state)
        port = free_ports(1)[0]
        text = (self.workdir / "config.toml").read_text()
        text = text.replace(str(self.ports[0]), "0", 1)
        self.when_serving(f'{text}\n[metrics]\nlisten = "127.0.0.1:{port}"\n')
        url = f"http://127.0.0.1:{port}/metrics"
        with urllib.request.urlopen(url, timeout=5) as page:
            lines = page.read().decode().splitlines()
        assert "namesieve_update_rolled_back 1" in lines
        ages = [x for x in lines if x.startswith("namesieve_update_age_sec")]
        assert int(ages[0].split()[1]) > 1_000_000_000

    @pytest.mark.parametrize("damage", ["missing", "damaged"])
    def test_wrong_setup_of_the_peer_is_an_error(self, damage: str) -> None:
        """Report a wrong key of the peer as an error, not as a wait.

        Given the second of two instances, whose key file is wrong
        When the updater runs
        Then it fails with an error that names the key
        And nothing changes
        """
        self.given_update_config(order="second")
        key = self.workdir / "one.key"
        if damage == "missing":
            key.unlink()
        else:
            key.write_text("not a key\n")
        self.when_updating()
        self.then_nothing_changes(1, "one.key")
        self.then_state(checked=False, rolled_back=None)
