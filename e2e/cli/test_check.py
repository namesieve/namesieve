"""Scenarios of the check command and of the command line."""

import re

from cli.cli_base_test_case import CliBaseTestCase


class TestCheck(CliBaseTestCase):
    """The check command validates a config file."""

    def test_check_valid(self) -> None:
        """Accept a valid config.

        Given a valid config
        When the user checks it
        Then the output shows the counts
        """
        self.given_config()
        self.when_run("check", "config.toml")
        self.then_exit_code(0)
        self.then_output_is(
            "config is valid: 2 groups, 1 clients, 2 lists, 1 rules\n"
        )

    def test_check_invalid(self) -> None:
        """Report all errors of a config.

        Given a config with an unknown group and a bad client
        When the user checks it
        Then the exit code is 1
        And each error is on its own line
        """
        self.given_config(
            '[groups.default]\n[[clients]]\nmatch = "bad"\n'
            'groups = ["adutls"]\n'
        )
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        errors = self.result.stderr.splitlines()
        assert len(errors) == 2, errors
        self.then_error_has('unknown group "adutls"')
        self.then_error_has("not a MAC address, IP address or subnet")

    def test_list_without_https(self) -> None:
        """Warn about a list that the network can change.

        Given a list with https and a list with http
        When the user checks the config
        Then the config is valid
        And only the http list gets a warning
        """
        lists = "".join(
            f'[[lists]]\nurl = "{scheme}://lists.example/hosts"\n'
            'groups = ["default"]\n'
            for scheme in ("https", "http")
        )
        self.given_config(f"[groups.default]\n{lists}")
        self.when_run("check", "config.toml")
        self.then_exit_code(0)
        assert self.result.stderr == (
            "warning: list 2: without https, the network can change the list\n"
        )

    def test_check_unknown_key(self) -> None:
        """Name an unknown key.

        Given a config with a wrong key
        When the user checks it
        Then the exit code is 1
        And the error names the key
        """
        self.given_config("[groups.default]\n[dns]\nupstream = []\n")
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        self.then_error_has("upstream")

    def test_check_missing_file(self) -> None:
        """Fail when the config does not exist.

        Given no config file
        When the user checks it
        Then the exit code is 1
        And the error shows the path
        """
        self.when_run("check", "none.toml")
        self.then_exit_code(1)
        self.then_error_has("none.toml")

    def test_usage_error(self) -> None:
        """Use exit code 1 for a wrong command line.

        Given no command
        When the user gives an unknown command
        Then the exit code is 1
        """
        self.when_run("serve-nothing")
        self.then_exit_code(1)
        self.then_error_has("Usage")

    def test_version(self) -> None:
        """Mark a build that is not a release.

        Given a binary that is not from the release script
        When the user asks for the version
        Then the version ends with -dev
        """
        self.when_run("--version")
        self.then_exit_code(0)
        assert re.fullmatch(
            r"namesieve \d+\.\d+\.\d+-dev\n", self.result.stdout
        ), self.result.stdout

    def test_build_info(self) -> None:
        """Show the commit and the build time.

        Given a binary from a git work tree
        When the user asks for the build information
        Then the output shows the commit
        And the build time in UTC
        """
        self.when_run("--build-info")
        self.then_exit_code(0)
        assert re.fullmatch(
            r"commit:  [0-9a-f]{40}(-dirty)?\n"
            r"built:   \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n",
            self.result.stdout,
        ), self.result.stdout

    def test_check_subnet_with_host_bits(self) -> None:
        """Warn about a subnet that has host bits.

        Given a client subnet such as 192.0.2.1/24
        When the user checks the config
        Then a warning shows the given text and the subnet that applies
        And the config is valid
        """
        client = '[[clients]]\nmatch = "192.0.2.1/24"\ngroups = []\n'
        self.given_config("[groups.default]\n" + client)
        self.when_run("check", "config.toml")
        self.then_exit_code(0)
        self.then_error_has(
            'warning: client "192.0.2.1/24": the subnet has host bits, '
            "it means 192.0.2.0/24"
        )

    def test_check_duplicate_subnet(self) -> None:
        """Name both texts of a duplicate client.

        Given two subnets that differ only in host bits
        When the user checks the config
        Then the error shows both given texts
        """
        client = '[[clients]]\nmatch = "192.0.2.{}/24"\ngroups = []\n'
        text = client.format(1) + client.format(2)
        self.given_config("[groups.default]\n" + text)
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        self.then_error_has(
            'duplicate client "192.0.2.2/24": the same as "192.0.2.1/24"'
        )
