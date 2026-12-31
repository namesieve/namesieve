"""Scenarios of the `compare` command."""

import pytest

from cli.cli_base_test_case import CliBaseTestCase
from stubs.pihole_server import StubPihole

MAC = "02:00:00:00:00:01"

CONFIG = """
[groups.default]
[groups.adults]

[[clients]]
match = "02:00:00:00:00:01"
groups = ["adults"]

[[lists]]
path = "lists/abp.txt"
groups = ["default"]

[[rules]]
action = "deny"
exact = "ads.other.example"
groups = ["adults"]
"""


class TestCompare(CliBaseTestCase):
    """`compare` finds where the decisions differ from a Pi-hole."""

    @pytest.fixture(autouse=True)
    def pihole_server(self):
        """Serve a Pi-hole with the same config as namesieve."""
        self.pihole = StubPihole()
        self.pihole.group(1, "adults")
        self.pihole.client(MAC, 1)
        self.pihole.entry("example.com", "gravity", "block", 0)
        self.pihole.entry("ads.other.example", "domains", "deny", 1)
        yield
        self.pihole.stop()

    def when_compare(
        self, names: str, *extra: str, text: str = CONFIG
    ) -> None:
        """Run `compare` with a list of names."""
        self.given_config(text)
        self.given_file("names.txt", names)
        self.when_run(
            "compare",
            "--pihole",
            self.pihole.url,
            "--config",
            "config.toml",
            *extra,
            "names.txt",
        )

    def test_same_decisions(self) -> None:
        """Report no difference for equal configurations.

        Given a Pi-hole with the same lists, rules and clients
        When the user compares the decisions for some names
        Then the command reports no difference
        """
        self.when_compare(
            "# comment\n\nExample.com\nads.other.example\nok.example\n"
        )
        self.then_exit_code(0)
        self.then_output_is(
            "names:       3\n"
            "tiers:       adults; default\n"
            "clients:     1\n"
            "differences: 0\n"
        )

    def test_decision_differs(self) -> None:
        """Report a name with a different decision.

        Given a Pi-hole that blocks a name for one group only
        When namesieve allows that name
        Then the command names the group and both decisions
        And the exit code is not zero
        """
        self.pihole.entry("ok.example", "gravity", "block", 1)
        self.when_compare("ok.example\n")
        self.then_exit_code(1)
        self.then_output_has(
            "differs: ok.example (groups adults): Pi-hole blocked, "
            "namesieve allowed (no match)\n"
        )
        self.then_output_has("differences: 1\n")

    def test_allow_entry_wins(self) -> None:
        """Apply the allow entries of Pi-hole first.

        Given a Pi-hole that allows a blocked name
        When namesieve blocks that name
        Then the command reports the difference
        """
        self.pihole.entry("example.com", "domains", "allow", 0)
        self.when_compare("example.com\n")
        self.then_exit_code(1)
        self.then_output_has(
            "differs: example.com (groups default): Pi-hole allowed, "
            "namesieve blocked"
        )

    def test_entry_not_active(self) -> None:
        """Ignore the entries that Pi-hole does not apply.

        Given a disabled entry and an entry of a disabled group
        When the user compares the decisions
        Then these entries block nothing
        """
        self.pihole.entry("ok.example", "gravity", "block", 0, enabled=False)
        self.pihole.groups.append({"id": 2, "name": "off", "enabled": False})
        self.pihole.entry("ok.example", "domains", "deny", 2)
        self.when_compare("ok.example\n")
        self.then_exit_code(0)

    def test_client_groups_differ(self) -> None:
        """Report a client that gets different groups.

        Given a Pi-hole that puts a client in other groups
        And a client that only Pi-hole knows
        When the user compares the configurations
        Then the command names each client and both sets of groups
        """
        self.pihole.clients.clear()
        self.pihole.client(MAC, 0)
        self.pihole.client("192.0.2.0/24", 1)
        self.when_compare("ok.example\n")
        self.then_exit_code(1)
        self.then_output_has(
            f"differs: client {MAC}: Pi-hole groups default, "
            "namesieve groups adults\n"
        )
        self.then_output_has(
            "differs: client 192.0.2.0/24: Pi-hole groups adults, "
            "namesieve groups default\n"
        )

    def test_client_with_two_groups(self) -> None:
        """Compare each set of groups that a client has.

        Given a client that is in two groups
        When the user compares the decisions
        Then the command also compares the two groups together
        """
        self.pihole.client("192.0.2.7", 0, 1)
        self.when_compare("ok.example\n")
        self.then_output_has("tiers:       adults; default; adults, default\n")

    def test_names_without_a_comparison(self) -> None:
        """Count the names that have no comparison.

        Given a name that is not valid and a special domain
        When the user compares the decisions
        Then the command counts them as skipped
        """
        self.when_compare("a..example\nuse-application-dns.net\nok.example\n")
        self.then_exit_code(0)
        self.then_output_has("names:       1\nskipped:     2\n")

    def test_password(self) -> None:
        """Log in to a Pi-hole with a password.

        Given a Pi-hole that needs a password
        When the user gives a password file
        Then the command reads the Pi-hole
        """
        self.pihole.password = "secret"
        self.given_file("password", "secret\n")
        self.when_compare("ok.example\n", "--password-file", "password")
        self.then_exit_code(0)
        assert self.pihole.logins == 1

    def test_password_over_http(self) -> None:
        """Warn when the password goes over http.

        Given a Pi-hole with an http URL that needs a password
        When the user gives a password file
        Then a warning says that the password goes as clear text
        """
        self.pihole.password = "secret"
        self.given_file("password", "secret\n")
        self.when_compare("ok.example\n", "--password-file", "password")
        self.then_error_has("--pihole: the password goes as clear text")

    def test_no_password_no_warning(self) -> None:
        """Do not warn without a password.

        Given a Pi-hole with an http URL that needs no password
        When the user compares with no password file
        Then there is no warning
        """
        self.when_compare("ok.example\n")
        assert "clear text" not in self.result.stderr

    def test_pihole_fails(self) -> None:
        """Stop if Pi-hole does not answer.

        Given a Pi-hole that replies with an error
        When the user compares the decisions
        Then the command reports the failed request
        And it reports no result
        """
        self.pihole.status = 500
        self.when_compare("ok.example\n")
        self.then_exit_code(1)
        self.then_error_has("error: request for groups failed")
        self.then_output_is("")

    def test_exact_deny_beats_allow_list(self) -> None:
        """Apply an exact deny entry before an allow list, as Pi-hole does.

        Given a name in an exact deny entry and in an allow list
        When namesieve blocks that name also
        Then the command reports no difference
        And a regex deny entry does not have this priority
        """
        self.pihole.entry("ads.other.example", "gravity", "allow", 1)
        self.pihole.entry("ok.example", "gravity", "allow", 0)
        self.pihole.entry("ok.example", "domains", "deny", 0, form="regex")
        self.when_compare("ads.other.example\nok.example\n")
        self.then_exit_code(0)

    def test_group_names_without_case(self) -> None:
        """Compare a group that has capital letters in the config.

        Given a config group whose name differs only in case
        When Pi-hole blocks a name for that group only
        Then the command reports the difference
        """
        self.pihole.entry("ok.example", "gravity", "block", 1)
        upper = CONFIG.replace("adults", "Adults")
        self.when_compare("ok.example\n", text=upper)
        self.then_exit_code(1)
        self.then_output_has("differs: ok.example (groups adults)")

    def test_group_only_in_config(self) -> None:
        """Do not pass a group that has no comparison.

        Given a config group that Pi-hole does not have
        When the user compares the decisions
        Then the command reports the group as a difference
        """
        self.when_compare("ok.example\n", text=CONFIG + "\n[groups.guests]\n")
        self.then_exit_code(1)
        self.then_output_has("differs: group guests: not a group of Pi-hole\n")

    def test_end_of_a_subnet(self) -> None:
        """Compare the two ends of each subnet.

        Given a subnet that is smaller in Pi-hole than in the config
        When the user compares the configurations
        Then the command reports the subnet
        """
        self.pihole.client("192.0.2.0/25", 1)
        subnet = """
[[clients]]
match = "192.0.2.0/24"
groups = ["adults"]
"""
        self.when_compare("ok.example\n", text=CONFIG + subnet)
        self.then_exit_code(1)
        self.then_output_has(
            "differs: client 192.0.2.0/24: Pi-hole groups default, "
            "namesieve groups adults\n"
        )

    def test_default_group_off(self) -> None:
        """Give no group to an unknown client if the default group is off.

        Given a Pi-hole with a disabled default group
        And a client that only the config knows
        When the user compares the configurations
        Then the command reports no Pi-hole group for that client
        """
        self.pihole.groups[0]["enabled"] = False
        self.pihole.clients.clear()
        self.when_compare("ok.example\n")
        self.then_output_has(
            f"differs: client {MAC}: Pi-hole groups (none), "
            "namesieve groups adults\n"
        )

    def test_control_characters(self) -> None:
        """Keep control characters of the API away from the terminal.

        Given a client and a group of Pi-hole with control characters
        When the user compares the decisions
        Then the output has the names without these characters
        """
        self.pihole.group(2, "red\x1b[31m")
        self.pihole.client("192.0.2.77", 2)
        self.pihole.client("desk\x1b[2J\ndifferences: 0", 0)
        self.when_compare("example.com\n")
        self.then_exit_code(1)
        self.then_output_has("client desk?[2J?differences: 0: only an IP")
        self.then_output_has("Pi-hole groups red?[31m,")
        assert "\x1b" not in self.result.stdout
