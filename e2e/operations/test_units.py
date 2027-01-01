"""Scenarios of the systemd units in deploy/systemd."""

from pathlib import Path

from operations.operations_base_test_case import OperationsBaseTestCase

UNITS = Path(__file__).resolve().parents[2] / "deploy/systemd"
# Keys of the server that the updater does not need, or has in another form.
EXCEPTIONS = {
    "DynamicUser",
    "AmbientCapabilities",
    "CapabilityBoundingSet",
    "RemoveIPC",
    "MemoryMax",
    "LimitNOFILE",
    "Environment",
    "Restart",
    "RestartSec",
    "RestartSteps",
    "RestartMaxDelaySec",
    "StartLimitIntervalSec",
    "ExecStart",
    "ExecReload",
    "Type",
    "RestrictAddressFamilies",
    "StateDirectory",
    "StateDirectoryMode",
    "UMask",
    "SystemCallFilter",
    "SystemCallErrorNumber",
    "After",
    "Wants",
    "Description",
    "WantedBy",
}


def settings(name: str) -> dict[str, list[str]]:
    """Return the keys and values of the lines of a unit."""
    found: dict[str, list[str]] = {}
    for line in (UNITS / name).read_text().splitlines():
        if "=" in line and not line.startswith(("#", "[")):
            key, _, value = line.partition("=")
            found.setdefault(key, []).append(value)
    return found


class TestUnits(OperationsBaseTestCase):
    """The updater has the protections of the server, where it can."""

    def test_updater_has_the_protections_of_the_server(self) -> None:
        """Give the updater each protection that the server has.

        Given the units of the server and of the updater
        When we compare their protections
        Then the updater has each one that the server has
        And the updater filters system calls and hides other processes
        """
        server = settings("namesieve.service")
        updater = settings("namesieve-update.service")
        missing = [
            key
            for key, value in server.items()
            if key not in EXCEPTIONS and updater.get(key) != value
        ]
        assert missing == []
        assert updater["SystemCallFilter"] == ["@system-service"]
        # Only the server reads the neighbor table.
        families = updater["RestrictAddressFamilies"]
        assert families == ["AF_INET AF_INET6 AF_UNIX"]
        assert updater["ProtectProc"] == ["invisible"]
        assert updater["ProcSubset"] == ["pid"]
