"""Scenarios of the reload on SIGHUP."""

import signal
import time

import pytest

from server.server_base_test_case import ServerBaseTestCase
from stubs.list_server import ListServer

RECORDS = {
    ("ads.example.net", "A"): ["192.0.2.66"],
    ("www.example.test", "A"): ["192.0.2.80"],
}


def config(upstream: int, extra: str = "", wait: int = 30) -> str:
    """Return a config without a block list."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]

[downloads]
directory = "cache"
interval_seconds = 1
start_wait_seconds = {wait}

[groups.default]
{extra}
"""


class TestReload(ServerBaseTestCase):
    """The server reads the config again on SIGHUP."""

    @pytest.fixture(autouse=True)
    def list_server(self):
        """Serve a list for each scenario."""
        self.lists = ListServer("||ads.example.net^\n")
        yield
        self.lists.stop()

    def url_list(self) -> str:
        """Return the config of the list of the list server."""
        url = self.lists.url
        return f'[[lists]]\nurl = "{url}"\ngroups = ["default"]\n'

    def serve(self, extra: str = "", wait: int = 30) -> None:
        """Start an upstream and the server."""
        self.given_upstream(RECORDS)
        self.when_serving(config(self.upstream.port, extra, wait))

    def reload(self, extra: str, log: str = "config reloaded") -> None:
        """Write a new config and send SIGHUP."""
        self.given_config(config(self.upstream.port, extra))
        self.server.send_signal(signal.SIGHUP)
        self.then_server_logs(log)

    def then_address(self, name: str, address: str) -> None:
        """Check the address of a name."""
        self.when_query(name)
        self.then_answers_are(address)

    def test_new_rule(self) -> None:
        """Use a new rule after SIGHUP.

        Given a running server with a cached answer
        When a deny rule for the name is added and the server gets SIGHUP
        Then the name is blocked
        """
        self.serve()
        self.then_address("www.example.test", "192.0.2.80")
        rule = 'action = "deny"\nexact = "www.example.test"'
        self.reload(f'[[rules]]\n{rule}\ngroups = ["default"]')
        self.then_address("www.example.test", "0.0.0.0")

    def test_config_with_an_error(self) -> None:
        """Keep the old config after an error.

        Given a running server with a deny rule
        When the config gets an error and the server gets SIGHUP
        Then it logs the error
        And the rule still blocks
        """
        rule = 'action = "deny"\nexact = "www.example.test"'
        self.serve(f'[[rules]]\n{rule}\ngroups = ["default"]')
        self.reload("[nonsense]", "reload failed")
        self.then_address("www.example.test", "0.0.0.0")

    def test_new_list(self) -> None:
        """Download a new list on reload.

        Given a running server without lists
        When a list with a URL is added and the server gets SIGHUP
        Then the names of the list are blocked
        """
        self.serve()
        self.then_address("ads.example.net", "192.0.2.66")
        self.reload(self.url_list())
        self.then_address("ads.example.net", "0.0.0.0")

    def test_removed_list(self) -> None:
        """Stop the downloads of a removed list.

        Given a server that downloads a list each second
        When the list is removed and the server gets SIGHUP
        Then the downloads stop
        And the name is not blocked
        """
        self.serve(self.url_list())
        self.reload("")
        time.sleep(1.5)
        before = self.lists.requests
        time.sleep(2.5)
        assert self.lists.requests == before
        self.then_address("ads.example.net", "192.0.2.66")

    def test_stop_during_reload(self) -> None:
        """Stop at once during a reload.

        Given a reload that waits for a slow list server
        When the server gets SIGTERM
        Then it stops at once
        """
        self.serve()
        self.lists.delay = 30
        self.given_config(config(self.upstream.port, self.url_list()))
        self.server.send_signal(signal.SIGHUP)
        time.sleep(1)
        self.server.terminate()
        assert self.server.wait(timeout=5) == 0

    def test_old_downloads_stop(self) -> None:
        """Stop a download pass of the old config.

        Given a server that downloads the first of two slow lists
        When the lists are removed and the server gets SIGHUP
        Then it does not download the second list
        """
        self.lists.delay = 2
        other = self.url_list().replace("list.txt", "other.txt")
        lists = self.url_list() + other
        self.serve(lists, wait=0)
        self.reload("")
        time.sleep(4)
        assert self.lists.requests == 1
