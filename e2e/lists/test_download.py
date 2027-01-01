"""Scenarios of the list downloader."""

import os
import signal
import threading
import time

import pytest

from lists.lists_base_test_case import ListsBaseTestCase
from stubs.list_server import ListServer

RECORDS = {
    ("ads.example.net", "A"): ["192.0.2.66"],
    ("new.example.net", "A"): ["192.0.2.67"],
}


def config(
    url: str, upstream: int = 53, interval: int = 3600, wait: int = 30
) -> str:
    """Return a config with one list that has a URL."""
    return f"""
[dns]
listen = ["127.0.0.1:0"]
upstreams = ["127.0.0.1:{upstream}"]

[downloads]
directory = "cache"
interval_seconds = {interval}
start_wait_seconds = {wait}

[groups.default]

[[lists]]
url = "{url}"
groups = ["default"]
"""


def large_list(first: str, count: int) -> str:
    """Return a list with `count` names. `first` is one of them."""
    other = "".join(f"||n{n}.example.org^\n" for n in range(count - 1))
    return f"||{first}^\n{other}"


class TestDownload(ListsBaseTestCase):
    """The server downloads the lists and keeps a copy."""

    @pytest.fixture(autouse=True)
    def list_server(self):
        """Serve a list for each scenario."""
        self.lists = ListServer("||ads.example.net^\n")
        yield
        self.lists.stop()

    def serve(self, interval: int = 3600, wait: int = 30) -> None:
        """Start an upstream and the server."""
        if not self.upstream:
            self.given_upstream(RECORDS)
        port = self.upstream.port
        self.when_serving(config(self.lists.url, port, interval, wait))

    def restart(self) -> None:
        """Stop the server and start it again."""
        self.server.terminate()
        self.server.wait(timeout=10)
        self.serve()

    def then_blocked(self, name: str) -> None:
        """Check that the server blocks a name."""
        self.when_query(name)
        self.then_answers_are("0.0.0.0")

    def test_download(self) -> None:
        """Download a list and use it.

        Given a list at a URL
        When the server starts
        Then it blocks the names of the list
        """
        self.serve()
        self.then_server_logs("lists updated")
        self.then_blocked("ads.example.net")

    def test_copy_at_startup(self) -> None:
        """Use the last copy when the list server fails.

        Given a list that was downloaded before
        When the server starts and the download fails
        Then it blocks the names of the copy
        """
        self.serve()
        self.then_server_logs("lists updated")
        self.lists.status = 500
        self.restart()
        self.then_blocked("ads.example.net")
        self.then_server_logs("download failed")
        self.then_blocked("ads.example.net")

    def test_refresh(self) -> None:
        """Load a changed list at the next interval.

        Given a running server with an interval of one second
        When the list gets a new name
        Then the server blocks it
        """
        self.serve(interval=1)
        self.then_server_logs("lists updated")
        self.lists.body = "||new.example.net^\n"
        self.then_server_logs("lists updated")
        self.then_server_logs("lists updated")
        self.then_blocked("new.example.net")
        self.when_query("ads.example.net")
        self.then_answers_are("192.0.2.66")

    def test_web_page(self) -> None:
        """Do not replace a copy with a web page.

        Given a list that was downloaded before
        When the URL returns a web page
        Then the server keeps the copy
        """
        self.serve(interval=1)
        self.then_server_logs("lists updated")
        self.lists.body = "<html>the service is down</html>\n"
        self.then_server_logs("no usable entries")
        self.then_blocked("ads.example.net")

    def test_retry(self) -> None:
        """Try again after a failed first download.

        Given a list server that fails
        When the list server works again
        Then the server blocks the names of the list
        """
        self.lists.status = 500
        self.serve(interval=1)
        self.then_server_logs("download failed")
        self.lists.status = 200
        self.then_server_logs("lists updated")
        self.then_blocked("ads.example.net")

    def test_slow_list_server(self) -> None:
        """Answer queries during a download.

        Given a list server that is slow
        When the server starts
        Then it answers when the start wait ends
        """
        self.lists.delay = 30
        self.serve(wait=1)
        self.when_query("ads.example.net")
        self.then_answers_are("192.0.2.66")

    def test_explain_uses_the_copy(self) -> None:
        """Explain with a downloaded list.

        Given a list that the server downloaded
        When the user asks about a listed name
        Then the answer is that it is blocked
        """
        self.serve()
        self.then_server_logs("lists updated")
        self.when_run("explain", "ads.example.net", "--config", "config.toml")
        self.then_exit_code(0)
        assert "block" in self.result.stdout.lower()
        assert "not loaded" not in self.result.stderr

    def test_first_start(self) -> None:
        """Block from the first query on a new host.

        Given a list that was never downloaded
        When the server starts to listen
        Then it blocks the names of the list
        """
        self.lists.delay = 1
        self.serve()
        self.then_blocked("ads.example.net")

    def test_early_retry(self) -> None:
        """Try a list without a copy again soon.

        Given a failed first download and an interval of one hour
        When the list server works again
        Then the list is loaded after some seconds
        """
        self.lists.status = 500
        self.serve()
        self.then_server_logs("download failed")
        self.lists.status = 200
        self.then_server_logs("lists updated", timeout=20)
        self.then_blocked("ads.example.net")

    def test_shrunken_list(self) -> None:
        """Keep a copy when the new list is much smaller.

        Given a list with 200 names
        When the URL returns less than half of them
        Then the server keeps the copy and writes a warning
        """
        self.lists.body = large_list("ads.example.net", 200)
        self.serve(interval=1)
        self.then_server_logs("lists updated")
        self.lists.body = large_list("new.example.net", 99)
        self.then_server_logs("download has 99 entries, the copy has 200")
        self.then_blocked("ads.example.net")

    def test_shrunken_list_after_a_week(self) -> None:
        """Accept a much smaller list when the copy is old.

        Given a copy of 200 names that is more than 7 days old
        When the URL returns less than half of them
        Then the server uses the new list
        """
        self.lists.body = large_list("ads.example.net", 200)
        self.serve()
        self.then_server_logs("lists updated")
        (copy,) = (self.workdir / "cache").glob("*.list")
        old = time.time() - 8 * 86400
        os.utime(copy, (old, old))
        self.lists.body = large_list("new.example.net", 99)
        self.restart()
        self.then_server_logs("lists updated")
        self.then_blocked("new.example.net")

    def test_list_above_the_limit(self) -> None:
        """Do not use a list that is too large.

        Given a list that was downloaded before
        When the URL returns more than two million names
        Then the server keeps the copy and writes a warning
        And it blocks the names of the copy also after a restart
        """
        self.serve(interval=1)
        self.then_server_logs("lists updated")
        self.lists.body = large_list("new.example.net", 2_000_001)
        self.then_server_logs("the list is too large", timeout=30)
        self.then_blocked("ads.example.net")
        self.lists.status = 500
        self.restart()
        self.then_blocked("ads.example.net")

    def test_copy_above_the_limit(self) -> None:
        """Start with a copy that is too large.

        Given a copy with more than two million names
        When the server starts and the download fails
        Then it writes a warning and answers queries
        """
        self.serve()
        self.then_server_logs("lists updated")
        (copy,) = (self.workdir / "cache").glob("*.list")
        copy.write_text(large_list("ads.example.net", 2_000_001))
        self.lists.status = 500
        self.server.terminate()
        self.server.wait(timeout=10)
        self.serve()
        self.then_server_logs("the list is too large")
        self.when_query("ads.example.net")
        self.then_answers_are("192.0.2.66")

    def test_list_that_grows_fast(self) -> None:
        """Keep a copy when the new list is much larger.

        Given a list with 200 names
        When the URL returns more than 100000 names
        Then the server keeps the copy and writes a warning
        """
        self.lists.body = large_list("ads.example.net", 200)
        self.serve(interval=1)
        self.then_server_logs("lists updated")
        self.lists.body = large_list("new.example.net", 100_001)
        self.then_server_logs("download has 100001 entries, the copy has 200")
        self.then_blocked("ads.example.net")

    def test_reload_during_the_start(self) -> None:
        """Do not stop when a reload comes during the start.

        Given a server that waits for the first download of a list
        When it gets SIGHUP
        Then it starts, reads the config again and blocks the names
        """
        self.lists.delay = 2
        hangup = threading.Timer(
            1, lambda: self.server.send_signal(signal.SIGHUP)
        )
        hangup.start()
        self.serve()
        self.then_server_logs("config reloaded")
        self.then_blocked("ads.example.net")
