"""Scenarios for lists that have a secret in the URL."""

import pytest

from lists.lists_base_test_case import ListsBaseTestCase
from operations.test_metrics import TestMetrics as Metrics
from stubs.list_server import ListServer

SECRETS = ["user7", "pass7", "token7"]


class TestListNames(ListsBaseTestCase):
    """The user, the password and the query of a list URL are not shown."""

    metrics = Metrics.metrics
    then_metric = Metrics.then_metric

    @pytest.fixture(autouse=True)
    def list_server(self):
        """Serve a list for each scenario."""
        self.lists = ListServer("||ads.example.net^\n")
        self.url = self.lists.url.replace("//", "//user7:pass7@")
        self.url += "?token=token7"
        yield
        self.lists.stop()

    def config(self, *lists: str) -> str:
        """Return a config with metrics and the given lists."""
        head = (
            '[dns]\nlisten = ["127.0.0.1:0"]\nupstreams = ["127.0.0.1:53"]\n'
            '[metrics]\nlisten = "127.0.0.1:0"\n[groups.default]\n'
        )
        return head + "".join(
            f'[[lists]]\n{text}\ngroups = ["default"]\n' for text in lists
        )

    def then_no_secret(self, text: str) -> None:
        """Check that the text has no part of the secrets."""
        for secret in SECRETS:
            assert secret not in text, text

    def test_url_with_password(self) -> None:
        """Show the URL of a list without its secrets.

        Given a list whose URL has a user, a password and a token
        When the server blocks a name of the list
        Then the metrics, the logs and explain show the URL
        And they do not show the user, the password or the token
        """
        self.when_serving(self.config(f'url = "{self.url}"'))
        self.when_query("ads.example.net")
        self.then_answers_are("0.0.0.0")
        name = self.lists.url
        self.then_metric(f'namesieve_blocks_total{{source="{name}"}} 1')
        self.then_metric(f'namesieve_list_entries{{list="{name}"}} 1')
        self.then_metric(f'namesieve_list_download_ok{{list="{name}"}} 1')
        assert f'list_age_seconds{{list="{name}"}} ' in self.metrics()
        line = self.query_log.get(timeout=5)
        assert name in line
        self.when_run("explain", "ads.example.net", "--config", "config.toml")
        self.then_output_has(f"block list {name} (||ads.example.net^)")
        self.then_no_secret(self.metrics() + line + self.result.stdout)
        self.then_no_secret("".join(self.server_log) + self.result.stderr)

    def test_failed_download(self) -> None:
        """Show no secret after a failed download.

        Given a list with secrets in its URL, and a server that fails
        When namesieve tries to download the list
        Then the warning has the URL without the secrets
        """
        self.lists.status = 500
        self.when_serving(self.config(f'url = "{self.url}"'))
        log = "".join(self.server_log)
        assert f"http status: 500): {self.lists.url}\n" in log
        assert f"list not loaded: {self.lists.url} (no copy yet)" in log
        self.then_no_secret(log)

    def test_failed_redirect(self) -> None:
        """Show no secret after a bad redirect.

        Given a server whose reply is a redirect that is not valid
        When namesieve tries to download the list
        Then the warning does not show the location of the redirect
        """
        self.lists.status = 302
        self.lists.location = "/a b?token=token7"
        self.when_serving(self.config(f'url = "{self.url}"'))
        log = "".join(self.server_log)
        assert "download failed (" in log
        self.then_no_secret(log)

    def test_same_name(self) -> None:
        """Tell apart two lists that differ only in the query.

        Given two lists that differ only in the query of the URL
        When the server loads them
        Then each has the number of the list in its name
        """
        self.when_serving(
            self.config(f'url = "{self.url}"', f'url = "{self.url}2"')
        )
        for number in (1, 2):
            name = f"{self.lists.url} (list {number})"
            self.then_metric(f'namesieve_list_entries{{list="{name}"}} 1')

    def test_name_in_config(self) -> None:
        """Use the name that the config gives.

        Given a list with a name and with a secret in the path
        When the server blocks a name of the list
        Then the metrics show only the name
        """
        url = self.lists.url.replace("/list", "/token7/list")
        self.when_serving(self.config(f'name = "ads"\nurl = "{url}"'))
        self.when_query("ads.example.net")
        self.then_metric('namesieve_blocks_total{source="ads"} 1')
        self.then_metric('namesieve_list_entries{list="ads"} 1')
        self.then_no_secret(self.metrics() + "".join(self.server_log))

    @pytest.mark.parametrize(
        "user",
        [
            "user7:12#pass7",
            "user7:12/pass7",
            "user7:p@x/pass7",
            "user7:p@x#pass7",
            "x/token7",
        ],
    )
    def test_password_that_is_not_encoded(self, user: str) -> None:
        """Show no part of a URL that is not clear.

        Given a user or a password that is not percent-encoded
        When the server tries to download the list
        Then the logs and the metrics show only the number of the list
        """
        url = f"http://{user}@127.0.0.1:1/list"
        self.when_serving(self.config(f'url = "{url}"'))
        self.then_metric('namesieve_list_download_ok{list="list 1"} 0')
        self.then_no_secret(self.metrics() + "".join(self.server_log))

    @pytest.mark.parametrize(
        "line",
        [
            'url = "https://user7:pass7/x@lists.example/a?token=token7"',
            'url = "https://user7:p]/pass7@lists.example/a?token=token7"',
            'url = "https:/user7:pass7@lists.example/a?token=token7"',
            'path = "x"\naction = "https://user7:pass7@lists.example"',
            'path = "x"\n"https://user7:pass7@lists.example" = 1',
            'path = ["https://user7:pass7@lists.example"]',
            'url = "ftp://user7:pass7@lists.example/a?token=token7"',
            'url = "https://user7:pass7@lists.example/a?token=token7',
            'path = "https://user7:pass7@lists.example/a?token=token7"',
            'path = "https:/user7:pass7@lists.example/a?token=token7"',
            'uri = "https://user7:pass7@lists.example/a?token=token7"',
        ],
        ids=[
            "port",
            "bracket",
            "slash",
            "value",
            "key",
            "type",
            "scheme",
            "syntax",
            "path",
            "path-slash",
            "name",
        ],
    )
    def test_config_error(self, line: str) -> None:
        """Show no secret in a config error.

        Given a config with an error in the line of a URL
        When the user checks the config
        Then the error does not show the secrets
        """
        self.given_config(self.config(line))
        self.when_run("check", "config.toml")
        self.then_exit_code(1)
        self.then_error_has("error: ")
        self.then_no_secret(self.result.stderr)
