"""Shared steps of the command line scenarios."""

from base_test_case import BaseTestCase


class CliBaseTestCase(BaseTestCase):
    """Shared steps of the command line scenarios."""

    # The config that `when_compare` uses.
    compare_config = ""

    def explain(self, domain: str, *args: str) -> None:
        """Run explain with config.toml."""
        self.when_run("explain", domain, "--config", "config.toml", *args)

    def when_compare(
        self, names: str, *extra: str, text: str | None = None
    ) -> None:
        """Run `compare` with a list of names."""
        self.given_config(text or self.compare_config)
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
