"""Shared steps of the list scenarios."""

from base_test_case import BaseTestCase

SECRETS = ["user7", "pass7", "token7"]


class ListsBaseTestCase(BaseTestCase):
    """Shared steps of the list scenarios."""

    def then_blocked(self, name: str) -> None:
        """Check that the server blocks a name."""
        self.when_query(name)
        self.then_answers_are("0.0.0.0")

    def then_no_secret(self, text: str) -> None:
        """Check that the text has no part of the secrets."""
        for secret in SECRETS:
            assert secret not in text, text
