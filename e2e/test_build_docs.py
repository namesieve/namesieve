"""Scenarios of the script that writes test_scenarios.md."""

import pytest

import build_docs
from base import E2ETestCase

SOURCE = '''
class TestThing(E2ETestCase):
    """A thing does work."""

    def test_work(self):
        """Do the work.

        Given a thing
        When it runs
        Then it works
        """
'''


class TestBuildDocs(E2ETestCase):
    """build_docs.py writes the scenarios of the test files."""

    def test_render(self) -> None:
        """Write the classes and scenarios of a test file.

        Given a test file with one scenario
        When the document is rendered
        Then it has the class, the summary and the steps
        """
        self.given_file("test_thing.py", SOURCE)
        text = build_docs.render(self.workdir)
        assert "## TestThing\n\nA thing does work.\n" in text
        assert "### Do the work.\n\n- Given a thing\n" in text
        assert "- Then it works\n" in text

    def test_missing_step(self) -> None:
        """Reject a scenario that is not complete.

        Given a test docstring without a Then line
        When the document is rendered
        Then the error names the test
        """
        self.given_file(
            "test_thing.py", SOURCE.replace("Then it works", "It works")
        )
        with pytest.raises(SystemExit, match="test_work"):
            build_docs.render(self.workdir)
