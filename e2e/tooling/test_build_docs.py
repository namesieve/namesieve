"""Scenarios of the script that writes test_scenarios.md."""

import pytest

import build_docs
from tooling.tooling_base_test_case import ToolingBaseTestCase

BASES = '''
class BaseTestCase:
    """The first base class."""


class AreaBaseTestCase(BaseTestCase):
    """The base class of an area."""


class SpecialBaseTestCase(AreaBaseTestCase):
    """The base class of a special case."""
'''
SOURCE = '''
class TestThing(AreaBaseTestCase):
    """A thing does work."""

    def test_work(self):
        """Do the work.

        Given a thing
        When it runs
        Then it works
        """
'''


class TestBuildDocs(ToolingBaseTestCase):
    """build_docs.py writes the scenarios of the test files."""

    def given_tests(self, source: str) -> None:
        """Write the base classes and one test file."""
        self.given_file("area/area_base_test_case.py", BASES)
        self.given_file("area/test_thing.py", source)

    def test_render(self) -> None:
        """Write the classes and scenarios of a test file.

        Given a test file with one scenario in a focus area
        When the document is rendered
        Then it has the area, the class, the summary and the steps
        """
        self.given_tests(SOURCE)
        text = build_docs.render(self.workdir)
        assert "## area\n\n### TestThing\n\nA thing does work.\n" in text
        assert "#### Do the work.\n\n- Given a thing\n" in text
        assert "- Then it works\n" in text

    def test_missing_step(self) -> None:
        """Reject a scenario that is not complete.

        Given a test docstring without a Then line
        When the document is rendered
        Then the error names the test
        """
        self.given_tests(SOURCE.replace("Then it works", "It works"))
        with pytest.raises(SystemExit, match="test_work"):
            build_docs.render(self.workdir)

    def test_indirect_base_class(self) -> None:
        """Find a class that is many levels below the first base class.

        Given a test class that extends the base class of a special case
        When the document is rendered
        Then it has the scenario
        And it does not have the base classes
        """
        self.given_tests(
            SOURCE.replace("(AreaBaseTestCase)", "(SpecialBaseTestCase)")
        )
        text = build_docs.render(self.workdir)
        assert "### TestThing\n" in text
        assert "BaseTestCase" not in text

    def test_same_class_name(self) -> None:
        """Reject two classes with the same name.

        Given two test files with the same class name
        When the document is rendered
        Then the error names the class
        """
        self.given_tests(SOURCE)
        self.given_file("other/test_thing.py", SOURCE)
        with pytest.raises(SystemExit, match="TestThing"):
            build_docs.render(self.workdir)

    def test_class_without_the_base_class(self) -> None:
        """Reject a test class that the document would not have.

        Given a test class that does not extend the first base class
        When the document is rendered
        Then the error names the class
        """
        self.given_tests(SOURCE.replace("(AreaBaseTestCase)", ""))
        with pytest.raises(SystemExit, match="TestThing"):
            build_docs.render(self.workdir)
