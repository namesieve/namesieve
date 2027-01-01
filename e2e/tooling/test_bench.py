"""Scenarios of the bench script."""

import re

from tooling.tooling_base_test_case import SCRIPT, ToolingBaseTestCase


class TestBench(ToolingBaseTestCase):
    """The script installs only code that it has checked."""

    def test_pihole_installer_is_pinned(self) -> None:
        """Run the Pi-hole installer only from a pinned commit.

        Given the script of the bench with a hash of a commit
        When the step checks out another commit
        Then the step fails
        And the installer does not run
        """
        text = SCRIPT.read_text()
        assert re.search(r"^PIHOLE_COMMIT=[0-9a-f]{40}$", text, re.M)
        code, out, calls = self.run_step(wrong=True)
        assert code != 0
        assert "finished" not in out
        assert "--branch v" in calls
        assert "basic-install.sh" not in calls

    def test_pihole_installer_runs_after_the_check(self) -> None:
        """Run the Pi-hole installer when the commit is the pinned one.

        Given the script of the bench
        When the step checks out the pinned commit
        Then the installer runs
        """
        code, out, calls = self.run_step(wrong=False)
        assert code == 0
        assert "finished" in out
        assert "basic-install.sh" in calls
