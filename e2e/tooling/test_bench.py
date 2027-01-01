"""Scenarios of the bench script."""

import re
import subprocess
from pathlib import Path

from tooling.tooling_base_test_case import ToolingBaseTestCase

SCRIPT = Path(__file__).resolve().parents[2] / "bench/lxc.sh"

# Run `up_pihole` from the script in a `&&` list, where `set -e` is off.
# The stub of `in_ct` records each command, and fails the commit check.
HARNESS = r"""
set -euo pipefail
{variables}
state=/s export_dir=/e
create() { :; }
ct_id() { echo 1; }
put() { :; }
in_ct() {{
    echo "$2" >>"$CALLS"
    case $2 in *rev-parse*) [ -z "$WRONG" ] ;; esac
}}
{function}
true && up_pihole && echo finished
"""


def function(text: str) -> str:
    """Return the function `up_pihole` of the script."""
    start = text.index("up_pihole() {")
    return text[start : text.index("\n}\n", start) + 3]


class TestBench(ToolingBaseTestCase):
    """The script installs only code that it has checked."""

    def run_step(self, wrong: bool) -> tuple[int, str, str]:
        """Run `up_pihole` with stubs. Return the code, output and calls."""
        text = SCRIPT.read_text()
        variables = "\n".join(re.findall(r"^PIHOLE_\w+=.*$", text, re.M))
        script = HARNESS.replace("{{", "{").replace("}}", "}")
        script = script.replace("{variables}", variables)
        script = script.replace("{function}", function(text))
        calls = self.workdir / "calls"
        calls.write_text("")
        result = subprocess.run(
            ["bash", "-c", script],
            env={
                "CALLS": str(calls),
                "WRONG": "x" if wrong else "",
                "PATH": "/usr/bin:/bin",
            },
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return result.returncode, result.stdout, calls.read_text()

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
