"""Shared steps of the tooling scenarios."""

import re
import subprocess
from pathlib import Path

from base_test_case import BaseTestCase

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


class ToolingBaseTestCase(BaseTestCase):
    """Shared steps of the tooling scenarios."""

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
