"""Write test_scenarios.md from the docstrings of the tests.

Usage: build_docs.py [--check]
The script reads the test files. It does not import them.
"""

import ast
import sys
from pathlib import Path

BASE = "E2ETestCase"
HEADER = """# End-to-end test scenarios

`build_docs.py` writes this file from the test docstrings. Do not edit it.
"""


def scenario(path: Path, test: ast.FunctionDef) -> list[str]:
    """Return the Markdown lines of one test."""
    lines = (ast.get_docstring(test) or "").splitlines()
    steps = [line for line in lines[1:] if line.strip()]
    words = [line.split()[0] for line in steps]
    complete = all(word in words for word in ("Given", "When", "Then"))
    if not complete or lines[0].split()[0] in ("Given", "When", "Then"):
        sys.exit(
            f"{path.name}: {test.name} needs a summary line and "
            "Given, When and Then lines"
        )
    return ["", f"### {lines[0]}", "", *(f"- {step}" for step in steps)]


def render(directory: Path) -> str:
    """Return the text of test_scenarios.md for the tests in a directory."""
    lines = []
    for path in sorted(directory.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef) or BASE not in [
                base.id for base in node.bases if isinstance(base, ast.Name)
            ]:
                continue
            summary = ast.get_docstring(node) or ""
            lines += ["", f"## {node.name}", "", summary]
            for item in node.body:
                if isinstance(item, ast.FunctionDef):
                    if item.name.startswith("test_"):
                        lines += scenario(path, item)
    return HEADER + "\n".join(lines) + "\n"


def main(args: list[str]) -> int:
    """Write the file, or check that it is up to date."""
    directory = Path(__file__).parent
    target = directory / "test_scenarios.md"
    text = render(directory)
    if "--check" not in args:
        target.write_text(text, encoding="utf-8")
        return 0
    if target.exists() and target.read_text(encoding="utf-8") == text:
        return 0
    print(f"{target.name} is out of date: run make e2e-docs", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
