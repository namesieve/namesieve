"""Write test_scenarios.md from the docstrings of the tests.

Usage: build_docs.py [--check]
The script reads the Python files. It does not import them. It finds each
class that extends BaseTestCase, also through other base classes.
"""

import ast
import sys
from pathlib import Path

BASE = "BaseTestCase"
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
    return ["", f"#### {lines[0]}", "", *(f"- {step}" for step in steps)]


def find_classes(directory: Path) -> dict[str, tuple[Path, ast.ClassDef]]:
    """Return the file and the node of each class, sorted by file."""
    classes = {}
    for path in sorted(directory.rglob("*.py")):
        if any(p.startswith(".") for p in path.relative_to(directory).parts):
            continue
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if not isinstance(node, ast.ClassDef):
                continue
            if node.name in classes:
                other = classes[node.name][0]
                sys.exit(f"{node.name} is in {other} and in {path}")
            classes[node.name] = path, node
    return classes


def extends_base(
    name: str, classes: dict[str, tuple[Path, ast.ClassDef]]
) -> bool:
    """Tell if a class is the first base class or extends it at any level."""
    if name == BASE:
        return True
    if name not in classes:
        return False
    bases = classes[name][1].bases
    return any(
        extends_base(base.id, classes)
        for base in bases
        if isinstance(base, ast.Name)
    )


def render(directory: Path) -> str:
    """Return the text of test_scenarios.md for the tests in a directory."""
    lines = []
    area = None
    classes = find_classes(directory)
    for name, (path, node) in classes.items():
        tests = [
            item
            for item in node.body
            if isinstance(item, ast.FunctionDef)
            and item.name.startswith("test_")
        ]
        if not tests:
            continue
        if not extends_base(name, classes):
            sys.exit(f"{path}: {name} does not extend {BASE}")
        if path.parent != area:
            area = path.parent
            lines += ["", f"## {area.relative_to(directory).as_posix()}"]
        summary = ast.get_docstring(node) or ""
        lines += ["", f"### {name}", "", summary]
        for test in tests:
            lines += scenario(path, test)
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
