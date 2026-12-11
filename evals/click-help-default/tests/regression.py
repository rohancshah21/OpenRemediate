"""Verifier-owned cases adapted from Pallets Click PR #3299 (see LICENSE.click)."""

import json
import sys
from pathlib import Path


class _StrictEq:
    """Stand-in for a default that rejects comparison to strings."""

    def __eq__(self, other):
        if isinstance(other, str):
            raise ValueError("cannot compare to string")
        return NotImplemented

    def __str__(self):
        return "strict"


def render_case(click, default, expected):
    try:
        option = click.Option(["--limit"], default=default, show_default=True)
        context = click.Context(click.Command("cli"))
        message = option.get_help_record(context)[1]
        if expected not in message:
            raise AssertionError(f"Expected {expected!r} in {message!r}")
    except Exception as error:
        return {"status": "failed", "error_type": type(error).__name__, "message": str(error)}
    return {"status": "passed", "message": message}


def main():
    source = Path.cwd().resolve() / "src"
    expected_file = source / "click" / "__init__.py"
    sys.path.insert(0, str(source))
    import click

    imported = Path(click.__file__).resolve()
    if imported != expected_file:
        raise RuntimeError(f"Expected Click from {expected_file}; imported {imported}")
    cases = {
        "strict_equality": render_case(click, _StrictEq(), "[default: strict]"),
        "empty_string": render_case(click, "", '[default: ""]'),
    }
    print(json.dumps({"click_source": str(imported), "cases": cases}))
    return int(any(case["status"] != "passed" for case in cases.values()))


if __name__ == "__main__":
    sys.exit(main())
