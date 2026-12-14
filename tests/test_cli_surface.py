"""The command-line surface (subcommands and their option strings) never loses an entry by accident.

The UI and scripts drive firmbom through its CLI, so a refactor of ``cli.py`` (plan step 7.4) must keep every
command and option. ``tests/cli_surface.json`` records them; adding a command or option needs no change here.
Removing one on purpose: delete it from the JSON in the same commit.

    python tests/test_cli_surface.py --update   # rewrite the JSON from today's parser (review the diff)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

SURFACE = Path(__file__).with_name("cli_surface.json")


class _Captured(Exception):
    def __init__(self, parser: argparse.ArgumentParser):
        self.parser = parser


def _parser() -> argparse.ArgumentParser:
    from firmbom import cli
    orig = argparse.ArgumentParser.parse_args

    def capture(self, *a, **kw):
        raise _Captured(self)

    argparse.ArgumentParser.parse_args = capture  # type: ignore[method-assign]
    try:
        cli.main([])
    except _Captured as c:
        return c.parser
    finally:
        argparse.ArgumentParser.parse_args = orig  # type: ignore[method-assign]
    raise AssertionError("cli.main did not build a parser")


def surface(parser: argparse.ArgumentParser, prefix: str = "firmbom") -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    opts: list[str] = []
    for act in parser._actions:
        if isinstance(act, argparse._SubParsersAction):
            for name, sp in act.choices.items():
                out.update(surface(sp, f"{prefix} {name}"))
        elif act.option_strings:
            opts.extend(act.option_strings)
        else:
            opts.append(f"<{act.dest}>")
    out[prefix] = sorted(opts)
    return dict(sorted(out.items()))


def test_no_command_or_option_disappeared():
    recorded = json.loads(SURFACE.read_text(encoding="utf-8"))
    now = surface(_parser())
    missing = [f"{cmd} {opt}" for cmd, opts in recorded.items() for opt in opts if opt not in now.get(cmd, [])]
    missing += [cmd for cmd in recorded if cmd not in now]
    assert not missing, ("commands or options removed from the CLI (if on purpose, delete them from "
                         "tests/cli_surface.json):\n  " + "\n  ".join(sorted(set(missing))))


def test_python_dash_m_firmbom_runs_the_cli():
    import firmbom
    src = str(Path(firmbom.__file__).resolve().parents[1])
    r = subprocess.run([sys.executable, "-m", "firmbom", "--version"], capture_output=True, text=True,
                       env={**__import__("os").environ, "PYTHONPATH": src}, timeout=120)
    assert r.returncode == 0 and r.stdout.startswith("firmbom "), (r.returncode, r.stdout, r.stderr)


if __name__ == "__main__" and "--update" in sys.argv:
    SURFACE.write_text(json.dumps(surface(_parser()), indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {SURFACE}")
