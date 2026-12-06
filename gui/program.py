"""
program.py — runs a pompom "program" file against a target directory.

A program file is JSON: a name, a `targets` map (logical names -> file
names created fresh under the output directory each run) and an
ordered `steps` list. Each step is CLI args with `{NAME}` placeholders
substituted from `targets` and from values earlier steps `capture`d
out of their own stdout via a regex (first capture group, matched with
MULTILINE so prefixes like "code:" anchor on line start).

This is what makes an E2E run retraceable: the program file is the
fixed script, the output directory is the target, and re-running the
same program against a fresh directory reproduces the same sequence
of CLI calls from scratch. Nothing here is pompom-specific plumbing —
it is just args-with-placeholders, substituted and shelled out to the
real CLI, same as a human typing each line.
"""
import json
import os
import re
from dataclasses import dataclass, field


@dataclass
class StepResult:
    args: list[str]
    code: int
    out: str
    err: str


@dataclass
class ProgramResult:
    name: str
    target_dir: str
    targets: dict[str, str]
    steps: list[StepResult] = field(default_factory=list)
    ok: bool = True


def load_program(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)


def _substitute(s: str, vars_: dict[str, str]) -> str:
    for name, val in vars_.items():
        s = s.replace("{" + name + "}", val)
    return s


def run_program(cli, program: dict, target_dir: str, on_step=None) -> ProgramResult:
    """cli: anything with .run(*args) -> (code, out, err), e.g. CliRunner.
    on_step: optional callback(StepResult) invoked after each step, for
    live logging — a program can be long, don't wait for the end."""
    os.makedirs(target_dir, exist_ok=True)

    targets = {
        name: os.path.join(target_dir, filename)
        for name, filename in program.get("targets", {}).items()
    }
    vars_: dict[str, str] = dict(targets)

    result = ProgramResult(name=program.get("name", "program"), target_dir=target_dir, targets=targets)

    for step in program.get("steps", []):
        args = [_substitute(a, vars_) for a in step["args"]]
        code, out, err = cli.run(*args)
        sr = StepResult(args=args, code=code, out=out, err=err)
        result.steps.append(sr)
        if on_step:
            on_step(sr)

        for name, pattern in step.get("capture", {}).items():
            m = re.search(pattern, out, re.MULTILINE)
            if m:
                vars_[name] = m.group(1)

        if code != 0 and not step.get("optional", False):
            result.ok = False
            break

    return result
