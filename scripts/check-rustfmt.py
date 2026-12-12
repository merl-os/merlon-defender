#!/usr/bin/env python3
"""Check rustfmt on added or edited lines without rewriting the working tree."""
import difflib
import os
from pathlib import Path
import re
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args])


def edited_lines(base, path):
    diff = git("diff", "--no-color", "--no-ext-diff", "--no-renames", "-U0",
               base, "--", path)
    for start, count in re.findall(rb"^@@ -[0-9,]+ \+(\d+)(?:,(\d+))? @@", diff, re.M):
        first = int(start) - 1
        yield from range(first, first + int(count or 1))


def violations(source, formatted, edited):
    changes = difflib.SequenceMatcher(None, source, formatted, autojunk=False)
    for kind, first, end, _, _ in changes.get_opcodes():
        if kind == "equal":
            continue
        if kind == "insert":
            # A missing line belongs to the boundary between the two neighbours.
            first, end = max(0, first - 1), first + 1
        affected = edited.intersection(range(first, end))
        if affected:
            yield min(affected) + 1


def main(base):
    paths = git("diff", "--no-renames", "--name-only", "--diff-filter=AM", "-z",
                base, "--", "crates/**/*.rs")
    failed = False
    for raw in paths.split(b"\0"):
        if not raw:
            continue
        path = Path(os.fsdecode(raw))
        if path.is_symlink():
            continue
        edited = set(edited_lines(base, path))
        if not edited:
            continue
        source = path.read_bytes()
        formatted = subprocess.check_output(
            ["rustfmt", "--edition", "2024", "--emit", "stdout"], input=source
        )
        for number in violations(source.splitlines(True), formatted.splitlines(True), edited):
            print(f"{path}:{number}: rustfmt requires changes")
            failed = True
    if failed:
        print("Run cargo fmt --all and review the diff before committing.")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "HEAD"))
