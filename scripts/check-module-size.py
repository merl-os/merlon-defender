#!/usr/bin/env python3
"""Limit new Rust modules to 600 lines and prevent larger modules from growing."""
import os
from pathlib import Path
import subprocess
import sys

LIMIT = 600


def git(*args):
    return subprocess.check_output(["git", *args])


def check(base):
    paths = git("diff", "--no-renames", "--diff-filter=AMT", "--name-only",
                "-z", base, "--", "crates/**/*.rs")
    failed = False
    for raw in paths.split(b"\0"):
        if not raw:
            continue
        path = Path(os.fsdecode(raw))
        if path.is_symlink() or not path.is_file():
            continue
        count = len(path.read_bytes().splitlines())
        if count <= LIMIT:
            continue
        previous = 0
        if git("ls-tree", "-z", base, "--", str(path)):
            previous = len(git("show", f"{base}:{path}").splitlines())
        if count > previous:
            print(f"{path} has {count} lines (allowed {max(previous, LIMIT)}). "
                  "Extract a focused submodule.", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(check(sys.argv[1] if len(sys.argv) > 1 else "HEAD"))
