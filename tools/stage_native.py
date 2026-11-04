#!/usr/bin/env python3
"""Generate packages/zerotier_flutter/rust inside a disposable payload snapshot.

native_payload.py copies the checkout into a fresh directory (no .git) and runs
this script there with --staged-root. The plugin's rust/ directory is generated
by tools/zerotier_dart_package.py stage from the tracked crates, and that tool
reads the tracked file list from git, so the snapshot is committed once (with a
throwaway identity) to give it one. The developer checkout is never touched.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys

GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.excludesFile=/dev/null",
       "-c", "commit.gpgsign=false", "-c", "user.name=payload", "-c", "user.email=payload@localhost"]


def stage(root, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError(f"Expected a full source revision, got {revision!r}")
    # native_payload snapshots into an empty Git repository. Refuse to change
    # a developer checkout with history, including an isolated worktree.
    if subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=root,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        raise ValueError("Native staging requires a disposable snapshot without Git history")
    if (root / "packages/zerotier_flutter/rust").exists():
        raise ValueError("Refusing stale or reused native staging output")
    tool = root / "tools/zerotier_dart_package.py"
    if not tool.is_file():
        raise ValueError(f"Missing staging tool: {tool}")
    subprocess.run([*GIT, "add", "-A"], cwd=root, check=True)
    subprocess.run([*GIT, "commit", "--quiet", "-m", f"payload snapshot of {revision}"], cwd=root, check=True)
    subprocess.run([sys.executable, str(tool), "stage"], cwd=root, check=True)
    if not (root / "packages/zerotier_flutter/rust/Cargo.toml").is_file():
        raise ValueError("Staging produced no rust/Cargo.toml")
    print(f"Staged packages/zerotier_flutter/rust from source revision {revision}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--staged-root", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    stage(args.staged_root.resolve(), args.revision)


if __name__ == "__main__":
    main()
