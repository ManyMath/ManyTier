#!/usr/bin/env python3
"""Build and inspect private Cargo archives; never publish to a registry."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tomllib


PARTS = ("crypto", "protocol", "node", "service", "ffi", "cli")
# Packages with portions ported from ZeroTier One under Apache-2.0 (see NOTICE).
APACHE_PARTS = ("crypto", "node")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_dependencies(manifest, versions):
    for category in ("dependencies", "dev-dependencies", "build-dependencies"):
        for alias, dependency in manifest.get(category, {}).items():
            if not isinstance(dependency, dict):
                continue
            require("path" not in dependency, f"Archive dependency {alias} still uses a path")
            package = dependency.get("package", alias)
            if package in versions:
                require(dependency.get("version") == versions[package],
                        f"Archive dependency {package} has an unexpected version constraint")
    for target in manifest.get("target", {}).values():
        check_dependencies(target, versions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-dirty", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    git = lambda *items: subprocess.check_output(["git", *items], cwd=root, text=True).strip()
    dirty = bool(git("status", "--porcelain"))
    require(args.allow_dirty or not dirty, "Use a clean checkout or explicitly allow a dirty candidate")
    versions = {}
    for part in PARTS:
        directory = root / "crates" / f"zerotier-{part}"
        manifest = tomllib.loads((directory / "Cargo.toml").read_text())
        package = manifest["package"]
        require(package["name"] == f"manytier-{part}", "Unexpected package identity")
        versions[package["name"]] = package["version"]
        for name in ("LICENSE", "NOTICE", *(("LICENSE-APACHE",) if part in APACHE_PARTS else ())):
            require((directory / name).read_bytes() == (root / name).read_bytes(),
                    f"{directory / name} differs from the workspace copy")
    planet = (root / "tests/fixtures/planet.bin").read_bytes()
    require((root / "crates/zerotier-protocol/data/planet.bin").read_bytes() == planet,
            "Protocol package planet fixture differs from the existing workspace fixture")
    evidence = {"source_revision": git("rev-parse", "HEAD"), "source_dirty": dirty,
                "scope": "Private Cargo archives with staged local dependencies; no publication",
                "status": "incomplete", "packages": {}}
    (output / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    env = dict(os.environ, CARGO_TARGET_DIR=str(output / "target"))
    # A caller such as CI can provide its own isolated Cargo home. Otherwise use
    # the task output directory, never a shared installer/cache-cleanup action.
    env.setdefault("CARGO_HOME", str(output / "cargo-home"))
    command = ["cargo", "package", "--workspace", "--exclude", "shadow-node", "--locked"]
    if args.allow_dirty:
        command.append("--allow-dirty")
    with (output / "cargo-package.log").open("w") as log:
        subprocess.run(command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    for part in PARTS:
        name = f"manytier-{part}"
        version = versions[name]
        prefix = f"{name}-{version}"
        archive = output / "target/package" / f"{prefix}.crate"
        with tarfile.open(archive) as payload:
            def read(relative):
                member = payload.getmember(f"{prefix}/{relative}")
                require(member.isfile(), f"Archive entry {relative} is not a regular file")
                return payload.extractfile(member).read()
            for filename in ("LICENSE", "NOTICE", *(("LICENSE-APACHE",) if part in APACHE_PARTS else ())):
                require(read(filename) == (root / filename).read_bytes(), f"Wrong archived {filename}")
            manifest = tomllib.loads(read("Cargo.toml").decode())
            require(manifest["package"]["name"] == name, "Wrong archived package identity")
            check_dependencies(manifest, versions)
            if part == "protocol":
                require(read("data/planet.bin") == planet, "Wrong archived planet fixture")
            if part != "cli":
                require(manifest["lib"]["name"] == f"zerotier_{part}", "Library target name changed")
            else:
                require(any(target["name"] == "manytier" for target in manifest["bin"]),
                        "CLI binary name changed")
        evidence["packages"][name] = {"version": version, "archive": str(archive),
                                      "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
    evidence["planet_sha256"] = hashlib.sha256(planet).hexdigest()
    evidence["status"] = "passed"
    (output / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
