#!/usr/bin/env python3
"""Run cleanup regression cases exclusively in disposable Git checkouts."""
import os
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parent


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="manytier-cleanup-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name) / "repo"
        scripts = self.root / "tests/shadow"
        scripts.mkdir(parents=True)
        for name in ["cleanup-validation-workspace.sh", "validation-paths.sh"]:
            shutil.copy2(SOURCE / name, scripts / name)
        subprocess.run(["git", "init", "-q", self.root], check=True)
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith("MANYTIER_")}

    def clean(self, **env):
        return subprocess.run(
            ["bash", self.root / "tests/shadow/cleanup-validation-workspace.sh"],
            env={**self.env, **env}, capture_output=True, text=True,
        )

    def test_tracked_bundle_survives_while_untracked_bundle_is_removed(self):
        tracked = self.root / "tests/shadow/artifacts/verify-baseline/evidence.txt"
        tracked.parent.mkdir(parents=True)
        tracked.write_text("preserve me")
        disposable = tracked.parent.parent / "run-old"
        disposable.mkdir()
        (disposable / "evidence.txt").write_text("temporary")
        subprocess.run(["git", "-C", self.root, "add", tracked], check=True)
        result = self.clean()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(tracked.read_text(), "preserve me")
        self.assertFalse(disposable.exists())

    def test_external_scratch_is_rejected(self):
        outside = Path(self.scratch.name) / "outside"
        outside.mkdir()
        marker = outside / "keep"
        marker.write_text("preserve me")
        result = self.clean(MANYTIER_VALIDATION_SCRATCH_ROOT=str(outside))
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(marker.exists())

    def test_git_index_inspection_error_fails_closed(self):
        disposable = self.root / "tests/shadow/artifacts/run-old"
        disposable.mkdir(parents=True)
        tools = Path(self.scratch.name) / "bin"
        tools.mkdir()
        real_git = shutil.which("git")
        wrapper = tools / "git"
        import shlex
        wrapper.write_text("#!/bin/bash\nif [[ $3 == ls-files ]]; then exit 128; fi\nexec "
                           + shlex.quote(real_git) + ' "$@"\n')
        wrapper.chmod(0o755)
        result = self.clean(PATH=str(tools) + os.pathsep + self.env["PATH"])
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(disposable.exists())

    def test_docker_uses_tools_independently_of_registry_home(self):
        scripts = self.root / "tests/shadow"
        shutil.copy2(SOURCE / "run-privileged-live-docker.sh", scripts)
        manifest = scripts / "write-self-hosted-validation-manifest.sh"
        manifest.write_text("#!/bin/sh\nexit 0\n")
        manifest.chmod(0o755)
        tools = Path(self.scratch.name) / "tool bin"
        tools.mkdir()
        for name in ["cargo", "rustc", "rustup", "shadow", "zerotier-one"]:
            executable = tools / name
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)
        docker = tools / "docker"
        docker.write_text("#!/usr/bin/env python3\nimport os,json,sys\n"
                          "open(os.environ['CAPTURE'], 'w').write(json.dumps(sys.argv[1:]))\n")
        docker.chmod(0o755)
        registry = Path(self.scratch.name) / "registry cache"
        registry.mkdir()
        capture = Path(self.scratch.name) / "docker.json"
        result = subprocess.run(
            ["bash", scripts / "run-privileged-live-docker.sh"],
            env={**self.env, "PATH": str(tools) + os.pathsep + self.env["PATH"],
                 "CARGO_HOME": str(registry), "CAPTURE": str(capture),
                 "MANYTIER_SHADOW_BIN": str(tools / "shadow"),
                 "MANYTIER_ZEROTIER_ONE_BIN": str(tools / "zerotier-one")},
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = json.loads(capture.read_text())
        self.assertIn(str(tools) + ":/opt/manytier-cargo-bin:ro", arguments)
        self.assertNotIn(str(registry) + "/bin", ":".join(arguments))
        # Paths are environment arguments, never interpolated into shell code.
        command = arguments[arguments.index("bash") + 2]
        self.assertNotIn(str(registry), command)
        self.assertNotIn(str(tools), command)

    def test_invalid_git_checkout_fails_closed(self):
        shutil.rmtree(self.root / ".git")
        disposable = self.root / "tests/shadow/artifacts/run-old"
        disposable.mkdir(parents=True)
        result = self.clean()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(disposable.exists())


if __name__ == "__main__":
    unittest.main()
