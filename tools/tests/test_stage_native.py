import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("stage_native", Path(__file__).parents[1] / "stage_native.py")
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)
REVISION = "0123456789abcdef0123456789abcdef01234567"


class StageNativeTests(unittest.TestCase):
    def test_revision_must_be_a_full_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "full source revision"):
                stage.stage(Path(tmp), "main")

    def test_refuses_a_checkout_with_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            subprocess.run([*stage.GIT, "commit", "--quiet", "--allow-empty", "-m", "history"], cwd=root, check=True)
            with self.assertRaisesRegex(ValueError, "without Git history"):
                stage.stage(root, REVISION)

    def test_refuses_stale_staging_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            (root / "packages/zerotier_flutter/rust").mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "stale or reused"):
                stage.stage(root, REVISION)

    def test_requires_the_staging_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            with self.assertRaisesRegex(ValueError, "Missing staging tool"):
                stage.stage(root, REVISION)


if __name__ == "__main__":
    unittest.main()
