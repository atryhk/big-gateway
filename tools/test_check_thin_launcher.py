"""Negative test for the check_thin memfd whitelist gate.

The gate once shipped with its arguments swapped, so it passed
unconditionally. This test mutates a copy of the launcher tree
with extra memfd_create calls and requires the gate to go red.
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestMemfdWhitelistGate(unittest.TestCase):
    def run_gate(self, mutate):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            shutil.copytree(ROOT / "launcher", root / "launcher")
            (root / "tools").mkdir()
            for name in ("check_thin_launcher.py", "clean_engine.c",
                         "signing_policy.json"):
                shutil.copy(ROOT / "tools" / name, root / "tools" / name)
            for name in ("console_page.go", "console_text.go"):
                shutil.copy(ROOT / name, root / name)
            if mutate:
                thin = root / "launcher/python/thin/app.py"
                thin.write_text(
                    thin.read_text(encoding="utf-8")
                    + "\n# memfd_create memfd_create memfd_create\n",
                    encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "tools/check_thin_launcher.py"],
                cwd=root, capture_output=True, text=True)
            return proc

    def test_unmutated_tree_passes(self):
        proc = self.run_gate(mutate=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_extra_memfd_create_fails(self):
        proc = self.run_gate(mutate=True)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("FAIL  python thin memfd whitelist", proc.stdout)


if __name__ == "__main__":
    unittest.main()
