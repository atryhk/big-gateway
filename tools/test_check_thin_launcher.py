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
    def run_gate(self, mutate, mutate_fn=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            shutil.copytree(ROOT / "launcher", root / "launcher")
            (root / "tools").mkdir()
            for name in ("check_thin_launcher.py", "clean_engine.c",
                         "signing_policy.json", "publish_pack.py",
                         "measure_lowmem.sh"):
                shutil.copy(ROOT / "tools" / name, root / "tools" / name)
            for name in ("console_page.go", "console_text.go"):
                shutil.copy(ROOT / name, root / name)
            if mutate_fn is not None:
                mutate_fn(root)
            elif mutate:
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


class TestHunt7ThinGate(unittest.TestCase):
    """hunt7 第16队：资产地址串仓/词表三表对齐变异。"""

    def test_asset_repo_swap_fails(self):
        # thin 资产地址换成别仓（前缀仍是 edge-kit）：旧版
        # 前缀匹配 PASS，精确匹配必须红。
        def swap(root):
            for rel in ("launcher/python/thin/app.py",
                        "launcher/node/thin/index.js"):
                path = root / rel
                text = path.read_text(encoding="utf-8")
                text = text.replace("edge-kit-heying", "edge-kit")
                text = text.replace("edge-kit-xl", "edge-kit")
                if "atryhk/edge-kit/main" in text and \
                        "edge-kit" == \
                        __import__("re").search(
                            r'DEFAULT_REPO = "atryhk/([^"]+)"',
                            (root / "tools/publish_pack.py")
                            .read_text()).group(1):
                    text = text.replace("atryhk/edge-kit/main",
                                        "atryhk/edge-kit-xl/main")
                path.write_text(text, encoding="utf-8")
        proc = TestMemfdWhitelistGate().run_gate(
            mutate=False, mutate_fn=swap)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("asset base exact pack repo", proc.stdout)

    def test_self_report_words_in_thin_fail(self):
        # 中继/大门/小径/实质：/emoji 曾只在部分词表里。
        def inject(root):
            thin = root / "launcher/python/thin/app.py"
            thin.write_text(
                thin.read_text(encoding="utf-8")
                + "\n# 中继 大门 小径 实质： \U0001f42d\n",
                encoding="utf-8")
        proc = TestMemfdWhitelistGate().run_gate(
            mutate=False, mutate_fn=inject)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)

    def test_word_tables_aligned(self):
        import re
        from tools.check_thin_launcher import (
            COMMON_SELF_REPORT, CONSOLE_ONLY_WORDS, SELF_REPORT,
            SENSITIVE)
        self.assertEqual(set(SELF_REPORT),
                         set(COMMON_SELF_REPORT))
        self.assertTrue(set(COMMON_SELF_REPORT)
                        <= set(SENSITIVE))
        go = (ROOT / "console_plain_test.go").read_text(
            encoding="utf-8")
        match = re.search(r"banned := \[\]string\{(.*?)\}",
                          go, re.S)
        self.assertIsNotNone(match)
        banned = set(re.findall(r'"([^"]+)"', match.group(1)))
        self.assertEqual(
            banned,
            set(COMMON_SELF_REPORT) | set(CONSOLE_ONLY_WORDS))
