"""check_tracked_files 变异钉：未跟踪/引用未入仓即红
（bug-hunt7 第16队 P2-4）。

Run: python3 -m unittest tools.test_check_tracked_files
"""
import os
import tempfile
import unittest

from tools.check_tracked_files import check, referenced_paths


class TrackedFilesTest(unittest.TestCase):
    def test_clean_tree_passes(self):
        self.assertEqual(check(tracked=["tools/check_x.py"],
                               untracked=[],
                               refs={"tools/check_x.py"},
                               manifest=["tools/check_x.py"],
                               on_disk={"tools/check_x.py"},
                               ignored=[]), [])

    def test_untracked_fails(self):
        fails = check(tracked=[], untracked=["new_tool.py"],
                      refs=set(), manifest=[], on_disk=set(),
                      ignored=[])
        self.assertTrue(any("未入清单" in f for f in fails), fails)

    def test_referenced_but_untracked_fails(self):
        fails = check(tracked=["tools/check_x.py"], untracked=[],
                      refs={"tools/check_x.py",
                            "tools/check_y.py"},
                      manifest=["tools/check_x.py"],
                      on_disk={"tools/check_x.py"}, ignored=[])
        self.assertTrue(any("check_y" in f for f in fails), fails)

    def test_referenced_paths_from_workflows(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.path.join(tmp, ".github", "workflows")
            os.makedirs(directory)
            with open(os.path.join(directory, "main.yml"),
                      "w") as fh:
                fh.write("jobs:\n  gate:\n    steps:\n"
                         "      - run: python3 "
                         "tools/check_x.py\n"
                         "      - run: node "
                         "launcher/node/thin/index.js\n"
                         "      - paths: ['tools/check_*.py']\n")
            self.assertEqual(
                referenced_paths(tmp),
                {"tools/check_x.py",
                 "launcher/node/thin/index.js"})


if __name__ == "__main__":
    unittest.main()


class Hunt8ManifestTest(unittest.TestCase):
    def test_manifest_missing_disk_fails(self):
        # 快照漏带测试钉：CI 未跟踪恒空，清单项磁盘缺失即红。
        fails = check(tracked=["tools/check_x.py"], untracked=[],
                      refs=set(),
                      manifest=["tools/check_x.py",
                                "tools/test_pin.py"],
                      on_disk={"tools/check_x.py"}, ignored=[])
        self.assertTrue(any("磁盘缺失" in f for f in fails), fails)

    def test_unlisted_visible_fails_and_untracked_listed_passes(self):
        self.assertTrue(check(
            tracked=[], untracked=["new.py"], refs=set(),
            manifest=[], on_disk=set(), ignored=[]))
        self.assertEqual(check(
            tracked=[], untracked=["new.py"], refs=set(),
            manifest=["new.py"], on_disk={"new.py"},
            ignored=[]), [])

    def test_ref_forms(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.path.join(tmp, ".github", "workflows")
            os.makedirs(directory)
            with open(os.path.join(directory, "main.yml"),
                      "w") as fh:
                fh.write(
                    "jobs:\n  gate:\n    steps:\n"
                    "      - run: python3 ./tools/check_x.py\n"
                    "      - run: python3 -m unittest "
                    "tools.test_check_x\n"
                    "      - uses: ./.github/workflows/reuse.yml\n"
                    "      - run: cat docs/abi-v1.md\n"
                    "      - run: python3 "
                    "${{ github.workspace }}/tools/check_y.py\n")
            self.assertEqual(
                referenced_paths(tmp),
                {"tools/check_x.py", "tools/test_check_x.py",
                 ".github/workflows/reuse.yml", "docs/abi-v1.md",
                 "tools/check_y.py"})

    def test_ignored_product_file_fails(self):
        fails = check(tracked=[], untracked=[], refs=set(),
                      manifest=[], on_disk=set(),
                      ignored=["tools/assets.json",
                               "tools/__pycache__/x.pyc"])
        self.assertTrue(any("gitignore" in f for f in fails), fails)
