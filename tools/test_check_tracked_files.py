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
                               refs={"tools/check_x.py"}), [])

    def test_untracked_fails(self):
        fails = check(tracked=[], untracked=["new_tool.py"],
                      refs=set())
        self.assertTrue(any("未跟踪" in f for f in fails), fails)

    def test_referenced_but_untracked_fails(self):
        fails = check(tracked=["tools/check_x.py"], untracked=[],
                      refs={"tools/check_x.py",
                            "tools/check_y.py"})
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
