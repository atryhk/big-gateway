"""ci_check_coverage 变异钉：注释/echo/heredoc 冒充调用不算数
（bug-hunt6 第16队）。

Run: python3 -m unittest tools.test_ci_check_coverage
"""
import unittest

from tools.ci_check_coverage import called_in_run


class CalledInRunTest(unittest.TestCase):
    def test_real_call_counts(self):
        self.assertEqual(
            called_in_run("python3 tools/check_assets.py\n"),
            {"check_assets.py"})
        self.assertEqual(
            called_in_run("node tools/check_node_probe.js && true"),
            {"check_node_probe.js"})
        self.assertEqual(
            called_in_run("python3 tools/check_assets.py # note"),
            {"check_assets.py"})

    def test_comment_echo_heredoc_do_not_count(self):
        for run in ("# python3 tools/check_assets.py\n",
                    "echo 'python3 tools/check_assets.py'\n",
                    'echo "python3 tools/check_assets.py"\n',
                    "python3 - <<'PY'\n"
                    "print('python3 tools/check_assets.py')\nPY\n",
                    "grep -q check_assets.py tools/x.py\n"):
            self.assertEqual(called_in_run(run), set(), run)


if __name__ == "__main__":
    unittest.main()
