"""release_freshness 判定钉：旧 run 不降级、文档提交不误杀。

Run: python3 -m unittest tools.test_release_freshness
"""
import unittest

from tools.release_freshness import decide

PATTERNS = ["**.go", "tools/publish_pack.py", "!tools/check_x.py",
            "tools/check_*.py"]


class DecideTest(unittest.TestCase):
    def test_head_is_fresh(self):
        self.assertTrue(decide("abc", "abc", "identical", [],
                               PATTERNS)[0])

    def test_superseded_by_code_change(self):
        fresh, _ = decide("abc", "def", "ahead", ["core.go"],
                          PATTERNS)
        self.assertFalse(fresh)

    def test_docs_only_head_move_still_fresh(self):
        fresh, _ = decide("abc", "def", "ahead", ["README.md"],
                          PATTERNS)
        self.assertTrue(fresh)

    def test_diverged_and_truncated_fail_closed(self):
        self.assertFalse(decide("abc", "def", "diverged", [],
                                PATTERNS)[0])
        self.assertFalse(decide("abc", "def", "behind", [],
                                PATTERNS)[0])
        self.assertFalse(decide("abc", "def", "ahead",
                                ["f%d.md" % i for i in range(300)],
                                PATTERNS)[0])
        self.assertFalse(decide("", "def", "ahead", [],
                                PATTERNS)[0])


if __name__ == "__main__":
    unittest.main()
