"""check_console_plain 变异钉（hunt8 第16队 P2-3）。

Run: python3 -m unittest tools.test_check_console_plain
"""
import unittest

from tools.check_console_plain import (
    registration_violations, scan_go_text)

# 禁词拼接构造，测试文件本身不留字面量。
WORD = "蜜" + "罐"


class ConsolePlainTest(unittest.TestCase):
    def test_indirect_variable_and_helper(self):
        self.assertTrue(scan_go_text(
            "x.go", 'msg := "%s已关闭"\nconsoleLogPush(msg)\n' % WORD))
        self.assertTrue(scan_go_text(
            "x.go", 'func note() string { return "%s" }\n' % WORD))

    def test_concat_and_escape_and_paren(self):
        self.assertTrue(scan_go_text(
            "x.go", 'consoleLogPush("蜜" + "罐已关闭")\n'))
        self.assertTrue(scan_go_text(
            "x.go", 'consoleLogPush("\\u871c\\u7f50")\n'))
        self.assertTrue(scan_go_text(
            "x.go", 'consoleLogPush("ok) " + "%s")\n' % WORD))

    def test_branch_literal_and_case_variant(self):
        self.assertTrue(scan_go_text(
            "x.go", 'if warming { s = "%s" }\n' % WORD))
        self.assertTrue(scan_go_text(
            "x.go", 's := "Decoy"\n'))

    def test_comment_and_clean_literal_pass(self):
        self.assertEqual(scan_go_text(
            "x.go", '// %s\ns := "服务正常"\n' % WORD), [])

    def test_registration_forms(self):
        registered = {"known"}
        for text in ('var foo = consoleText("x")\n',
                     'foo string = consoleText("x")\n',
                     'func f() { foo := consoleText("x") }\n',
                     '\tfoo = consoleText("x")\n'):
            self.assertTrue(
                registration_violations(text, registered), text)
        self.assertEqual(registration_violations(
            'var known = consoleText("x")\n', registered), [])
        self.assertTrue(registration_violations(
            'consoleLogPush(consoleText("x"))\n', registered))


if __name__ == "__main__":
    unittest.main()
