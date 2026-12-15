"""check_source_credentials 自测：形状命中/公钥白名单/豁免精确性。

假值全部拼接构造，文件本身不含真形状（扫描器整文件豁免，
但仍不留可抄的凭据形字面量）。

Run: python3 -m unittest tools.test_check_source_credentials
"""
import unittest

from tools.check_source_credentials import scan_text

B64_44 = "A" * 43 + "="


class SourceCredentialsTest(unittest.TestCase):
    def test_seed_assignment_rejected(self):
        hits = scan_text("x.py", 'seed = "%s"\n' % B64_44)
        self.assertIn("seed-literal", [c for c, _n in hits])

    def test_b64_44_outside_allowlist_rejected(self):
        hits = scan_text("x.py", 'k = "%s"\n' % B64_44)
        self.assertEqual(
            [c for c, _n in hits],
            ["b64-44-outside-pubkey-allowlist"])

    def test_pubkey_allowlist_blocks_pass(self):
        self.assertEqual(scan_text(
            "launcher/python/thin/app.py",
            'UPDATE_KEYS = (\n    "%s",\n)\n' % B64_44), [])
        self.assertEqual(scan_text(
            "launcher/node/thin/index.js",
            "const UPDATE_KEYS = [\n  '%s',\n];\n" % B64_44), [])
        self.assertEqual(scan_text(
            "heying_manifest.go",
            'var manifestPubKeys = []string{\n\t"%s",\n}\n' % B64_44),
            [])

    def test_token_shapes_rejected(self):
        tg = "123456789:" + "B" * 35
        self.assertIn("tg-bot-token",
                      [c for c, _n in scan_text("x.go", tg)])
        gh = "ghp_" + "C" * 36
        self.assertIn("github-token",
                      [c for c, _n in scan_text("x.md", gh)])

    def test_exemption_is_exact_path_and_category(self):
        tg = "123456789:" + "B" * 35
        # 声明豁免只免 classic 启动器的 TG 类别。
        self.assertEqual(
            scan_text("launcher/python/classic/app.py", tg), [])
        self.assertTrue(scan_text("launcher/python/thin/app.py", tg))
        gh = "ghp_" + "C" * 36
        self.assertTrue(scan_text(
            "launcher/python/classic/app.py", gh))

    def test_secret_env_literal_rejected_expression_passes(self):
        self.assertIn("secret-env-literal", [c for c, _n in scan_text(
            ".github/workflows/main.yml",
            "  MANIFEST_SIGNING_KEY: abcdefghijklmnop1234\n")])
        self.assertEqual(scan_text(
            ".github/workflows/main.yml",
            "  MANIFEST_SIGNING_KEY: "
            "${{ secrets.MANIFEST_SIGNING_KEY }}\n"), [])

    def test_pem_header_only_passes_body_rejected(self):
        header = "-----BEGIN " + "PRIVATE KEY-----\n"
        self.assertEqual(scan_text("core.go", header), [])
        body = header + "D" * 64 + "\n"
        self.assertIn("pem-private-key",
                      [c for c, _n in scan_text("x.pem", body)])


if __name__ == "__main__":
    unittest.main()
