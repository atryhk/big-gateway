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

    def test_pubkey_block_bound_to_path(self):
        # 同名块套壳不豁免：只有绑定路径内的块算公钥白名单。
        self.assertTrue(scan_text(
            "evil.py", 'UPDATE_KEYS = ("%s",)\n' % B64_44))
        self.assertTrue(scan_text(
            "launcher/python/classic/app.py",
            'UPDATE_KEYS = ("%s",)\n' % B64_44))
        # Go releaseKeys 块（G1 通电面）只认 net_verify.go。
        self.assertEqual(scan_text(
            "net_verify.go",
            'var releaseKeys = []string{\n\t"%s",\n}\n' % B64_44),
            [])
        self.assertTrue(scan_text(
            "core.go",
            'var releaseKeys = []string{"%s"}\n' % B64_44))

    def test_export_flow_and_quoted_secret_literal(self):
        for text in ("export EDGE_TOKEN=abcdefghijklmnop1234\n",
                     "env: {EDGE_TOKEN: abcdefghijklmnop1234}\n",
                     '"EDGE_TOKEN": "abcdefghijklmnop1234"\n',
                     "FOO=1 MANIFEST_SIGNING_KEY=abcdefghijklmnop12\n"):
            self.assertIn("secret-env-literal",
                          [c for c, _n in scan_text("x.yml", text)],
                          text)
        self.assertEqual(scan_text(
            "x.yml", "EDGE_TOKEN: ${{ secrets.EDGE_TOKEN }}\n"), [])

    def test_base64url_seed_shape(self):
        url = "A" * 42 + "-="  # 43 字 urlsafe + 填充
        self.assertIn("b64-44-outside-pubkey-allowlist",
                      [c for c, _n in scan_text(
                          "x.py", 'k = "%s"\n' % url)])
        unpadded = "A" * 42 + "_"  # 43 字无填充
        self.assertIn("seed-literal",
                      [c for c, _n in scan_text(
                          "x.py", 'seed = "%s"\n' % unpadded)])

    def test_unscanned_classification(self):
        from tools.check_source_credentials import classify
        self.assertEqual(classify("x.so", 10),
                         "unscanned:binary-suffix")
        self.assertEqual(classify("x.zip", 10),
                         "unscanned:binary-suffix")
        self.assertTrue(classify("big.go", 5 * 1024 * 1024)
                        .startswith("unscanned:oversize"))
        self.assertEqual(classify("go.sum", 10), "hash-note")
        self.assertEqual(classify("core.go", 10), "scan")


if __name__ == "__main__":
    unittest.main()
