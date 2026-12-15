"""check_binary_hygiene 凭据形态自测（含旧式 PEM 头漏检回归）。

Run: python3 -m unittest tools.test_check_binary_hygiene
"""
import unittest

from tools.check_binary_hygiene import credential_categories


class CredentialShapesTest(unittest.TestCase):
    def test_old_style_pem_with_headers(self):
        pem = (b"-----BEGIN RSA PRIVATE KEY-----\n"
               b"Proc-Type: 4,ENCRYPTED\n"
               b"DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n"
               b"\n" + b"A" * 64 + b"\n" + b"B" * 64 + b"\n"
               b"-----END RSA PRIVATE KEY-----\n")
        self.assertIn("pem-private-key", credential_categories(pem))

    def test_pem_header_alone_is_legit(self):
        # core.go 运行时 PEM 编码自生成钥，头字面量在每个产物里。
        self.assertEqual(
            credential_categories(b"-----BEGIN EC PRIVATE KEY-----"), [])

    def test_other_shapes(self):
        self.assertIn("aws-access-key",
                      credential_categories(b"AKIA" + b"1" * 16))
        self.assertIn("slack-token",
                      credential_categories(b"xoxb-1234567890ab"))
        self.assertIn("github-token",
                      credential_categories(b"ghp_" + b"A" * 36))


if __name__ == "__main__":
    unittest.main()
