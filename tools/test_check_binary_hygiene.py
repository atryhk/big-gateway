"""check_binary_hygiene 凭据形态自测（含旧式 PEM 头漏检回归）。

Run: python3 -m unittest tools.test_check_binary_hygiene
"""
import hashlib
import unittest

from tools.check_binary_hygiene import credential_categories
from tools.scrub import KNOWN_PUBLIC_PEM_SHA256, zero_known_public_pem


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

    def test_ec_and_rsa_pem_still_hit(self):
        # 合成体（非真钥）：门禁无白名单，真 EC/RSA 形态必须命中。
        for kind in (b"EC", b"RSA"):
            pem = (b"-----BEGIN " + kind + b" PRIVATE KEY-----\n"
                   + b"Q" * 64 + b"\n" + b"R" * 64 + b"\n"
                   + b"-----END " + kind + b" PRIVATE KEY-----\n")
            self.assertIn("pem-private-key", credential_categories(pem))

    def test_truncated_pem_two_body_lines_hits(self):
        pem = (b"-----BEGIN PRIVATE KEY-----\n"
               + b"S" * 64 + b"\n" + b"T" * 64 + b"\n")
        self.assertIn("pem-private-key", credential_categories(pem))

    def test_other_shapes(self):
        self.assertIn("aws-access-key",
                      credential_categories(b"AKIA" + b"1" * 16))
        self.assertIn("slack-token",
                      credential_categories(b"xoxb-1234567890ab"))
        self.assertIn("github-token",
                      credential_categories(b"ghp_" + b"A" * 36))


class ScrubKnownPublicPemTest(unittest.TestCase):
    """scrub 只清指纹在册的公开 PEM；未在册的真泄漏原样留给门禁杀。"""

    BLOCK = (b"-----BEGIN EC PRIVATE KEY-----\n"
             + b"Q" * 64 + b"\n" + b"R" * 32 + b"\n"
             b"-----END EC PRIVATE KEY-----")

    def test_listed_block_zeroed(self):
        data = bytearray(b"xx" + self.BLOCK + b"yy")
        known = {hashlib.sha256(self.BLOCK).hexdigest()}
        self.assertEqual(zero_known_public_pem(data, known), 1)
        self.assertEqual(bytes(data),
                         b"xx" + b"\x00" * len(self.BLOCK) + b"yy")
        self.assertEqual(credential_categories(bytes(data)), [])

    def test_unlisted_block_untouched_and_gate_hits(self):
        data = bytearray(b"xx" + self.BLOCK + b"yy")
        self.assertEqual(zero_known_public_pem(data, set()), 0)
        self.assertEqual(bytes(data), b"xx" + self.BLOCK + b"yy")
        self.assertIn("pem-private-key",
                      credential_categories(bytes(data)))

    def test_fingerprint_table_shape(self):
        # 上游 hello 三件套（参数/私钥/证书）；只存指纹，不存材料。
        self.assertEqual(len(KNOWN_PUBLIC_PEM_SHA256), 3)
        for digest in KNOWN_PUBLIC_PEM_SHA256:
            self.assertRegex(digest, r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
