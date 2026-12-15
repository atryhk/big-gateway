"""publish_pack 签名策略/降级拒绝/脱敏自测（小/大影形态）。

合影 publish_pack.py 是拒发旧脚本，本文件在合影只测脱敏与拒发
入口存在性，签名策略用例自动跳过（无 sign_manifest）。

Run: python3 -m unittest tools.test_publish_pack
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import publish_pack as pp


class PublishPackTest(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        for key in ("MANIFEST_SIGNING_KEY", "REQUIRE_SIGNING",
                    "EDGE_TOKEN", "GITHUB_STEP_SUMMARY"):
            os.environ.pop(key, None)

    def tearDown(self):
        self.env.stop()

    def test_token_not_in_clone_url(self):
        calls = []
        with mock.patch.object(pp, "run",
                               lambda args, cwd=None: calls.append(args)):
            pp.clone("owner/pack", "main", "sekret", Path("/tmp/x"))
        flat = " ".join(" ".join(c) for c in calls)
        self.assertNotIn("sekret", flat)
        self.assertIn("https://github.com/owner/pack.git", flat)

    def test_redact(self):
        os.environ["EDGE_TOKEN"] = "sekret-value"
        if hasattr(pp, "redact"):
            out = pp.redact("fatal https://x-access-token:sekret-value"
                            "@github.com/o/r.git sekret-value")
            self.assertNotIn("sekret-value", out)

    @unittest.skipUnless(hasattr(pp, "sign_manifest"), "legacy heying")
    def test_unsigned_only_when_declared(self):
        with mock.patch.object(pp, "signing_policy",
                               return_value="unsigned-declared"):
            raw, sig = pp.sign_manifest({"assets": []})
            self.assertIsNone(sig)
            self.assertIn(b"rollback_counter", raw)
        for policy in ("required", ""):
            with mock.patch.object(pp, "signing_policy",
                                   return_value=policy):
                with self.assertRaises(SystemExit):
                    pp.sign_manifest({"assets": []})

    @unittest.skipUnless(hasattr(pp, "sign_manifest"), "legacy heying")
    def test_require_signing_refuses(self):
        os.environ["REQUIRE_SIGNING"] = "1"
        with mock.patch.object(pp, "signing_policy",
                               return_value="unsigned-declared"):
            with self.assertRaises(SystemExit):
                pp.sign_manifest({"assets": []})

    @unittest.skipUnless(hasattr(pp, "sign_manifest"), "legacy heying")
    def test_signed_when_key_present(self):
        import base64
        os.environ["MANIFEST_SIGNING_KEY"] = base64.b64encode(
            bytes(range(32))).decode()
        raw, sig = pp.sign_manifest({"assets": []})
        self.assertEqual(json.loads(sig)["alg"], "ed25519")

    @unittest.skipUnless(hasattr(pp, "previously_signed"), "legacy")
    def test_previously_signed_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            self.assertFalse(pp.previously_signed(work))
            (work / pp.MANIFEST).parent.mkdir(parents=True)
            # 未签名信封也带 key_id/计数：不能误判已签。
            (work / pp.MANIFEST).write_text(json.dumps(
                {"key_id": "k", "rollback_counter": 1}))
            self.assertFalse(pp.previously_signed(work))
            (work / (pp.MANIFEST + ".sig")).write_text("{}")
            self.assertTrue(pp.previously_signed(work))
            (work / (pp.MANIFEST + ".sig")).unlink()
            (work / pp.SIGNING_STATE).write_text(
                json.dumps({"signed": True}))
            self.assertTrue(pp.previously_signed(work))


class MissingTokenPolicyTest(unittest.TestCase):
    """缺 EDGE_TOKEN 口径门禁（小/大/合三仓同一文件）。

    小/大：workflow ::warning:: + ❌ summary 声明 pack 未更新需手动
    同步，步骤 exit 0 不拖红 Build；有 token 发布失败仍 exit 1。
    合影：fail-closed 警告跳过保持（ready=false / exit 0、不发布）。
    publish 脚本直跑缺 token 三仓都拒发 exit 2，不假装成功。
    """

    def setUp(self):
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        for key in ("MANIFEST_SIGNING_KEY", "REQUIRE_SIGNING",
                    "EDGE_TOKEN", "GITHUB_STEP_SUMMARY"):
            os.environ.pop(key, None)

    def tearDown(self):
        self.env.stop()

    def _workflow(self):
        root = Path(__file__).resolve().parent.parent
        return (root / ".github" / "workflows" / "main.yml").read_text(
            encoding="utf-8")

    def test_script_direct_missing_token_refuses(self):
        with mock.patch.object(pp.sys, "argv",
                               ["publish_pack.py", "--src", "artifacts"]):
            self.assertEqual(pp.main(), 2)

    def test_workflow_missing_token_policy(self):
        wf = self._workflow()
        self.assertNotIn("::error::EDGE_TOKEN", wf)
        if "Publish to edge-kit-heying" in wf:
            # 合影 fail-closed 跳过保持。
            self.assertIn("::warning::EDGE_TOKEN", wf)
            self.assertIn("❌ 合影 pack 未发布（fail-closed 跳过）", wf)
            self.assertIn('echo "ready=false"', wf)
            self.assertIn("steps.secrets.outputs.ready == 'true'", wf)
            return
        step = wf[wf.index("Publish to the pack repository"):]
        missing, _, publish = step.partition(
            "if ! python3 tools/publish_pack.py")
        # 缺 token：warning + 醒目 ❌ + 手动同步声明 + exit 0。
        self.assertIn("::warning::EDGE_TOKEN is not configured", missing)
        self.assertIn("pack NOT updated", missing)
        self.assertIn("manual pack sync required", missing)
        self.assertIn("### ❌ pack 未更新：EDGE_TOKEN 未配置，需手动同步",
                      missing)
        self.assertIn("release 资产已上传", missing)
        self.assertIn("exit 0", missing)
        self.assertNotIn("exit 1", missing)
        self.assertNotIn("::error::", missing)
        # 有 token：发布失败仍真失败。
        self.assertIn(
            "::error::publish to the pack repository failed", publish)
        self.assertIn("exit 1", publish)


if __name__ == "__main__":
    unittest.main()
