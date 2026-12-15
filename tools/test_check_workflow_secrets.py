"""check_workflow_secrets 白名单门禁自测：旧正则七路绕过逐一变异。

Run: python3 -m unittest tools.test_check_workflow_secrets
"""
import copy
import unittest

import yaml

from tools.check_workflow_secrets import check_doc

BASE = yaml.safe_load("""
name: Build
on:
  push: {branches: [main]}
  workflow_dispatch:
    inputs:
      enable_argo: {type: boolean, default: true}
      argo_domain: {type: string}
permissions: {contents: read}
jobs:
  gate:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with: {persist-credentials: false}
  release:
    if: github.event_name == 'push'
    permissions: {contents: write}
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with: {persist-credentials: false}
      - env: {EDGE_TOKEN: "${{ secrets.EDGE_TOKEN }}"}
        run: echo publish
""")


def mutated(fn):
    doc = copy.deepcopy(BASE)
    fn(doc)
    return check_doc("main.yml", doc)


class WorkflowSecretsTest(unittest.TestCase):
    def test_base_passes(self):
        self.assertEqual(check_doc("main.yml", copy.deepcopy(BASE)), [])

    def test_synonym_input_name(self):
        # 旧门禁只查 token/secret 等词：tg_key/relay_dsn 直接绕过。
        fails = mutated(lambda d: d[True]["workflow_dispatch"]["inputs"]
                        .update({"tg_key": {"type": "string"}}))
        self.assertTrue(any("tg_key" in f for f in fails), fails)

    def test_quoted_and_flow_style_input(self):
        doc = yaml.safe_load("""
on: {workflow_dispatch: {inputs: {"relay_credential": {type: string}}}}
permissions: {contents: read}
jobs: {gate: {runs-on: ubuntu-24.04, steps: [{run: "true"}]}}
""")
        self.assertTrue(check_doc("launcher.yml", doc))

    def test_input_type_change(self):
        fails = mutated(lambda d: d[True]["workflow_dispatch"]["inputs"]
                        .update({"enable_argo": {"type": "string"}}))
        self.assertTrue(fails)

    def test_credential_shaped_default(self):
        fails = mutated(lambda d: d[True]["workflow_dispatch"]["inputs"]
                        .update({"argo_domain": {
                            "type": "string",
                            "default": "ghp_" + "A" * 36}}))
        self.assertTrue(fails)

    def test_write_all_and_other_job_write(self):
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"].update(
                {"permissions": "write-all"})))
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"].update(
                {"permissions": {"contents": "write"}})))
        self.assertTrue(mutated(
            lambda d: d.update({"permissions": {"contents": "write"}})))

    def test_secrets_inherit_and_reusable(self):
        self.assertTrue(mutated(
            lambda d: d["jobs"].update(
                {"call": {"uses": "./.github/workflows/x.yml",
                          "secrets": "inherit"}})))

    def test_secret_in_wrong_job(self):
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"]["steps"].append(
                {"env": {"T": "${{ secrets.EDGE_TOKEN }}"}, "run": "x"})))
        self.assertTrue(mutated(
            lambda d: d["jobs"]["release"]["steps"].append(
                {"env": {"T": "${{ secrets.OTHER_SECRET }}"}, "run": "x"})))

    def test_release_without_push_gate(self):
        self.assertTrue(mutated(
            lambda d: d["jobs"]["release"].pop("if")))

    def test_checkout_persist_credentials(self):
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"]["steps"][0].pop("with")))
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"]["steps"][0].update(
                {"with": {"persist-credentials": True}})))

    def _with_step_env(self, env, job_env=None):
        def fn(d):
            if job_env is not None:
                d["jobs"]["gate"]["env"] = job_env
            d["jobs"]["gate"]["steps"].append(
                {"name": "selftest", "env": env, "run": "true"})
        return mutated(fn)

    def test_notify_half_pair_rejected(self):
        # CI修复4：selftest 只给令牌 -> 半配停用、tg_ready=false 假红。
        fails = self._with_step_env(
            {"TG_BOT_TOKEN": "fake", "TG_API_BASE": "http://127.0.0.1:9"})
        self.assertTrue(any("半配" in f and "只填令牌" in f
                            for f in fails), fails)
        fails = self._with_step_env({"NOTIFY_CHAT": "424242"})
        self.assertTrue(any("半配" in f and "只填频道" in f
                            for f in fails), fails)
        # 一半填空串仍是半配（空=未填）。
        fails = self._with_step_env(
            {"TG_BOT_TOKEN": "fake", "TG_CHAT_ID": ""})
        self.assertTrue(any("半配" in f for f in fails), fails)

    def test_notify_paired_fake_loopback_passes(self):
        self.assertEqual(self._with_step_env({
            "TG_BOT_TOKEN": "fake", "TG_CHAT_ID": "424242",
            "TG_API_BASE": "http://127.0.0.1:18146"}), [])
        # 主名/别名混搭成对同样算数（core envAliases 口径）。
        self.assertEqual(self._with_step_env({
            "NOTIFY_TOKEN": "fake", "TG_CHAT_ID": "424242",
            "NOTIFY_API": "http://localhost:18145"}), [])
        # job 层三件套齐全：各 step 有效 env 都成对。
        self.assertEqual(self._with_step_env(
            {}, job_env={"TG_BOT_TOKEN": "fake",
                         "TG_CHAT_ID": "424242",
                         "TG_API_BASE": "http://127.0.0.1:18145"}), [])
        # job 层只给令牌、step 层补齐仍拒：其余 step 继承半配。
        fails = self._with_step_env(
            {"TG_CHAT_ID": "424242",
             "TG_API_BASE": "http://127.0.0.1:18145"},
            job_env={"TG_BOT_TOKEN": "fake"})
        self.assertTrue(any("半配" in f for f in fails), fails)
        # 两半都空/都不填：不启用通知，放行。
        self.assertEqual(self._with_step_env(
            {"TG_BOT_TOKEN": "", "TG_CHAT_ID": ""}), [])

    def test_notify_paired_without_loopback_rejected(self):
        for env in ({"TG_BOT_TOKEN": "fake", "TG_CHAT_ID": "424242"},
                    {"TG_BOT_TOKEN": "fake", "TG_CHAT_ID": "424242",
                     "TG_API_BASE": "https://api.telegram.org"}):
            fails = self._with_step_env(env)
            self.assertTrue(any("loopback" in f for f in fails), fails)

    def test_index_and_bare_context_bypasses(self):
        # 索引语法/toJSON 裸上下文/github.token/vars/动态索引：
        # 与点语法同判，裸与动态无条件拒。
        for expr in ("${{ secrets['EDGE_TOKEN'] }}",
                     '${{ secrets["EDGE_TOKEN"] }}',
                     "${{ toJSON(secrets) }}",
                     "${{ secrets[github.ref] }}",
                     "${{ secrets.* }}",
                     "${{ github.token }}",
                     "${{ github['token'] }}",
                     "${{ inputs['evil'] }}",
                     "${{ github.event.inputs['evil'] }}",
                     "${{ toJSON(inputs) }}",
                     "${{ vars.FOO }}"):
            fails = mutated(lambda d, e=expr: d["jobs"]["gate"]
                            ["steps"].append({"run": "echo " + e}))
            self.assertTrue(fails, expr)
        # release job 内 github.token 合法（等价 GITHUB_TOKEN）。
        self.assertEqual(mutated(lambda d: d["jobs"]["release"]
                                 ["steps"].append(
                                     {"env": {"GH_TOKEN":
                                              "${{ github.token }}"},
                                      "run": "x"})), [])
        # run 脚本里 Python secrets 模块不误伤。
        self.assertEqual(mutated(lambda d: d["jobs"]["gate"]
                                 ["steps"].append(
                                     {"run": "python3 -c "
                                      "'import secrets; "
                                      "print(secrets.token_hex(4))'"})), [])

    def test_spaced_and_case_variant_refs(self):
        # bug-hunt6 第14队：secrets . X / SECRETS.X 是真引用，
        # 旧正则全放行。gate job 内一律拒，release 内白名单名
        # 的大小写/空白变体仍合法（归一后判）。
        for expr in ("${{ secrets . EDGE_TOKEN }}",
                     "${{ SECRETS.EDGE_TOKEN }}",
                     "${{ Secrets . edge_token }}",
                     "${{ secrets['edge_token'] }}",
                     "${{ SECRETS [ 'EDGE_TOKEN' ] }}",
                     "${{ github . token }}",
                     "${{ GitHub['Token'] }}",
                     "${{ VARS . FOO }}",
                     "${{ vars . FOO }}",
                     "${{ inputs . evil }}",
                     "${{ github . event . inputs . EVIL }}",
                     "${{ SECRETS . * }}",
                     "${{ toJSON(SECRETS) }}"):
            fails = mutated(lambda d, e=expr: d["jobs"]["gate"]
                            ["steps"].append({"run": "echo " + e}))
            self.assertTrue(fails, expr)
        # release 内等价变体放行（不是把合法引用误杀）。
        for expr in ("${{ secrets . EDGE_TOKEN }}",
                     "${{ Secrets.edge_token }}",
                     "${{ github . token }}"):
            self.assertEqual(mutated(
                lambda d, e=expr: d["jobs"]["release"]["steps"]
                .append({"env": {"T": e}, "run": "x"})), [], expr)
        # 顶层变体同样拒。
        self.assertTrue(mutated(
            lambda d: d.update(
                {"run-name": "${{ SECRETS . EDGE_TOKEN }}"})))

    def test_release_if_must_match_exactly(self):
        for cond in ("github.event_name == 'push' || true",
                     "github.event_name == 'push' || "
                     "github.event_name == 'workflow_dispatch'",
                     "always() && github.event_name == 'push'",
                     "github.event_name != 'pull_request'"):
            fails = mutated(lambda d, c=cond: d["jobs"]["release"]
                            .update({"if": c}))
            self.assertTrue(fails, cond)
        # ${{ }} 包裹与双引号归一后等价，放行。
        self.assertEqual(mutated(lambda d: d["jobs"]["release"]
                                 .update({"if": '${{ github.event_name'
                                          ' == "push" }}'})), [])

    def test_trigger_and_action_allowlists(self):
        for trigger in ("workflow_run", "issue_comment", "schedule",
                        "release", "repository_dispatch"):
            fails = mutated(lambda d, t=trigger: d[True]
                            .update({t: None}))
            self.assertTrue(fails, trigger)
        # SHA 钉版的第三方 action 仍拒（白名单外）。
        fails = mutated(lambda d: d["jobs"]["gate"]["steps"].append(
            {"uses": "evil/backdoor@" + "a" * 40}))
        self.assertTrue(fails)
        fails = mutated(lambda d: d["jobs"]["gate"]["steps"].append(
            {"uses": "./.github/actions/local"}))
        self.assertTrue(fails)

    def test_top_level_refs_and_read_all(self):
        self.assertTrue(mutated(
            lambda d: d.update(
                {"run-name": "${{ secrets.EDGE_TOKEN }}"})))
        self.assertTrue(mutated(
            lambda d: d.update({"permissions": "read-all"})))
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"].update(
                {"permissions": "read-all"})))
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"].update(
                {"runs-on": "self-hosted"})))
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"].update(
                {"environment": "prod"})))

    def test_workflow_enumeration(self):
        import os
        import tempfile
        from tools.check_workflow_secrets import workflow_files
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.path.join(tmp, ".github", "workflows")
            os.makedirs(directory)
            for name in ("main.yml", "launcher.yml", "evil.yaml",
                         "notes.txt"):
                open(os.path.join(directory, name), "w").close()
            self.assertEqual(workflow_files(tmp),
                             ["evil.yaml", "launcher.yml", "main.yml"])

    def test_unpinned_action_and_pr_target(self):
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"]["steps"].append(
                {"uses": "actions/checkout@v4"})))
        self.assertTrue(mutated(
            lambda d: d[True].update({"pull_request_target": None})))


if __name__ == "__main__":
    unittest.main()
