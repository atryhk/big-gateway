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

    def test_unpinned_action_and_pr_target(self):
        self.assertTrue(mutated(
            lambda d: d["jobs"]["gate"]["steps"].append(
                {"uses": "actions/checkout@v4"})))
        self.assertTrue(mutated(
            lambda d: d[True].update({"pull_request_target": None})))


if __name__ == "__main__":
    unittest.main()
