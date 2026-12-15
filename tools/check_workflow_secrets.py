#!/usr/bin/env python3
"""构建流水线秘密门禁（YAML 解析 + 白名单，bug-hunt4 第14队）。

旧版是正则扫 main.yml 一份文件：引号键、流式映射、换个同义名、
把输入挪到 launcher.yml、write-all、secrets: inherit 等七路都能
绕过，等于假保证。本版把两个 workflow 都按 YAML 解析，只放行
白名单内的形态，其余一律拒绝：

  * workflow_dispatch 输入：只许白名单名字+类型（自由文本只许
    argo_domain/sub_path，且运行时由 validate_dispatch_inputs.py
    做凭据形校验）；多一个输入、改类型、给默认值塞凭据形值都拒。
  * secrets 引用：只许 EDGE_TOKEN/MANIFEST_SIGNING_KEY 出现在
    release/publish job、GH_TOKEN/GITHUB_TOKEN 出现在 release；
    secrets: inherit 与复用 workflow（jobs.*.uses）全拒。
  * 权限：顶层只许 contents: read（或更严的空）；contents: write
    只许 release/publish job；write-all 与其他 write 权限全拒。
  * release/publish job 必须限定 push 事件（手动构建只留
    artifact，绝不覆盖公开 pack）。
  * checkout 必须 persist-credentials: false（令牌不落 .git/config
    给后续步骤/产物捡）。
  * pull_request_target 全拒；actions 引用必须 SHA 钉版。
  * 通知凭据成对：step 有效 env（workflow<-job<-step 合并）里
    令牌/频道只填一半即拒——半配按运行时语义停用通知且不与
    内置默认混搭，selftest 只给令牌会让 tg_ready=false 假红；
    成对时 API 必须指 loopback，CI 假凭据绝不真发。

Run: python3 tools/check_workflow_secrets.py
自测: python3 -m unittest tools.test_check_workflow_secrets
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = ("main.yml", "launcher.yml")

# dispatch 输入白名单：名字 -> 允许的 type。自由文本（string）只许
# 这两个非秘密项；其余必须是 boolean/choice 这类选不进凭据的形态。
ALLOWED_INPUTS = {
    "enable_argo": {"boolean"},
    "argo_domain": {"string"},
    "argo_protocol": {"choice"},
    "sub_path": {"string"},
    "hard_literals": {"boolean"},
}
# secrets 白名单：名字 -> 允许出现的 job 名集合。
ALLOWED_SECRETS = {
    "EDGE_TOKEN": {"release", "publish"},
    "MANIFEST_SIGNING_KEY": {"release", "publish"},
    "GH_TOKEN": {"release"},
    "GITHUB_TOKEN": {"release"},
}
PUBLISH_JOBS = {"release", "publish"}
# 只认 GitHub 表达式形态：secrets.NAME（大写名），不误伤
# check_workflow_secrets.py 文件名、Python secrets 模块、
# steps.secrets.outputs 这类同名片段。
SECRET_REF = re.compile(r"(?<![\w.])secrets\.([A-Z][A-Z0-9_]*)")
INPUT_REF = re.compile(
    r"(?<![\w.])(?:github\.event\.)?inputs\.([A-Za-z0-9_]+)")
# 默认值/自由文本里的凭据形：与 check_binary_hygiene 同族，宁误拦。
CREDENTIAL_SHAPES = (
    re.compile(r"[0-9]{8,10}:[A-Za-z0-9_-]{35}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
)


def _strings(node):
    """递归产出 YAML 树里的所有字符串（键和值）。"""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _strings(key)
            yield from _strings(value)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _strings(item)


# 通知凭据三件套（主名+旧别名，与 core.go envAliases 同口径）。
NOTIFY_TOKEN_KEYS = ("NOTIFY_TOKEN", "TG_BOT_TOKEN")
NOTIFY_CHAT_KEYS = ("NOTIFY_CHAT", "TG_CHAT_ID")
NOTIFY_API_KEYS = ("NOTIFY_API", "TG_API_BASE")
LOOPBACK_API = re.compile(
    r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/.*)?$")


def _env_value(env, keys):
    """env 里 keys 任一非空值（空串=未填，与运行时半配判定一致）。"""
    for key in keys:
        value = env.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def _check_notify_env(name, where, env):
    """一份有效 env 的通知成对检查（空=过）。"""
    token = _env_value(env, NOTIFY_TOKEN_KEYS)
    chat = _env_value(env, NOTIFY_CHAT_KEYS)
    if bool(token) != bool(chat):
        return ["%s: %s 通知凭据半配（%s）：半配停用通知且不与"
                "内置默认混搭，selftest 须令牌+频道成对假值"
                % (name, where, "只填令牌" if token else "只填频道")]
    if token:
        api = _env_value(env, NOTIFY_API_KEYS)
        if not LOOPBACK_API.match(api):
            return ["%s: %s 通知凭据成对但 API 不是 loopback"
                    "（实际 %r）：CI 假凭据绝不真发，须指 "
                    "http://127.0.0.1:<port>" % (name, where, api)]
    return []


def _triggers(doc):
    # PyYAML 把裸键 on 解析成 True。
    trig = doc.get("on", doc.get(True)) if isinstance(doc, dict) else None
    if isinstance(trig, str):
        return {trig: None}
    if isinstance(trig, list):
        return {name: None for name in trig}
    return trig or {}


def check_doc(name, doc):
    """一份 workflow 的违规清单（空=过）。"""
    fails = []
    if not isinstance(doc, dict):
        return ["%s: 顶层不是映射" % name]
    trig = _triggers(doc)
    if "pull_request_target" in trig:
        fails.append("%s: pull_request_target 禁止（秘密上下文跑外部代码）"
                     % name)
    # dispatch 输入白名单。
    dispatch = trig.get("workflow_dispatch") or {}
    inputs = dispatch.get("inputs") or {} if isinstance(dispatch, dict) else {}
    if not isinstance(inputs, dict):
        fails.append("%s: workflow_dispatch.inputs 不是映射" % name)
        inputs = {}
    for iname, spec in inputs.items():
        spec = spec or {}
        if iname not in ALLOWED_INPUTS:
            fails.append("%s: dispatch 输入 %s 不在白名单（秘密只许面板"
                         "环境变量/控制台，绝不编译进公开产物）"
                         % (name, iname))
            continue
        itype = spec.get("type", "string")
        if itype not in ALLOWED_INPUTS[iname]:
            fails.append("%s: dispatch 输入 %s 类型 %s 不在白名单 %s"
                         % (name, iname, itype, sorted(ALLOWED_INPUTS[iname])))
        default = spec.get("default")
        if isinstance(default, str) and any(
                shape.search(default) for shape in CREDENTIAL_SHAPES):
            fails.append("%s: dispatch 输入 %s 的默认值是凭据形" % (name, iname))
        for option in spec.get("options") or []:
            if isinstance(option, str) and any(
                    shape.search(option) for shape in CREDENTIAL_SHAPES):
                fails.append("%s: dispatch 输入 %s 的选项是凭据形"
                             % (name, iname))
    # 顶层权限只读。
    top_perm = doc.get("permissions")
    if top_perm is not None and top_perm != {"contents": "read"} \
            and top_perm != {} and top_perm != "read-all":
        fails.append("%s: 顶层 permissions 必须是 contents: read，实际 %r"
                     % (name, top_perm))
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict) or not jobs:
        fails.append("%s: 没有 jobs" % name)
        return fails
    for job_name, job in jobs.items():
        job = job or {}
        if "uses" in job:
            fails.append("%s: job %s 是复用 workflow（uses），不在白名单"
                         % (name, job_name))
        if job.get("secrets") == "inherit" or isinstance(
                job.get("secrets"), dict):
            fails.append("%s: job %s 传 secrets 给复用 workflow，禁止"
                         % (name, job_name))
        perm = job.get("permissions")
        if perm == "write-all":
            fails.append("%s: job %s permissions: write-all 禁止"
                         % (name, job_name))
        elif isinstance(perm, dict):
            for scope, level in perm.items():
                if level != "write":
                    continue
                if not (scope == "contents" and job_name in PUBLISH_JOBS):
                    fails.append("%s: job %s 的 %s: write 不在白名单"
                                 % (name, job_name, scope))
        elif perm is not None and perm != "read-all":
            fails.append("%s: job %s permissions 形态 %r 不在白名单"
                         % (name, job_name, perm))
        if job_name in PUBLISH_JOBS:
            cond = str(job.get("if") or "")
            if "github.event_name == 'push'" not in cond \
                    and 'github.event_name == "push"' not in cond:
                fails.append("%s: %s job 未限定 push 事件：手动构建会"
                             "覆盖公开 pack" % (name, job_name))
        # secrets / inputs 引用白名单（扫 job 全树字符串）。
        for text in _strings(job):
            for secret in SECRET_REF.findall(text):
                allowed = ALLOWED_SECRETS.get(secret)
                if allowed is None:
                    fails.append("%s: job %s 引用未白名单 secret %s"
                                 % (name, job_name, secret))
                elif job_name not in allowed:
                    fails.append("%s: secret %s 只许出现在 %s，实际在 %s"
                                 % (name, secret, sorted(allowed), job_name))
            for iname in INPUT_REF.findall(text):
                if iname not in ALLOWED_INPUTS:
                    fails.append("%s: job %s 引用未白名单输入 inputs.%s"
                                 % (name, job_name, iname))
        # 通知成对按 step 有效 env 查：workflow<-job<-step 合并。
        # job/workflow 层只给一半时其余 step 继承半配，同样拒——
        # 要放上层就三件套一起放，selftest 假凭据放 step 层最干净。
        job_env = {}
        for layer in (doc.get("env"), job.get("env")):
            if isinstance(layer, dict):
                job_env.update(layer)
        steps = [s for s in (job.get("steps") or [])
                 if isinstance(s, dict)]
        if not steps:
            fails += _check_notify_env(
                name, "job %s" % job_name, job_env)
        seen_notify = set()
        for step in steps:
            env = dict(job_env)
            if isinstance(step.get("env"), dict):
                env.update(step["env"])
            for fail in _check_notify_env(
                    name, "job %s step %r" % (
                        job_name, step.get("name") or "?"), env):
                # 同 job 多 step 继承同一半配只报一次。
                key = fail.split(" step ")[0] + fail.split("：", 1)[-1]
                if key not in seen_notify:
                    seen_notify.add(key)
                    fails.append(fail)
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses") or "")
            if uses:
                if not re.search(r"@[0-9a-f]{40}$", uses):
                    fails.append("%s: job %s 的 uses %s 未 SHA 钉版"
                                 % (name, job_name, uses))
                if "actions/checkout@" in uses:
                    with_ = step.get("with") or {}
                    if with_.get("persist-credentials") is not False:
                        fails.append(
                            "%s: job %s 的 checkout 缺 "
                            "persist-credentials: false" % (name, job_name))
    # workflow 级 env/默认里也不许藏 secret 引用。
    for key in ("env", "defaults", "concurrency"):
        for text in _strings(doc.get(key)):
            for secret in SECRET_REF.findall(text):
                fails.append("%s: 顶层 %s 引用 secret %s，禁止"
                             % (name, key, secret))
    return fails


def load_docs(root=ROOT):
    import yaml
    docs = {}
    for name in WORKFLOWS:
        with open(os.path.join(root, ".github", "workflows", name),
                  encoding="utf-8") as fh:
            docs[name] = yaml.safe_load(fh)
    return docs


def main():
    fails = []
    for name, doc in load_docs().items():
        fails += check_doc(name, doc)
    # main.yml 必须有发布 job 且认 push（check_doc 已查条件，这里查存在）。
    main_jobs = (load_docs()["main.yml"] or {}).get("jobs") or {}
    if not (PUBLISH_JOBS & set(main_jobs)):
        fails.append("main.yml: 找不到 release/publish job")
    for fail in fails:
        print("FAIL:", fail)
    if fails:
        return 1
    print("PASS: dispatch 输入/secrets/权限白名单、release 只认 push、"
          "checkout 不留凭据、actions SHA 钉版、通知凭据成对+loopback")
    return 0


if __name__ == "__main__":
    sys.exit(main())
