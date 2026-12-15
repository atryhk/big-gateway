#!/usr/bin/env python3
"""构建流水线秘密门禁（YAML 解析 + 白名单，bug-hunt4 第14队）。

旧版是正则扫 main.yml 一份文件：引号键、流式映射、换个同义名、
把输入挪到 launcher.yml、write-all、secrets: inherit 等七路都能
绕过，等于假保证。本版把 .github/workflows/ 下**全部**
.yml/.yaml 都按 YAML 解析，只放行白名单内的形态，其余一律拒绝：

  * 触发器白名单：只许 push/pull_request/workflow_dispatch。
    pull_request_target/workflow_run/issue_comment/schedule 等
    能在秘密上下文跑外部代码或绕过发布门的触发器全拒。
  * dispatch 输入：只许白名单名字+类型（自由文本只许
    argo_domain/sub_path，且运行时由 validate_dispatch_inputs.py
    做凭据形校验）；多一个输入、改类型、给默认值/选项/描述塞
    凭据形值都拒。
  * secrets 引用：只许 EDGE_TOKEN/MANIFEST_SIGNING_KEY 出现在
    release/publish job、GH_TOKEN/GITHUB_TOKEN（含等价的
    github.token / github['token']）出现在 release。点语法、
    索引语法 secrets['X']、裸上下文 toJSON(secrets)/secrets.*
    /动态索引 secrets[expr]、vars 上下文全按同一白名单判，
    裸/动态形态无条件拒。secrets: inherit 与复用 workflow
    （jobs.*.uses）全拒。job 之外（run-name/env/concurrency
    等顶层）出现任何 secret/input/token 引用全拒。
  * inputs 引用：inputs.X、inputs['X']、github.event.inputs.X
    /['X'] 同判白名单；toJSON(inputs) 裸上下文拒。
  * 权限：顶层只许 contents: read（或更严的空）；contents: write
    只许 release/publish job；write-all/read-all 与其他 write
    权限全拒。
  * release/publish job 的 if 必须与白名单条件**逐字等价**
    （归一空白/引号/${{ }} 包裹后精确匹配）：子串命中不算，
    `... == 'push' || true` 这类放宽一律拒。手动构建只留
    artifact，绝不覆盖公开 pack/latest。
  * actions 白名单 + SHA 钉版：只许 actions/* 已列的七个
    action 且 @<40 hex>；第三方/local/docker action 全拒。
    checkout 必须 persist-credentials: false。
  * runs-on 只许 ubuntu-*（或 matrix.os 且矩阵 os 全 ubuntu-*），
    自托管 runner 拒；environment/container/services 拒
    （环境秘密/外部镜像不在白名单）。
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
# 枚举全部 workflow，不写死两份：新增一份 evil.yml 也必须过门。
REQUIRED_WORKFLOWS = ("main.yml", "launcher.yml")

ALLOWED_TRIGGERS = {"push", "pull_request", "workflow_dispatch"}
ALLOWED_ACTIONS = {
    "actions/cache",
    "actions/checkout",
    "actions/download-artifact",
    "actions/setup-go",
    "actions/setup-node",
    "actions/setup-python",
    "actions/upload-artifact",
}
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
    # GH_TOKEN/github.token 只许发布类 job：release 上传 latest、
    # publish（合影）查分支头新鲜度+推 pack。普通 job 拿到
    # contents:write 等价令牌即泄漏面。
    "GH_TOKEN": {"release", "publish"},
    "GITHUB_TOKEN": {"release", "publish"},
}
PUBLISH_JOBS = {"release", "publish"}
# release/publish 的 if 白名单（归一后精确匹配，见 _norm_cond）。
ALLOWED_RELEASE_IFS = {
    "github.event_name == 'push'",
    "github.event_name == 'push' && "
    "(github.ref == 'refs/heads/main' || "
    "github.ref == 'refs/heads/master')",
}
# 引用形态：点语法与索引语法同判；裸上下文/动态索引单独抓。
# GitHub 表达式上下文名与属性名大小写不敏感、点号两侧可有
# 空白（secrets . X / SECRETS.X / Secrets . edge_token 都是
# 真引用，bug-hunt6 第14队实测旧正则全放行）。故上下文名
# (?i:...)、点号 \s*\.\s*，secret 名归一上界、input 名
# 归一小写后再比白名单。
SECRET_DOT = re.compile(
    r"(?<![\w.])(?i:secrets)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)")
SECRET_INDEX = re.compile(
    r"(?<![\w.])(?i:secrets)\s*\[\s*(['\"])"
    r"([A-Za-z_][A-Za-z0-9_]*)\1\s*\]")
INPUT_DOT = re.compile(
    r"(?<![\w.])(?:(?i:github)\s*\.\s*(?i:event)\s*\.\s*)?"
    r"(?i:inputs)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)")
INPUT_INDEX = re.compile(
    r"(?<![\w.])(?:(?i:github)\s*\.\s*(?i:event)\s*\.\s*)?"
    r"(?i:inputs)\s*\[\s*(['\"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]")
GITHUB_TOKEN = re.compile(
    r"(?<![\w.])(?i:github)(?:\s*\.\s*(?i:token)"
    r"|\s*\[\s*(['\"])(?i:token)\1\s*\])")
# 裸上下文：secrets/inputs/vars 后面不是 .名字 或 ['名字'] 的
# 静态引用（toJSON(secrets)、secrets.*、secrets[expr]、format
# 拼接等）。大小写/点号空白同上归一：SECRETS . * 仍是裸。
# 只扫值不扫键，`secrets: inherit` 的键不误伤，该形态另查。
BARE_CONTEXT = re.compile(
    r"(?<![\w.])(?i:(secrets|inputs|vars))(?![\w])"
    r"(?!\s*\.\s*[A-Za-z_])"
    r"(?!\s*\[\s*['\"][A-Za-z_][A-Za-z0-9_]*['\"]\s*\])")
VARS_REF = re.compile(
    r"(?<![\w.])(?i:vars)(?:\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)"
    r"|\s*\[\s*(['\"])([A-Za-z_][A-Za-z0-9_]*)\2\s*\])")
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


def _value_strings(node):
    """递归产出 YAML 树里的所有字符串值（不含键）。"""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _value_strings(value)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _value_strings(item)


def _refs(text):
    """一段文本里的 (secret 名列表, input 名列表, 裸上下文列表)。

    github.token 记作 GITHUB_TOKEN；vars 引用记作裸上下文
    （配置变量不在白名单，凭据存 vars 同样是泄漏面）。
    """
    # 表达式内大小写全查（GitHub secret 名大小写不敏感）；
    # 表达式外只查大写形，避免误伤 run 脚本里 Python 的
    # secrets.token_hex 这类同名模块调用。
    exprs = re.findall(r"\$\{\{(.*?)\}\}", text, re.S)
    secrets, inputs = [], []

    def add_secret(name):
        # secret 名大小写不敏感：edge_token == EDGE_TOKEN。
        name = name.upper()
        if name not in secrets:
            secrets.append(name)

    def add_input(name):
        name = name.lower()
        if name not in inputs:
            inputs.append(name)

    for expr in exprs:
        for name in SECRET_DOT.findall(expr):
            add_secret(name)
        for _q, name in SECRET_INDEX.findall(expr):
            add_secret(name)
        for name in INPUT_DOT.findall(expr):
            add_input(name)
        for _q, name in INPUT_INDEX.findall(expr):
            add_input(name)
    # 表达式外：只认大写 secret 名形（secrets . EDGE_TOKEN 也
    # 算，防把引用拆出 ${{ }} 拼接），小写形是 Python secrets
    # 模块等普通代码，不误伤。上下文名大小写仍不敏感。
    for name in SECRET_DOT.findall(text):
        if name == name.upper():
            add_secret(name)
    for _q, name in SECRET_INDEX.findall(text):
        if name == name.upper():
            add_secret(name)
    for name in INPUT_DOT.findall(text):
        add_input(name)
    for _q, name in INPUT_INDEX.findall(text):
        add_input(name)
    if GITHUB_TOKEN.search(text):
        secrets.append("GITHUB_TOKEN")
    # 裸上下文/vars 只在 ${{ }} 表达式内才有语义：step 名
    # "No secrets readable"、run 脚本里的普通英文词不误伤。
    bare = []
    for expr in exprs:
        bare += [c.lower() for c in BARE_CONTEXT.findall(expr)]
        # vars.X 静态引用仍拒：BARE_CONTEXT 放行了它，这里补抓。
        if VARS_REF.search(expr):
            bare.append("vars")
    return secrets, inputs, bare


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


def _norm_cond(cond):
    """归一 job if：去 ${{ }} 包裹、统一引号与空白。"""
    text = str(cond or "").strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    text = text.replace('"', "'")
    return re.sub(r"\s+", " ", text).strip()


def _check_refs(name, where, node, job_name):
    """一个子树里的 secret/input/裸上下文引用白名单检查。

    job_name 为 None 表示 job 之外：任何引用都拒。
    """
    fails = []
    for text in _value_strings(node):
        secrets, inputs, bare = _refs(text)
        for ctx in bare:
            fails.append("%s: %s 裸用/动态索引 %s 上下文"
                         "（toJSON(%s) 等），禁止"
                         % (name, where, ctx, ctx))
        for secret in secrets:
            allowed = ALLOWED_SECRETS.get(secret)
            if job_name is None:
                fails.append("%s: %s 在 job 之外引用 secret %s，禁止"
                             % (name, where, secret))
            elif allowed is None:
                fails.append("%s: job %s 引用未白名单 secret %s"
                             % (name, job_name, secret))
            elif job_name not in allowed:
                fails.append("%s: secret %s 只许出现在 %s，实际在 %s"
                             % (name, secret, sorted(allowed), job_name))
        for iname in inputs:
            if job_name is None:
                fails.append("%s: %s 在 job 之外引用输入 inputs.%s，禁止"
                             % (name, where, iname))
            elif iname not in ALLOWED_INPUTS:
                fails.append("%s: job %s 引用未白名单输入 inputs.%s"
                             % (name, job_name, iname))
    return fails


def _check_runs_on(name, job_name, job):
    runs = job.get("runs-on")
    if runs is None:
        return ["%s: job %s 缺 runs-on" % (name, job_name)]
    if isinstance(runs, str) and runs.strip() == "${{ matrix.os }}":
        matrix = ((job.get("strategy") or {}).get("matrix") or {})
        values = []
        if isinstance(matrix, dict):
            values += [str(v) for v in matrix.get("os") or []]
            for entry in matrix.get("include") or []:
                if isinstance(entry, dict) and entry.get("os"):
                    values.append(str(entry["os"]))
        if not values or not all(
                re.fullmatch(r"ubuntu-[0-9.]+(-arm)?", v)
                for v in values):
            return ["%s: job %s matrix.os 不是全 ubuntu-*：%r"
                    % (name, job_name, values)]
        return []
    labels = runs if isinstance(runs, list) else [runs]
    if not all(isinstance(v, str)
               and re.fullmatch(r"ubuntu-[0-9.]+(-arm)?", v.strip())
               for v in labels):
        return ["%s: job %s runs-on %r 不在白名单（只许 ubuntu-*，"
                "自托管拒）" % (name, job_name, runs)]
    return []


def check_doc(name, doc):
    """一份 workflow 的违规清单（空=过）。"""
    fails = []
    if not isinstance(doc, dict):
        return ["%s: 顶层不是映射" % name]
    trig = _triggers(doc)
    if not trig:
        fails.append("%s: 没有触发器" % name)
    for trigger in trig:
        if trigger not in ALLOWED_TRIGGERS:
            fails.append("%s: 触发器 %s 不在白名单 %s（秘密上下文"
                         "跑外部代码/绕发布门）"
                         % (name, trigger, sorted(ALLOWED_TRIGGERS)))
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
        for field in ("default", "description"):
            value = spec.get(field)
            if isinstance(value, str) and any(
                    shape.search(value) for shape in CREDENTIAL_SHAPES):
                fails.append("%s: dispatch 输入 %s 的 %s 是凭据形"
                             % (name, iname, field))
        for option in spec.get("options") or []:
            if isinstance(option, str) and any(
                    shape.search(option) for shape in CREDENTIAL_SHAPES):
                fails.append("%s: dispatch 输入 %s 的选项是凭据形"
                             % (name, iname))
    # 顶层权限只读（read-all 含 id-token 等读面，不放行）。
    top_perm = doc.get("permissions")
    if top_perm is not None and top_perm != {"contents": "read"} \
            and top_perm != {}:
        fails.append("%s: 顶层 permissions 必须是 contents: read，实际 %r"
                     % (name, top_perm))
    # job 之外的引用（run-name/env/defaults/concurrency/on 等）：
    # 顶层只许静态文本，secret/input/token 一律拒。dispatch 输入
    # 定义本身在 on 里，其默认值已在上面查凭据形，这里只查
    # 引用形态，定义键名不是引用。
    for key, value in doc.items():
        if key in ("jobs",):
            continue
        fails += _check_refs(name, "顶层 %s" % key, value, None)
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict) or not jobs:
        fails.append("%s: 没有 jobs" % name)
        return fails
    for job_name, job in jobs.items():
        job = job or {}
        if not isinstance(job, dict):
            fails.append("%s: job %s 不是映射" % (name, job_name))
            continue
        if "uses" in job:
            fails.append("%s: job %s 是复用 workflow（uses），不在白名单"
                         % (name, job_name))
        if job.get("secrets") == "inherit" or isinstance(
                job.get("secrets"), dict):
            fails.append("%s: job %s 传 secrets 给复用 workflow，禁止"
                         % (name, job_name))
        for key in ("environment", "container", "services"):
            if key in job:
                fails.append("%s: job %s 的 %s 不在白名单"
                             % (name, job_name, key))
        fails += _check_runs_on(name, job_name, job)
        perm = job.get("permissions")
        if perm == "write-all" or perm == "read-all":
            fails.append("%s: job %s permissions: %s 禁止"
                         % (name, job_name, perm))
        elif isinstance(perm, dict):
            for scope, level in perm.items():
                if level not in ("read", "write", "none"):
                    fails.append("%s: job %s permissions %s: %r 不在白名单"
                                 % (name, job_name, scope, level))
                elif level == "write" and not (
                        scope == "contents" and job_name in PUBLISH_JOBS):
                    fails.append("%s: job %s 的 %s: write 不在白名单"
                                 % (name, job_name, scope))
        elif perm is not None:
            fails.append("%s: job %s permissions 形态 %r 不在白名单"
                         % (name, job_name, perm))
        if job_name in PUBLISH_JOBS:
            if _norm_cond(job.get("if")) not in ALLOWED_RELEASE_IFS:
                fails.append(
                    "%s: %s job 的 if 不是白名单发布条件（实际 %r）："
                    "只许 push 到 main/master 精确条件，手动/PR "
                    "构建绝不覆盖公开 pack/latest"
                    % (name, job_name, job.get("if")))
        # secrets / inputs 引用白名单（扫 job 全树值，含索引/
        # 裸上下文/github.token 形态）。
        fails += _check_refs(name, "job %s" % job_name, job, job_name)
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
                action, sep, ref = uses.partition("@")
                if action not in ALLOWED_ACTIONS:
                    fails.append("%s: job %s 的 uses %s 不在 action "
                                 "白名单 %s" % (name, job_name, uses,
                                                sorted(ALLOWED_ACTIONS)))
                elif not sep or not re.fullmatch(r"[0-9a-f]{40}", ref):
                    fails.append("%s: job %s 的 uses %s 未 SHA 钉版"
                                 % (name, job_name, uses))
                if action == "actions/checkout":
                    with_ = step.get("with") or {}
                    if with_.get("persist-credentials") is not False:
                        fails.append(
                            "%s: job %s 的 checkout 缺 "
                            "persist-credentials: false" % (name, job_name))
    return fails


def workflow_files(root=ROOT):
    """枚举 .github/workflows 下全部 .yml/.yaml（排序）。"""
    directory = os.path.join(root, ".github", "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return sorted(n for n in names
                  if n.endswith((".yml", ".yaml"))
                  and os.path.isfile(os.path.join(directory, n)))


def load_docs(root=ROOT):
    import yaml
    docs = {}
    for name in workflow_files(root):
        with open(os.path.join(root, ".github", "workflows", name),
                  encoding="utf-8") as fh:
            docs[name] = yaml.safe_load(fh)
    return docs


def main():
    fails = []
    docs = load_docs()
    for required in REQUIRED_WORKFLOWS:
        if required not in docs:
            fails.append("%s: 必需 workflow 缺失" % required)
    for name, doc in docs.items():
        fails += check_doc(name, doc)
    # main.yml 必须有发布 job 且认 push（check_doc 已查条件，这里查存在）。
    main_jobs = (docs.get("main.yml") or {}).get("jobs") or {}
    if not (PUBLISH_JOBS & set(main_jobs)):
        fails.append("main.yml: 找不到 release/publish job")
    # launcher.yml 必须有 release job：启动器改动不触发 main
    # 全量构建，没有自己的发布 job 启动器就滞后到下次引擎发布
    # （bug-hunt4 第14队合影启动器发布滞后）。
    launcher_jobs = (docs.get("launcher.yml") or {}).get("jobs") or {}
    if "release" not in launcher_jobs:
        fails.append("launcher.yml: 找不到 launcher release job"
                     "（启动器发布滞后）")
    for fail in fails:
        print("FAIL:", fail)
    if fails:
        return 1
    print("PASS: 全部 workflow 触发器/dispatch 输入/secrets（含索引/"
          "裸上下文/github.token)/权限/action 白名单、release if "
          "精确白名单、checkout 不留凭据、通知凭据成对+loopback")
    return 0


if __name__ == "__main__":
    sys.exit(main())
