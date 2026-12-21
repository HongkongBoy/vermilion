#!/usr/bin/env python3
r"""
web-code-audit 自测脚本 (v1.0)

对 skill 的核心逻辑做回归验证，不依赖真实审计项目。
覆盖历史高危 BUG 的回归防线 + 本次 v3.2/v4.2/v1.1 修复的验证。

Usage:
    python selftest.py            # 运行全部测试
    python selftest.py -v         # 显示每个用例明细

Exit code 0: 全部通过; 1: 存在失败
"""

import argparse
import importlib.util
import json
import os
import re
import sys
import tempfile
import traceback
from pathlib import Path

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load(module_name, filename):
    spec = importlib.util.spec_from_file_location(module_name, os.path.join(SCRIPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# 惰性加载（selftest 自身可独立运行）
_scan_uri = None
_validate = None
_step3_ops = None
_checklist_gen = None


def scan_uri():
    global _scan_uri
    if _scan_uri is None:
        _scan_uri = _load("scan_uri_mod", "scan_uri.py")
    return _scan_uri


def validate_mod():
    global _validate
    if _validate is None:
        _validate = _load("validate_mod", "validate_audit_quality.py")
    return _validate


def step3_ops():
    global _step3_ops
    if _step3_ops is None:
        _step3_ops = _load("step3_ops_mod", "step3_ops.py")
    return _step3_ops


def checklist_gen():
    global _checklist_gen
    if _checklist_gen is None:
        _checklist_gen = _load("checklist_gen_mod", "generate_audit_checklist.py")
    return _checklist_gen


# ============================================================
# 测试框架
# ============================================================

class Results:
    def __init__(self):
        self.passed = []
        self.failed = []

    def check(self, name, cond, detail=""):
        if cond:
            self.passed.append(name)
            return True
        self.failed.append((name, detail))
        return False


def make_fixture_project(files: dict) -> str:
    """在临时目录创建夹具项目。files: {相对路径: 内容}"""
    root = tempfile.mkdtemp(prefix="wa_selftest_")
    for rel, content in files.items():
        p = os.path.join(root, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
    return root


# ============================================================
# 1. 参数提取正则（回归: v3.2 双反斜杠 BUG）
# ============================================================

def test_param_extraction(res):
    s = scan_uri()
    scanner = s.BaseUriScanner.__new__(s.BaseUriScanner)

    r = scanner.extract_params_from_signature("user_id: int = 0, name: str")
    names = [p["name"] for p in r]
    res.check("params/python 注解签名", "user_id" in names and "name" in names, f"got {names}")

    r = scanner.extract_params_from_signature("a, b=1")
    names = [p["name"] for p in r]
    res.check("params/python 简单签名", set(names) >= {"a", "b"}, f"got {names}")

    r = scanner.extract_params_from_signature("@RequestParam String name, @RequestParam int age")
    names = [p["name"] for p in r]
    res.check("params/java @RequestParam", "name" in names and "age" in names, f"got {names}")

    r = scanner.extract_params_from_signature("path/<int:id>/detail/<slug>")
    names = [p["name"] for p in r]
    res.check("params/django 路径参数", "id" in names and "slug" in names, f"got {names}")

    r = scanner.extract_params_from_signature("$id, $name")
    names = [p["name"] for p in r]
    res.check("params/php $var 保留", set(names) >= {"id", "name"}, f"got {names}")

    r = scanner.extract_params_from_signature("self, request, user_id")
    names = [p["name"] for p in r]
    res.check("params/self/request 过滤", "self" not in names and "request" not in names and "user_id" in names,
              f"got {names}")


# ============================================================
# 2. 框架检测（回归: requirements.txt 无条件判 Flask）
# ============================================================

def test_framework_detection(res):
    s = scan_uri()
    FD = s.FrameworkDetector

    # Django: requirements.txt 存在但代码 import django → 必须判 Django（原会误判 Flask）
    root = make_fixture_project({
        "requirements.txt": "django==4.2\ndjangorestframework\n",
        "manage.py": "",
        "app/urls.py": "from django.urls import path\n",
        "app/views.py": "from django.http import HttpResponse\n",
    })
    res.check("detect/Django(带requirements.txt)", FD.detect(Path(root)) == "Django",
              f"got {FD.detect(Path(root))}")

    # FastAPI: requirements.txt + main.py import fastapi → FastAPI
    root = make_fixture_project({
        "requirements.txt": "fastapi\nuvicorn\n",
        "main.py": "from fastapi import FastAPI\napp = FastAPI()\n",
    })
    res.check("detect/FastAPI", FD.detect(Path(root)) == "FastAPI", f"got {FD.detect(Path(root))}")

    # Tornado
    root = make_fixture_project({
        "requirements.txt": "tornado\n",
        "app.py": "import tornado.web\n",
    })
    res.check("detect/Tornado", FD.detect(Path(root)) == "Tornado", f"got {FD.detect(Path(root))}")

    # 纯 Flask: 无框架歧义
    root = make_fixture_project({
        "requirements.txt": "flask\n",
        "app.py": "from flask import Flask\napp = Flask(__name__)\n",
    })
    res.check("detect/Flask", FD.detect(Path(root)) == "Flask", f"got {FD.detect(Path(root))}")

    # Go Echo: go.mod 存在但 import echo → Echo（原会误判 Gin）
    root = make_fixture_project({
        "go.mod": "module demo\n",
        "main.go": 'package main\n\nimport (\n\t"github.com/labstack/echo/v4"\n)\n',
    })
    res.check("detect/Go-Echo", FD.detect(Path(root)) == "Echo", f"got {FD.detect(Path(root))}")

    # Node fastify
    root = make_fixture_project({
        "package.json": json.dumps({"dependencies": {"fastify": "^4.0.0"}}),
        "server.js": "",
    })
    res.check("detect/Node-Fastify", FD.detect(Path(root)) == "Fastify", f"got {FD.detect(Path(root))}")


# ============================================================
# 3. 模块前缀归一（回归: LAR 等 3 字母前缀被跳过）
# ============================================================

def test_normalize_prefixes(res):
    s = scan_uri()
    E = s.UriEntry

    # LAR 前缀无语义关键词 → SYS（原逻辑 len>3 才归一，LAR 被跳过）
    entries = [E(uri_id="LAR-001", method="GET", request_uri="/posts",
                 file_path="app/Http/Controllers/PostController.php", line_number=1,
                 function_name="index", module="LAR")]
    s._normalize_prefixes(entries)
    res.check("prefix/LAR→SYS", entries[0].module == "SYS", f"got {entries[0].module}")

    # FAI 前缀 + api 路径 → API（注意避开 user 等会优先命中 USR 的关键词）
    entries = [E(uri_id="FAI-001", method="GET", request_uri="/api/v1/orders",
                 file_path="app/routers/orders.py", line_number=1,
                 function_name="list_orders", module="FAI")]
    s._normalize_prefixes(entries)
    res.check("prefix/FAI+api路径→API", entries[0].module == "API", f"got {entries[0].module}")

    # 标准前缀不被覆盖
    entries = [E(uri_id="ADM-001", method="GET", request_uri="/admin/login",
                 file_path="application/admin/controller/Login.php", line_number=1,
                 function_name="login", module="ADM")]
    s._normalize_prefixes(entries)
    res.check("prefix/ADM 保持", entries[0].module == "ADM", f"got {entries[0].module}")


# ============================================================
# 4. checklist 不丢非标准模块（回归: 静默漏审）
# ============================================================

def test_checklist_no_drop(res):
    gen = checklist_gen()
    data = {
        "project_name": "selftest", "tech_stack": "Test",
        "total_uris": 3,
        "entries": [
            {"uri_id": "ADM-001", "method": "GET", "request_uri": "/admin/a",
             "file_path": "a.php", "line_number": 1, "function_name": "a",
             "parameters": [], "auth_required": "需登录", "module": "ADM"},
            {"uri_id": "XYZ-001", "method": "POST", "request_uri": "/strange/path",
             "file_path": "b.py", "line_number": 2, "function_name": "b",
             "parameters": [], "auth_required": "需登录", "module": "XYZ"},
            {"uri_id": "XYZ-002", "method": "GET", "request_uri": "/strange/other",
             "file_path": "c.py", "line_number": 3, "function_name": "c",
             "parameters": [], "auth_required": "需登录", "module": "XYZ"},
        ],
    }
    out_dir = tempfile.mkdtemp(prefix="wa_cltest_")
    gen.generate_checklist(data, out_dir, "selftest")
    content = open(os.path.join(out_dir, "audit_checklist.md"), encoding="utf-8").read()
    res.check("checklist/XYZ-001 未被丢弃", "XYZ-001" in content)
    res.check("checklist/XYZ-002 未被丢弃", "XYZ-002" in content)
    res.check("checklist/ADM-001 保留", "ADM-001" in content)

    # validate_audit_quality 的 parse_checklist 能识别 XYZ 前缀
    statuses = validate_mod().parse_checklist(os.path.join(out_dir, "audit_checklist.md"))
    res.check("checklist/解析出 3 条", len(statuses) == 3, f"got {len(statuses)}: {list(statuses)}")


# ============================================================
# 5. 终态豁免语义（回归: Gate 死锁）
# ============================================================

CHECKLIST_TEMPLATE = """# test checklist

| 序号 | URI-ID | 请求方法 | URI路径 | 模块 | 鉴权 | 分配状态 | 审计状态 | 质量验收 |
|------|--------|----------|---------|------|------|----------|----------|----------|
| 1 | ADM-001 | GET | /admin/a | ADM | 需登录 | 📌已分配 | ✅审计完成 | ✅已通过 |
| 2 | ADM-002 | GET | /admin/b | ADM | 需登录 | 📌已分配 | ⚠️存疑待验证 | ⏳待验收 |
| 3 | ADM-003 | GET | /admin/c | ADM | 需登录 | 📌已分配 | ❌无法审计 | ⏳待验收 |
"""


def test_terminal_states_gate(res):
    v = validate_mod()
    out_dir = tempfile.mkdtemp(prefix="wa_gatetest_")
    os.makedirs(os.path.join(out_dir, "per_uri_audit"), exist_ok=True)
    with open(os.path.join(out_dir, "audit_checklist.md"), "w", encoding="utf-8") as f:
        f.write(CHECKLIST_TEMPLATE)

    # 三个审计文件（豁免文件故意缺少 6 章节）
    with open(os.path.join(out_dir, "per_uri_audit", "ADM-001_audit.md"), "w", encoding="utf-8") as f:
        f.write("# URI 审计: GET /admin/a\n\n## 基本信息\nx\n" + "x" * 300)
    with open(os.path.join(out_dir, "per_uri_audit", "ADM-002_audit.md"), "w", encoding="utf-8") as f:
        f.write("# URI 审计: GET /admin/b\n\n源码无法读取（文件编码异常），调用链追踪中断于第2层，已记录可确认部分，需人工复核。")
    with open(os.path.join(out_dir, "per_uri_audit", "ADM-003_audit.md"), "w", encoding="utf-8") as f:
        f.write("# URI 审计: GET /admin/c\n\n入口文件不存在（扫描行号漂移导致定位失败），无法定位审计入口，建议人工核对。")

    # 全量 Gate: 存疑 + 无法审计 不再阻塞
    report = v.run_full_gate(out_dir)
    res.check("gate/存疑+无法审计 不阻塞", report["passed"], f"errors={report['errors']}")
    res.check("gate/waived_uris 正确", set(report["waived_uris"]) == {"ADM-002", "ADM-003"},
              f"got {report['waived_uris']}")
    res.check("gate/completed_uris 正确", report["completed_uris"] == ["ADM-001"],
              f"got {report['completed_uris']}")

    # 增量校验: 豁免 URI 走宽松模式（不因缺章节打回）
    inc = v.run_incremental_check(out_dir, ["ADM-002", "ADM-003"])
    res.check("gate/豁免文件宽松校验通过", inc["passed"],
              f"failed={inc['failed_uris']}, details={ {k: d['errors'] for k, d in inc['details'].items()} }")

    # 反例: 一个真正待审计的 URI 会阻塞 Gate
    bad = CHECKLIST_TEMPLATE.replace(
        "| 3 | ADM-003 | GET | /admin/c | ADM | 需登录 | 📌已分配 | ❌无法审计 | ⏳待验收 |",
        "| 3 | ADM-003 | GET | /admin/c | ADM | 需登录 | 📋未分配 | ⏳待审计 | ⏳待验收 |")
    out_dir2 = tempfile.mkdtemp(prefix="wa_gatetest2_")
    os.makedirs(os.path.join(out_dir2, "per_uri_audit"), exist_ok=True)
    with open(os.path.join(out_dir2, "audit_checklist.md"), "w", encoding="utf-8") as f:
        f.write(bad)
    report2 = v.run_full_gate(out_dir2)
    res.check("gate/待审计 URI 仍然阻塞", not report2["passed"], "待审计 URI 不应放行")
    res.check("gate/待审计计入 pending", "ADM-003" in report2["pending_uris"],
              f"got {report2['pending_uris']}")

    # 已打回 URI 阻塞 Gate
    rejected = CHECKLIST_TEMPLATE.replace(
        "| 3 | ADM-003 | GET | /admin/c | ADM | 需登录 | 📌已分配 | ❌无法审计 | ⏳待验收 |",
        "| 3 | ADM-003 | GET | /admin/c | ADM | 需登录 | 📋未分配 | ✅审计完成 | ❌已打回 |")
    out_dir3 = tempfile.mkdtemp(prefix="wa_gatetest3_")
    os.makedirs(os.path.join(out_dir3, "per_uri_audit"), exist_ok=True)
    with open(os.path.join(out_dir3, "audit_checklist.md"), "w", encoding="utf-8") as f:
        f.write(rejected)
    report3 = v.run_full_gate(out_dir3)
    res.check("gate/已打回 URI 阻塞", not report3["passed"], "已打回 URI 不应放行")


# ============================================================
# 6. step3_ops 状态机
# ============================================================

def test_step3_ops(res):
    ops = step3_ops()

    # compute_stats: 豁免不计入 quality.pending
    checklist = ops.parse_checklist.__wrapped__ if hasattr(ops.parse_checklist, "__wrapped__") else None
    # 直接构造 checklist 内容
    out_dir = tempfile.mkdtemp(prefix="wa_ops_")
    os.makedirs(os.path.join(out_dir, "per_uri_audit"), exist_ok=True)
    with open(os.path.join(out_dir, "audit_checklist.md"), "w", encoding="utf-8") as f:
        f.write(CHECKLIST_TEMPLATE)
    parsed = ops.parse_checklist(out_dir)
    stats = ops.compute_stats(parsed)
    res.check("ops/豁免质量状态不计pending", stats["quality"]["pending"] == 0 and stats["quality"]["waived"] == 2,
              f"got {stats['quality']}")
    res.check("ops/audit.uncertain+unavailable", stats["audit"]["uncertain"] == 1 and stats["audit"]["unavailable"] == 1,
              f"got {stats['audit']}")

    # update_cl 行状态更新往返
    lines, uri_map = ops.read_checklist(out_dir)
    idx = uri_map["ADM-002"]
    lines[idx] = ops.update_cl(lines[idx], assign="未分配", audit="待审计", quality="待验收")
    ops.write_checklist(out_dir, lines)
    parsed2 = ops.parse_checklist(out_dir)
    entry = [u for u in parsed2 if u["uri_id"] == "ADM-002"][0]
    res.check("ops/update_cl 往返一致",
              entry["assign"] == "📋未分配" and entry["audit"] == "⏳待审计" and entry["quality"] == "⏳待验收",
              f"got {entry}")

    # analyze_agents: 预分配未创建超时 → abandoned 回收
    tracker = {
        "next_auditor_id": 2,
        "agents": [{
            "name": "auditor-1", "task_id": "pending",
            "uris": ["ADM-003"], "status": "running", "uris_completed": 0,
            "started_at": "2020-01-01 00:00:00",  # 远超 PENDING_CREATE_TIMEOUT
            "last_artifact_mtime": "2020-01-01 00:00:00",
        }],
    }
    analysis = ops.analyze_agents(out_dir, tracker)
    res.check("ops/预分配超时回收(abandoned)", analysis["agents_status"][0]["effective"] == "abandoned",
              f"got {analysis['agents_status'][0]}")
    res.check("ops/回收重置URI", "ADM-003" in analysis["uris_to_reset"],
              f"got {analysis['uris_to_reset']}")
    res.check("ops/停滞详情含task_id", all("task_id" in d for d in analysis["stalled_details"]),
              f"got {analysis['stalled_details']}")

    # analyze_agents: 冷启动 agent（无产出、task_id 正常、未超 15min）不误杀
    from datetime import datetime as dt, timedelta
    recent = (dt.now() - timedelta(minutes=11)).strftime("%Y-%m-%d %H:%M:%S")
    tracker2 = {
        "next_auditor_id": 2,
        "agents": [{
            "name": "auditor-2", "task_id": "agent-xyz",
            "uris": ["ADM-003"], "status": "running", "uris_completed": 0,
            "started_at": recent, "last_artifact_mtime": recent,
        }],
    }
    analysis2 = ops.analyze_agents(out_dir, tracker2)
    res.check("ops/冷启动11min不误杀", analysis2["agents_status"][0]["effective"] == "running",
              f"got {analysis2['agents_status'][0]}")

    # 冷启动 16min → stalled（分级阈值生效）
    old = (dt.now() - timedelta(minutes=16)).strftime("%Y-%m-%d %H:%M:%S")
    tracker3 = dict(tracker2, agents=[dict(tracker2["agents"][0], name="auditor-3",
                                            started_at=old, last_artifact_mtime=old)])
    analysis3 = ops.analyze_agents(out_dir, tracker3)
    res.check("ops/冷启动16min判停滞", analysis3["agents_status"][0]["effective"] == "stalled",
              f"got {analysis3['agents_status'][0]}")


# ============================================================
# 7. 扫描器行为（Tornado 误报 / ThinkPHP 魔术方法）
# ============================================================

def test_scanner_behaviors(res):
    s = scan_uri()

    # Tornado 正则: os.path.join 误报已消除
    bad_line = '    x = os.path.join("/data/cache", name)'
    m = re.search(r'(?:^|[\[=(,]\s*)\(?\s*r?["\'](/[^"\']*)["\']\s*,\s*([A-Z]\w+)', bad_line)
    res.check("tornado/os.path.join 不误报", m is None, f"got {m.groups() if m else None}")

    good_line = '    (r"/login", LoginHandler),'
    m = re.search(r'(?:^|[\[=(,]\s*)\(?\s*r?["\'](/[^"\']*)["\']\s*,\s*([A-Z]\w+)', good_line)
    res.check("tornado/合法路由仍识别", m is not None and m.group(1) == "/login" and m.group(2) == "LoginHandler",
              f"got {m.groups() if m else None}")

    inline_line = 'handlers = [(r"/", MainHandler)]'
    m = re.search(r'(?:^|[\[=(,]\s*)\(?\s*r?["\'](/[^"\']*)["\']\s*,\s*([A-Z]\w+)', inline_line)
    res.check("tornado/单行handlers识别", m is not None and m.group(2) == "MainHandler",
              f"got {m.groups() if m else None}")

    # ThinkPHP: _initialize/_empty 不作为 URI
    root = make_fixture_project({
        "application/admin/controller/Demo.php": (
            "<?php\n"
            "class Demo extends Base {\n"
            "    public function _initialize() { parent::_initialize(); }\n"
            "    public function index() { echo 'ok'; }\n"
            "}\n"
        ),
    })
    scanner = s.PhpThinkPHPScanner(Path(root))
    entries = scanner.scan()
    funcs = [e.function_name for e in entries]
    res.check("thinkphp/_initialize 不入URI", "_initialize" not in funcs, f"got {funcs}")
    res.check("thinkphp/index 正常识别", "index" in funcs, f"got {funcs}")


# ============================================================
# 8. 源码卫生检查
# ============================================================

def test_source_hygiene(res):
    def _code_lines(path):
        """返回去除注释行后的代码行（简单启发式: 以 # 开头的行）"""
        out = []
        for ln in open(path, encoding="utf-8").read().split("\n"):
            if ln.strip().startswith("#"):
                continue
            out.append(ln)
        return "\n".join(out)

    # 报告脚本不得包含运行时 pip install（检查非注释代码）
    for fname in ("generate_report.py", "generate_vulnlist.py"):
        src = _code_lines(os.path.join(SCRIPT_DIR, fname))
        res.check(f"hygiene/{fname} 无 os.system(pip)", "os.system(" not in src)

    # extract_params_from_signature 函数体内不得再有双重转义正则（\\w 形式）
    # 注意: _RFC_URI_REPLACEMENTS 中的 \(\\w\+\) 是故意匹配字面量 "(\w+)"（xnote 正则路由），不在禁止范围
    full = open(os.path.join(SCRIPT_DIR, "scan_uri.py"), encoding="utf-8").read()
    m = re.search(r'def extract_params_from_signature.*?\n(.*?)\n    def ', full, re.DOTALL)
    body = m.group(1) if m else ""
    # 剥离注释（行首 # 与行内 " #" 后内容）
    body = "\n".join(re.sub(r'#.*$', '', ln) for ln in body.split("\n"))
    res.check("hygiene/参数提取无双重转义", not re.search(r"r'[^']*\\\\[wsd]", body),
              "extract_params_from_signature 内仍有 \\\\w 形式模式")


# ============================================================
# 9. 报告数据生成 v2.1（技术栈优先级 / 文件路径解析 / 不脱敏 / 潜在威胁 / 参数解析）
# ============================================================

AUDIT_FILE_V6 = """# URI 审计: POST /admin/upload

## 基本信息
| 项目 | 值 |
|------|-----|
| URI-ID | ADM-001 |
| 请求方法 | POST |
| 入口文件:行号 | Upload.php:20 |
| 鉴权要求 | 需管理员 |

## 参数分析
| 参数名 | 来源 | 类型 | 校验方式 | 可控性 |
|--------|------|------|----------|--------|
| file_path | POST Body | string | 无校验 | 完全可控 |
| user_id | POST Body | int | 无校验 | 完全可控 |
| redirect_url | POST Body | string | 无校验 | 完全可控 |

## 调用链
```
[入口] HTTP POST /admin/upload → Upload.php:20
  [L1] do_upload() → Upload.php:35
    [SINK] move_uploaded_file() → Upload.php:50
```

## 发现漏洞

### 任意文件上传
- **严重等级**: Critical
- **漏洞类型**: 文件上传
- **位置**: Upload.php:50
- **调用链**:
  ```
  [入口] HTTP POST /admin/upload → Upload.php:20
    [SINK] move_uploaded_file() → Upload.php:50
  ```
- **描述**: file_path 参数未做路径校验直接拼接
- **潜在威胁**: 攻击者可上传 WebShell 获取服务器控制权
- **PoC**:
  ```
  POST /admin/upload HTTP/1.1
  Host: localhost
  Content-Type: application/x-www-form-urlencoded

  file_path=shell.php
  ```
- **修复建议**: 对文件路径做白名单校验并重命名存储

## 安全控制评估
| 认证检查 | 鉴权检查 | 输入校验 | 输出编码 | SQL参数化 | 异常处理 |
|----------|----------|----------|----------|-----------|----------|
| ✅ | ✅ | ❌ | ✅ | ✅ | ✅ |

## 审计结论
- 整体风险: 严重
- 发现漏洞数: 1
"""

GLOBAL_FINDINGS_V6 = """# 全局安全发现 — testproj

## 1. 项目技术栈画像

| 项目 | 内容 |
|------|------|
| 主要语言 | PHP |
| 检测框架 | ThinkPHP, Next.js, Express |
| 文件总数 | 10 |

## 4. 硬编码敏感信息

| 凭据类型 | 位置 | 严重度 | 值 |
|----------|------|--------|--------|
| 硬编码密码 | config/db.php:12 | 高 | P@ss1234 |
"""


def _load_audit_data_mod():
    return _load("audit_data_mod", "generate_audit_data.py")


def test_report_data_v2(res):
    import shutil
    gad = _load_audit_data_mod()

    # --- 夹具: 项目源码 + 审计输出目录 ---
    src = make_fixture_project({
        "application/admin/controller/Upload.php": "<?php\n",
        "config/db.php": "<?php\n",
    })
    out = tempfile.mkdtemp(prefix="wa_rdv2_")
    os.makedirs(os.path.join(out, "per_uri_audit"))
    with open(os.path.join(out, "uri_checklist.json"), "w", encoding="utf-8") as f:
        json.dump({
            "project_name": "testproj", "tech_stack": "ThinkPHP", "framework_detected": "ThinkPHP",
            "total_uris": 1,
            "entries": [{
                "uri_id": "ADM-001", "method": "POST", "request_uri": "/admin/upload",
                "file_path": "application/admin/controller/Upload.php", "line_number": 20,
                "function_name": "upload", "parameters": [], "auth_required": "需管理员", "module": "ADM",
            }],
        }, f, ensure_ascii=False)
    with open(os.path.join(out, "global_security_findings.md"), "w", encoding="utf-8") as f:
        f.write(GLOBAL_FINDINGS_V6)
    with open(os.path.join(out, "per_uri_audit", "ADM-001_audit.md"), "w", encoding="utf-8") as f:
        f.write(AUDIT_FILE_V6)

    out_path = gad.generate_audit_data(out, project_path=src)
    data = json.loads(open(out_path, encoding="utf-8").read())

    # 1) 技术栈: framework_detected 优先（global 的 "ThinkPHP, Next.js, Express" 垃圾值不采用）
    res.check("rdv2/技术栈取framework_detected", data["project"]["tech_stack"] == "ThinkPHP",
              f"got {data['project']['tech_stack']!r}")

    # 2) 代码统计
    cs = data["project"].get("code_stats", {})
    res.check("rdv2/代码统计有主语言", cs.get("primary_language") == "PHP", f"got {cs.get('primary_language')!r}")
    res.check("rdv2/代码统计文件数>=2", cs.get("total_files", 0) >= 2, f"got {cs}")

    # 3) 凭据不脱敏
    secrets = data.get("hardcoded_secrets", [])
    res.check("rdv2/凭据原始值", any(s[1] == "P@ss1234" for s in secrets), f"got {secrets}")

    # 4) 漏洞: 潜在威胁/参数/文件路径解析
    vulns = data.get("vulnerabilities", [])
    res.check("rdv2/漏洞非空", len(vulns) == 1, f"got {len(vulns)}")
    v = vulns[0] if vulns else {}
    res.check("rdv2/潜在威胁解析", "WebShell" in v.get("threat", ""), f"got {v.get('threat')!r}")
    res.check("rdv2/参数表解析", len(v.get("poc_params", [])) == 3, f"got {v.get('poc_params')}")
    # 文件解析: Upload.php 裸名 → application/admin/controller/Upload.php
    files = [f for f, l in v.get("files", [])]
    res.check("rdv2/漏洞文件相对路径", "application/admin/controller/Upload.php" in files, f"got {files}")
    # 调用链 raw 中裸文件名解析
    chain_raw = v.get("call_chains", [{}])[0].get("raw", "")
    res.check("rdv2/调用链路径解析", "application/admin/controller/Upload.php:20" in chain_raw,
              f"got {chain_raw!r}")
    # 入口文件（链的 entry_file）
    ef = v.get("call_chains", [{}])[0].get("entry_file", "")
    res.check("rdv2/入口文件完整路径", ef == "application/admin/controller/Upload.php:20", f"got {ef!r}")
    # audited_uris 的入口文件列
    res.check("rdv2/audited_uri入口路径", data["audited_uris"][0][3] == "application/admin/controller/Upload.php:20",
              f"got {data['audited_uris'][0][3]!r}")

    # 5) audit_config 框架签名修复: "application" 已从 ThinkPHP 签名表中移除（v2.1），
    #    且段匹配不再被子串误导（"myapplication" 不含独立 application 段）
    ac = _load("audit_config_mod", "audit_config.py")
    res.check("rdv2/ThinkPHP签名表无application",
              all("application" not in sig.split("/") for sigs in ac.FRAMEWORK_SIGNATURES.get("ThinkPHP", []) for sig in sigs),
              f"got {ac.FRAMEWORK_SIGNATURES.get('ThinkPHP')}")
    fw = ac._framework_sig_match("application", "myapp/myapplication/Foo.java")
    res.check("rdv2/子串不误匹配", fw is False, f"got {fw}")
    fw2 = ac._framework_sig_match("application", "app/application/controller/Index.php")
    res.check("rdv2/application目录是合法段匹配", fw2 is True, f"got {fw2}")

    shutil.rmtree(src, ignore_errors=True)
    shutil.rmtree(out, ignore_errors=True)


# ============================================================
# 10. PoC 自动构造 + 报告渲染（generate_report v6.0）
# ============================================================

def test_poc_synthesis(res):
    gr = _load("report_mod", "generate_report.py")

    # POST + 参数 → 完整报文（含 Host/Content-Type/Cookie/body）
    poc = gr.synthesize_poc("POST", "/admin/upload",
                            [{"name": "file_path"}, {"name": "user_id"}, {"name": "redirect_url"}],
                            auth="需管理员")
    res.check("poc/POST含请求行", poc.startswith("POST /admin/upload HTTP/1.1"), f"got {poc[:40]!r}")
    res.check("poc/POST含Host占位", "Host: {{TARGET_HOST}}" in poc, f"got {poc!r}")
    res.check("poc/POST含ContentType", "Content-Type: application/x-www-form-urlencoded" in poc)
    res.check("poc/需登录含Cookie", "Cookie: {{SESSION_COOKIE}}" in poc)
    res.check("poc/参数名齐全", all(k in poc for k in ("file_path=", "user_id=", "redirect_url=")))
    res.check("poc/路径参数穿越样例", "file_path=..%2F..%2F..%2Fetc%2Fpasswd" in poc, f"got {poc!r}")
    res.check("poc/id类样例为1", "user_id=1" in poc)
    # url 样例在 form body 中会被 URL 编码
    import urllib.parse as _up
    res.check("poc/url类样例为evil", "evil.example.com" in _up.unquote(poc))

    # GET + 参数 → query string
    poc2 = gr.synthesize_poc("GET", "/api/list", [{"name": "page"}, {"name": "keyword"}], auth="")
    res.check("poc/GET查询串", poc2.startswith("GET /api/list?page=1&keyword="), f"got {poc2[:50]!r}")
    res.check("poc/GET无Cookie", "Cookie:" not in poc2)

    # 路径参数替换
    poc3 = gr.synthesize_poc("GET", "/api/items/{item_id}", [{"name": "item_id"}], auth="")
    res.check("poc/路径参数替换", "/api/items/1 " in poc3, f"got {poc3!r}")

    # JSON 提示
    poc4 = gr.synthesize_poc("POST", "/api/user", [{"name": "data", "type": "json"}], auth="")
    res.check("poc/JSON类型识别", "Content-Type: application/json" in poc4, f"got {poc4!r}")

    # 潜在威胁兜底映射
    res.check("poc/威胁兜底SQL注入", "SQL" in gr.TYPE_THREATS["SQL注入"])
    res.check("poc/威胁兜底文件上传", "WebShell" in gr.TYPE_THREATS["文件上传"])


def test_report_render_v6(res):
    """端到端: audit_data.json → Word 报告（验证宋体五号/源代码信息/新漏洞详情结构/PoC）"""
    import shutil
    from docx import Document
    from docx.oxml.ns import qn as _qn

    gad = _load("audit_data_mod", "generate_audit_data.py")
    src = make_fixture_project({
        "application/admin/controller/Upload.php": "<?php\n",
        "config/db.php": "<?php\n",
    })
    out = tempfile.mkdtemp(prefix="wa_rdr6_")
    os.makedirs(os.path.join(out, "per_uri_audit"))
    with open(os.path.join(out, "uri_checklist.json"), "w", encoding="utf-8") as f:
        json.dump({
            "project_name": "testproj", "framework_detected": "ThinkPHP", "total_uris": 1,
            "entries": [{
                "uri_id": "ADM-001", "method": "POST", "request_uri": "/admin/upload",
                "file_path": "application/admin/controller/Upload.php", "line_number": 20,
                "function_name": "upload", "parameters": [], "auth_required": "需管理员", "module": "ADM",
            }],
        }, f, ensure_ascii=False)
    with open(os.path.join(out, "global_security_findings.md"), "w", encoding="utf-8") as f:
        f.write(GLOBAL_FINDINGS_V6)
    with open(os.path.join(out, "per_uri_audit", "ADM-001_audit.md"), "w", encoding="utf-8") as f:
        f.write(AUDIT_FILE_V6)

    data_path = gad.generate_audit_data(out, project_path=src)
    data = json.loads(open(data_path, encoding="utf-8").read())

    gr = _load("report_mod", "generate_report.py")
    # 覆盖输出路径到临时目录
    data["output"]["word_report"] = os.path.join(out, "testproj_安全审计报告.docx")
    docx_path = gr.generate_report(data)
    doc = Document(docx_path)

    # 1) Normal 字体 = 宋体 10.5pt
    st = doc.styles["Normal"]
    ea = st.element.rPr.rFonts.get(_qn("w:eastAsia")) if st.element.rPr is not None else None
    res.check("render/Normal宋体", ea == "宋体", f"got {ea!r}")
    res.check("render/Normal五号", st.font.size is not None and abs(st.font.size.pt - 10.5) < 0.01,
              f"got {st.font.size}")

    # 2) 源代码信息表存在
    all_text = "\n".join(p.text for p in doc.paragraphs)
    kv_text = "\n".join(c.text for t in doc.tables for r in t.rows for c in r.cells)
    res.check("render/源代码信息表", "源代码信息" in all_text and "源代码行数" in kv_text,
              "缺少源代码信息章节")
    res.check("render/开发语言PHP", "PHP" in kv_text)

    # 3) 漏洞详情 2 列结构: 描述/潜在威胁/问题行数(完整调用链)/修改建议
    res.check("render/描述栏", "描    述" in kv_text, "缺少 描述 栏")
    res.check("render/潜在威胁栏", "潜在威胁" in kv_text)
    res.check("render/问题行数栏", "问题行数" in kv_text)
    res.check("render/修改建议栏", "修改建议" in kv_text)
    res.check("render/完整调用链标题", "完整调用链（入口文件：application/admin/controller/Upload.php:20）" in kv_text,
              "调用链标题格式不符")
    res.check("render/漏洞名称含类型与路径", "文件上传 — 任意文件上传（application/admin/controller/Upload.php:20）" in kv_text,
              "漏洞名称格式不符")
    res.check("render/潜在威胁内容", "WebShell" in kv_text)

    # 4) PoC: auditor 已提供 → 原始报文渲染
    res.check("render/PoC渲染", "POST /admin/upload HTTP/1.1" in kv_text or "POST /admin/upload HTTP/1.1" in all_text)

    # 5) 技术栈正确（非 ThinkPHP, Next.js, Express 垃圾值）
    res.check("render/技术栈正确", "ThinkPHP, Next.js, Express" not in kv_text)
    res.check("render/技术栈值", "ThinkPHP" in kv_text)

    shutil.rmtree(src, ignore_errors=True)
    shutil.rmtree(out, ignore_errors=True)


# ============================================================
# main
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="web-code-audit 自测脚本")
    parser.add_argument("-v", "--verbose", action="store_true", help="显示通过用例明细")
    args = parser.parse_args()

    res = Results()
    suites = [
        ("参数提取", test_param_extraction),
        ("框架检测", test_framework_detection),
        ("模块前缀归一", test_normalize_prefixes),
        ("checklist不丢条目", test_checklist_no_drop),
        ("终态豁免Gate", test_terminal_states_gate),
        ("step3_ops状态机", test_step3_ops),
        ("扫描器行为", test_scanner_behaviors),
        ("源码卫生", test_source_hygiene),
        ("报告数据v2.1", test_report_data_v2),
        ("PoC自动构造", test_poc_synthesis),
        ("报告渲染v6", test_report_render_v6),
    ]

    print("=" * 60)
    print("web-code-audit selftest v1.0")
    print("=" * 60)
    for name, fn in suites:
        print(f"\n[Suite] {name}")
        try:
            fn(res)
            print(f"  ok（累计 {len(res.passed)} 通过 / {len(res.failed)} 失败）")
        except Exception:
            res.failed.append((name, traceback.format_exc()))
            print(f"  EXCEPTION: {traceback.format_exc()}")

    print("\n" + "=" * 60)
    print(f"结果: {len(res.passed)} 通过, {len(res.failed)} 失败")
    if args.verbose:
        for p in res.passed:
            print(f"  ✅ {p}")
    for name, detail in res.failed:
        print(f"  ❌ {name}")
        if detail:
            print(f"     {detail}")
    print("=" * 60)
    sys.exit(0 if not res.failed else 1)


if __name__ == "__main__":
    main()
