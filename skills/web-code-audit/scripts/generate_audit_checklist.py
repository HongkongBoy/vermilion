#!/usr/bin/env python3
r"""
生成审计 Checklist (v1.1)

从 uri_checklist.json 读取 URI 接口列表，按模块分组，生成格式统一的 audit_checklist.md。
生成的 checklist 是审计任务状态的核心文件，主Agent和子Agent都围绕它工作。

用法:
    # 初始化（覆盖模式）
    python generate_audit_checklist.py --audit-dir <审计输出目录> [--project-name <项目名称>]

输入:
    <audit_dir>/uri_checklist.json

输出:
    <audit_dir>/audit_checklist.md

格式约定（与 validate_audit_quality.py 对齐）：
    - 表格行: | 序号 | URI-ID | 请求方法 | URI路径 | 模块 | 鉴权 | 审计状态 | 质量验收 |
    - validate 脚本用正则提取 URI-ID 和状态
"""

import argparse
import json
import os
import sys
from datetime import datetime

# 模块显示顺序
MODULE_DISPLAY_ORDER = ["ADM", "API", "USR", "HOME", "PLG", "SYS"]

# 模块名称映射
MODULE_NAMES = {
    "ADM": "后台管理",
    "API": "API接口",
    "USR": "会员中心",
    "HOME": "前台公开",
    "PLG": "插件",
    "SYS": "系统通用",
}


def load_uri_checklist(audit_dir: str) -> dict:
    """从 uri_checklist.json 加载 URI 清单，自动兼容 legacy 格式"""
    json_path = os.path.join(audit_dir, "uri_checklist.json")
    if not os.path.exists(json_path):
        print(f"[ERROR] 未找到 URI 清单文件: {json_path}")
        print(f"  请先运行 scan_uri.py 生成 uri_checklist.json")
        sys.exit(1)

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 自动检测并转换 legacy 格式: {total, routes: [{request_uri, handler, file, methods}]}
    if "entries" not in data and "routes" in data:
        print("[WARN] 检测到 legacy 格式的 uri_checklist.json，自动转换为标准格式...")
        routes = data.get("routes", [])
        entries = []
        for i, route in enumerate(routes, 1):
            module = "SYS"
            # 从路径推断模块
            req_uri = route.get("request_uri", "")
            file_path = route.get("file", "")
            search_text = f"{req_uri} {file_path}".lower()
            if "admin" in search_text:
                module = "ADM"
            elif "api" in search_text:
                module = "API"
            elif "user" in search_text or "member" in search_text:
                module = "USR"
            elif "home" in search_text or "index" in search_text or "front" in search_text:
                module = "HOME"
            elif "plugin" in search_text or "addon" in search_text:
                module = "PLG"

            methods = route.get("methods", "GET/POST")
            # legacy format may have methods as list
            if isinstance(methods, list):
                methods = "/".join(methods) if methods else "GET/POST"

            entries.append({
                "uri_id": route.get("uri_id", route.get("id", f"{module}-{i:03d}")),
                "method": methods,
                "request_uri": req_uri,
                "file_path": file_path,
                "line_number": route.get("line_number", 0),
                "function_name": route.get("handler", ""),
                "parameters": route.get("parameters", []),
                "auth_required": route.get("auth_required", "未知"),
                "module": route.get("module", module),
            })
        data["entries"] = entries
        data["total_uris"] = len(entries)
        print(f"[INFO] 转换完成: {len(entries)} 个路由条目")

    if "entries" not in data:
        print(f"[ERROR] uri_checklist.json 格式错误，缺少 entries 字段")
        sys.exit(1)

    print(f"[INFO] 读取到 {data.get('total_uris', len(data['entries']))} 个 URI")
    return data


def group_by_module(entries: list) -> dict:
    """按模块分组 URI 条目"""
    groups = {}
    for entry in entries:
        module = entry.get("module", "SYS")
        if module not in groups:
            groups[module] = []
        groups[module].append(entry)
    return groups


def sanitize_md(text: str) -> str:
    """清理 Markdown 表格中的特殊字符"""
    if not text:
        return ""
    return str(text).replace("|", "\\|").replace("\n", " ").replace("\r", "")


def generate_checklist(data: dict, audit_dir: str, project_name: str = None):
    """生成 audit_checklist.md"""
    entries = data["entries"]
    groups = group_by_module(entries)
    total = len(entries)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # v1.2 修复: 非标准模块前缀不再被静默丢弃。
    # 原逻辑只遍历 MODULE_DISPLAY_ORDER，LAR/SYM/FAI 等未识别前缀的条目
    # 直接消失（无任何告警），导致 checklist 条目数 < 扫描总数 → 漏审。
    # 现在追加到标准模块之后，并在 stdout 输出 WARN。
    ordered_modules = [m for m in MODULE_DISPLAY_ORDER if m in groups]
    extra_modules = sorted(set(groups.keys()) - set(MODULE_DISPLAY_ORDER))
    ordered_modules += extra_modules
    if extra_modules:
        extra_count = sum(len(groups[m]) for m in extra_modules)
        print(f"[WARN] 检测到 {len(extra_modules)} 个非标准模块前缀: {', '.join(extra_modules)}"
              f"（共 {extra_count} 条 URI），已追加到 checklist 末尾，不丢弃。")
        print(f"[WARN] 标准前缀为 {', '.join(MODULE_DISPLAY_ORDER)}；"
              f"非标准前缀通常源于 scan_uri.py _normalize_prefixes 未覆盖的路径关键词。")

    lines = []
    lines.append(f"# {project_name or '项目'} 代码审计 Checklist")
    lines.append("")
    lines.append(f"**生成时间**: {now}")
    lines.append(f"**数据来源**: uri_checklist.json")
    lines.append(f"**URI 总数**: {total}")
    lines.append(f"**技术栈**: {data.get('tech_stack', 'Unknown')}")
    lines.append(f"**项目名称**: {data.get('project_name', project_name or 'Unknown')}")
    lines.append("")

    # ====== 审计概要 ======
    lines.append("## 审计概要")
    lines.append("")
    lines.append("| 模块 | 名称 | URI 数量 | 已分配 | 已审计 | 待审计 | 通过验收 |")
    lines.append("|------|------|----------|--------|--------|--------|----------|")

    for module in ordered_modules:
        count = len(groups[module])
        name = MODULE_NAMES.get(module, module)
        lines.append(f"| {module} | {name} | {count} | 0 | 0 | {count} | 0 |")

    lines.append(f"| **合计** | | **{total}** | **0** | **0** | **{total}** | **0** |")
    lines.append("")

    # ====== URI 审计清单 ======
    lines.append("---")
    lines.append("")
    lines.append("## URI 审计清单")
    lines.append("")
    lines.append("| 序号 | URI-ID | 请求方法 | URI路径 | 模块 | 鉴权 | 分配状态 | 审计状态 | 质量验收 |")
    lines.append("|------|--------|----------|---------|------|------|----------|----------|----------|")

    idx = 0
    for module in ordered_modules:
        # 按 uri_id 排序
        module_entries = sorted(groups[module], key=lambda e: e.get("uri_id", ""))
        for entry in module_entries:
            idx += 1
            uri_id = entry.get("uri_id", "UNKNOWN")
            method = sanitize_md(entry.get("method", ""))
            request_uri = sanitize_md(entry.get("request_uri", ""))
            auth = sanitize_md(entry.get("auth_required", "未知"))

            lines.append(
                f"| {idx} | {uri_id} | {method} | {request_uri} | {module} | {auth} | 📋未分配 | ⏳待审计 | ⏳待验收 |"
            )

    # 一致性校验: checklist 条目数必须等于 uri_checklist.json 条目数
    if idx != total:
        print(f"[ERROR] checklist 条目数({idx}) != URI 总数({total})，存在丢条目，请排查！")

    lines.append("")

    # ====== 状态标记说明 ======
    lines.append("---")
    lines.append("")
    lines.append("## 状态标记说明")
    lines.append("")
    lines.append("### 分配状态")
    lines.append("| 标记 | 含义 |")
    lines.append("|------|------|")
    lines.append("| 📋未分配 | 尚未分配给任何子Agent |")
    lines.append("| 📌已分配 | 已分配给指定子Agent，等待审计 |")
    lines.append("")
    lines.append("### 审计状态")
    lines.append("| 标记 | 含义 |")
    lines.append("|------|------|")
    lines.append("| ⏳待审计 | 尚未开始审计 |")
    lines.append("| 🔄审计中 | 子Agent正在审计中 |")
    lines.append("| ✅审计完成 | 审计文件已生成，待质量验收 |")
    lines.append("| ⚠️存疑待验证 | 代码无法读取或逻辑复杂，需人工确认 |")
    lines.append("| ❌无法审计 | 入口文件不存在或路径无法定位 |")
    lines.append("")
    lines.append("### 质量验收")
    lines.append("| 标记 | 含义 |")
    lines.append("|------|------|")
    lines.append("| ⏳待验收 | 尚未进行质量验收 |")
    lines.append("| ✅已通过 | 主Agent质量验收通过 |")
    lines.append("| ❌已打回 | 质量不通过，已打回子Agent重做 |")
    lines.append("")

    # ====== 工作流说明 ======
    lines.append("---")
    lines.append("")
    lines.append("## 工作流说明")
    lines.append("")
    lines.append("1. **主Agent** 生成此 checklist，作为任务分发的依据")
    lines.append("2. **主Agent** 分配 URI 时，将 `📋未分配` 更新为 `📌已分配`")
    lines.append("3. **子Agent** 读取 checklist，获取 `📌已分配` + `⏳待审计` 的 URI 列表")
    lines.append("4. **子Agent** 完成审计后，更新 checklist 状态为 `✅审计完成`")
    lines.append("5. **主Agent** 定期轮询 checklist，对 `✅审计完成` 的 URI 进行质量验收")
    lines.append("6. **主Agent** 验收通过 → 更新质量验收为 `✅已通过`")
    lines.append("7. **主Agent** 验收不通过 → 更新审计状态为 `⏳待审计`，质量验收为 `❌已打回`，重新分配子Agent")
    lines.append("8. 所有 URI 的「审计状态=✅审计完成」且「质量验收=✅已通过」后，方可进入 Step 5 生成报告")
    lines.append("")

    output_path = os.path.join(audit_dir, "audit_checklist.md")
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[OK] Checklist 已生成: {output_path}")
    print(f"  URI 总数: {total}")
    for module in ordered_modules:
        print(f"  {module} ({MODULE_NAMES.get(module, module)}): {len(groups[module])} 个")


def main():
    parser = argparse.ArgumentParser(
        description="生成审计 Checklist — 从 uri_checklist.json 生成格式统一的审计进度跟踪表 (v1.1)"
    )
    parser.add_argument(
        "--audit-dir",
        required=True,
        help="审计输出目录（包含 uri_checklist.json）"
    )
    parser.add_argument(
        "--project-name",
        default=None,
        help="项目名称（可选，用于 checklist 标题）"
    )
    args = parser.parse_args()

    if not os.path.isdir(args.audit_dir):
        print(f"[ERROR] 输出目录不存在: {args.audit_dir}")
        sys.exit(1)

    data = load_uri_checklist(args.audit_dir)

    generate_checklist(data, args.audit_dir, args.project_name)


if __name__ == "__main__":
    main()