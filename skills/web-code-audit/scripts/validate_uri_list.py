#!/usr/bin/env python3
r"""
URI 列表验证脚本 (v2.0)

检查 uri_checklist.json 中的 URI 条目，识别并报告明显错误的条目。
用于 Step 1.5 URI 审查阶段，帮助人工审查扫描结果。

功能：
1. 识别相对文件路径（以 . 或 .. 开头）
2. 识别 Windows 绝对路径（C:/, D:/ 等）
3. 识别空路径或纯函数名
4. 识别拼接模式（包含 + 、.. 等）
5. 识别无有效路径结构的条目
6. 生成问题报告，支持 --remove 参数直接移除问题条目
7. --remove 后自动重新生成 audit_checklist.md，确保数据一致性

用法:
    # 检查并报告问题（不修改文件）
    python validate_uri_list.py --audit-dir <审计输出目录>

    # 检查并移除问题条目（自动重新生成 audit_checklist.md）
    python validate_uri_list.py --audit-dir <审计输出目录> --remove

    # 仅输出 JSON 格式结果（便于程序处理）
    python validate_uri_list.py --audit-dir <审计输出目录> --json

输入:
    <audit_dir>/uri_checklist.json

输出:
    问题报告 + 可选：修改后的 uri_checklist.json + 重新生成的 audit_checklist.md
"""

import argparse
import json
import os
import re
import sys
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from typing import List


@dataclass
class UriIssue:
    """URI 问题记录"""
    uri_id: str
    request_uri: str
    issue_type: str
    issue_desc: str
    severity: str = "error"  # error, warning


class UriValidator:
    """URI 验证器"""

    # 严重问题模式（会导致审计失败）
    CRITICAL_PATTERNS = [
        (r'^\.\.?/', "相对文件路径", "以 . 或 .. 开头"),
        (r'^[A-Za-z]:[/\\]', "Windows绝对路径", "以盘符开头"),
        (r'^\s*$', "空路径", "路径为空"),
        (r'^\s*[a-zA-Z_][a-zA-Z0-9_]*\s*$', "纯函数名", "仅为函数名，无路径"),
        # RFC 3986: 反斜杠在URI路径中是非法字符（除非百分号编码）
        (r'\\', "非法反斜杠", "路径中包含反斜杠（非法字符）"),
        # RFC 3986: 控制字符、空格、尖括号等非法字符
        (r'[\x00-\x1f\x7f<>\"\^`]', "RFC3986-非法字符", "包含RFC3986不允许的字符"),
    ]

    # 警告模式（可能是误识别，需人工确认）
    WARNING_PATTERNS = [
        (r'\+\s*[\'"]', "字符串拼接", "包含 + 拼接模式"),
        (r'\.\.\s*[/\\\.]', "父目录引用", "包含 .. 引用"),
        (r'\$({|\()', "变量拼接", "包含变量引用"),
        # 正则表达式模式（可能是路由匹配模式而非具体URI）
        (r'\(\.\*\)|\(\.\+\)', "正则通配符", "包含 (.*) 或 (.+) 通配符模式"),
        (r'\\[.*+?{}()|^$]', "转义正则字符", "包含反斜杠转义的正则元字符"),
        (r'\[[^\]]+\]', "正则字符类", "包含字符类 [...]"),
        (r'\([^)]*\|[^)]*\)', "正则交替", "包含正则交替 (a|b)"),
        (r'\\[dDwWsS]', "正则转义", "包含正则转义 (\\d, \\w等)"),
        (r'\.\*$|\.\+$', "正则量词", "尾部包含正则量词 .* 或 .+"),
        # 文件扩展名结尾（可能是静态资源而非 API 端点）
        (r'\.(css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot|map|pdf|xml|txt)$',
         "疑似静态资源", "以文件扩展名结尾，可能非API端点"),
    ]

    def __init__(self):
        self.issues: List[UriIssue] = []

    def validate_entry(self, entry: dict) -> List[UriIssue]:
        """验证单个 URI 条目"""
        uri_id = entry.get("uri_id", "UNKNOWN")
        request_uri = entry.get("request_uri", "")
        issues = []

        # 检查严重问题
        for pattern, issue_type, issue_desc in self.CRITICAL_PATTERNS:
            if re.search(pattern, request_uri):
                issues.append(UriIssue(
                    uri_id=uri_id,
                    request_uri=request_uri,
                    issue_type=issue_type,
                    issue_desc=issue_desc,
                    severity="error"
                ))

        # 检查警告
        for pattern, issue_type, issue_desc in self.WARNING_PATTERNS:
            if re.search(pattern, request_uri):
                issues.append(UriIssue(
                    uri_id=uri_id,
                    request_uri=request_uri,
                    issue_type=issue_type,
                    issue_desc=issue_desc,
                    severity="warning"
                ))

        # 检查无有效路径结构（既不是 / 开头也不是协议）
        if request_uri and not request_uri.startswith('/') and not request_uri.startswith('http'):
            # 检查是否是其他合法路径模式（如 //api、*pattern）
            if not re.match(r'^[*!@#$%^&\w]', request_uri):
                issues.append(UriIssue(
                    uri_id=uri_id,
                    request_uri=request_uri,
                    issue_type="异常格式",
                    issue_desc="不以 / 或 http 开头",
                    severity="warning"
                ))

        return issues

    def validate_all(self, entries: list) -> List[UriIssue]:
        """验证所有 URI 条目"""
        self.issues = []
        for entry in entries:
            self.issues.extend(self.validate_entry(entry))
        return self.issues

    def filter_valid(self, entries: list) -> list:
        """过滤掉有严重问题的条目，返回有效条目"""
        # 获取所有有严重问题的 uri_id
        error_uri_ids = set(
            issue.uri_id for issue in self.issues
            if issue.severity == "error"
        )
        return [e for e in entries if e.get("uri_id", "UNKNOWN") not in error_uri_ids]


def load_uri_checklist(audit_dir: str) -> dict:
    """加载 uri_checklist.json"""
    json_path = os.path.join(audit_dir, "uri_checklist.json")
    if not os.path.exists(json_path):
        print(f"[ERROR] 未找到 URI 清单文件: {json_path}")
        print(f"  请先运行 scan_uri.py 生成 uri_checklist.json")
        sys.exit(1)

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if "entries" not in data:
        print(f"[ERROR] uri_checklist.json 格式错误，缺少 entries 字段")
        sys.exit(1)

    return data


def save_uri_checklist(audit_dir: str, data: dict):
    """保存 uri_checklist.json（备份原文件）"""
    json_path = os.path.join(audit_dir, "uri_checklist.json")

    # 备份原文件
    backup_path = f"{json_path}.bak"
    with open(json_path, "r", encoding="utf-8") as f:
        original_content = f.read()

    with open(backup_path, "w", encoding="utf-8") as f:
        f.write(original_content)

    print(f"[BACKUP] 原文件已备份: {backup_path}")

    # 写入新内容
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    print(f"[OK] 已更新: {json_path}")


def regenerate_audit_checklist(audit_dir: str):
    """
    重新生成 audit_checklist.md，确保与 uri_checklist.json 数据一致。

    调用同目录下的 generate_audit_checklist.py，通过 audit_dir 定位
    uri_checklist.json 并生成新的 checklist。
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    script_path = os.path.join(script_dir, "generate_audit_checklist.py")

    if not os.path.exists(script_path):
        print(f"[WARN] 未找到 generate_audit_checklist.py: {script_path}")
        print(f"       请手动重新生成 audit_checklist.md")
        return False

    # 从 uri_checklist.json 读取 project_name
    project_name = None
    json_path = os.path.join(audit_dir, "uri_checklist.json")
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        project_name = data.get("project_name", None)
    except Exception:
        pass

    cmd = [sys.executable, script_path, "--audit-dir", audit_dir]
    if project_name:
        cmd.extend(["--project-name", project_name])

    print(f"\n[同步] 正在重新生成 audit_checklist.md ...")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            print(result.stdout.strip())
            print("[OK] audit_checklist.md 已同步更新")
            return True
        else:
            print(f"[WARN] 重新生成 checklist 失败: {result.stderr.strip()}")
            return False
    except Exception as e:
        print(f"[WARN] 重新生成 checklist 异常: {e}")
        return False


def print_report(issues: List[UriIssue], entries_count: int):
    """打印问题报告"""
    errors = [i for i in issues if i.severity == "error"]
    warnings = [i for i in issues if i.severity == "warning"]

    print("\n" + "=" * 70)
    print("URI 列表验证报告")
    print("=" * 70)

    # 统计
    print(f"\n[统计]")
    print(f"  总条目数: {entries_count}")
    print(f"  严重错误: {len(errors)}")
    print(f"  警告: {len(warnings)}")

    # 严重错误
    if errors:
        print(f"\n[严重错误 - 必须修复]")
        print("-" * 70)
        print(f"{'URI-ID':<20} {'类型':<15} {'问题':<20} {'路径'}")
        print("-" * 70)
        for issue in errors:
            # 截断过长路径
            path = issue.request_uri
            if len(path) > 40:
                path = path[:37] + "..."
            print(f"{issue.uri_id:<20} {issue.issue_type:<15} {issue.issue_desc:<20} {path}")

    # 警告
    if warnings:
        print(f"\n[警告 - 建议检查]")
        print("-" * 70)
        print(f"{'URI-ID':<20} {'类型':<15} {'问题':<20} {'路径'}")
        print("-" * 70)
        for issue in warnings:
            path = issue.request_uri
            if len(path) > 40:
                path = path[:37] + "..."
            print(f"{issue.uri_id:<20} {issue.issue_type:<15} {issue.issue_desc:<20} {path}")

    # 错误比例检查
    error_rate = len(errors) / entries_count * 100 if entries_count > 0 else 0
    if error_rate > 20:
        print(f"\n[警告] 错误比例 {error_rate:.1f}% 超过 20%")
        print("  建议检查框架检测是否正确，可尝试指定 --framework 参数重新扫描")

    print("\n" + "=" * 70)


def main():
    parser = argparse.ArgumentParser(
        description="URI 列表验证脚本 - 检查 uri_checklist.json 中的明显错误"
    )
    parser.add_argument(
        "--audit-dir",
        required=True,
        help="审计输出目录（包含 uri_checklist.json）"
    )
    parser.add_argument(
        "--remove",
        action="store_true",
        help="移除有严重问题的条目（默认仅报告，不修改）"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="输出 JSON 格式结果"
    )

    args = parser.parse_args()

    if not os.path.isdir(args.audit_dir):
        print(f"[ERROR] 输出目录不存在: {args.audit_dir}")
        sys.exit(1)

    # 加载数据
    data = load_uri_checklist(args.audit_dir)
    entries = data.get("entries", [])
    total = len(entries)

    # 验证
    validator = UriValidator()
    issues = validator.validate_all(entries)

    # 输出
    if args.json:
        # JSON 格式输出
        result = {
            "total": total,
            "errors": [
                {
                    "uri_id": i.uri_id,
                    "request_uri": i.request_uri,
                    "issue_type": i.issue_type,
                    "issue_desc": i.issue_desc,
                    "severity": i.severity
                }
                for i in issues
            ],
            "error_count": len([i for i in issues if i.severity == "error"]),
            "warning_count": len([i for i in issues if i.severity == "warning"]),
            "valid_count": total - len([i for i in issues if i.severity == "error"])
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        # 人类可读格式
        print_report(issues, total)

        if args.remove:
            # 移除问题条目
            valid_entries = validator.filter_valid(entries)
            removed_count = total - len(valid_entries)

            if removed_count > 0:
                print(f"\n[操作] 移除 {removed_count} 个问题条目")

                # 更新数据
                data["entries"] = valid_entries
                data["total_uris"] = len(valid_entries)

                # 保存
                save_uri_checklist(args.audit_dir, data)

                print(f"\n[完成] 剩余有效条目: {len(valid_entries)}")

                # ★ 自动重新生成 audit_checklist.md，确保数据一致性
                regenerate_audit_checklist(args.audit_dir)
            else:
                print("\n[完成] 没有需要移除的条目")
        else:
            # 仅报告，不修改
            errors = [i for i in issues if i.severity == "error"]
            if errors:
                print(f"\n[提示] 使用 --remove 参数可自动移除问题条目")
            else:
                print("\n[OK] 未发现问题条目")


if __name__ == "__main__":
    main()
