#!/usr/bin/env python3
r"""
Step 3-3.5 审计质量 Gate 校验 (v1.1)

在生成报告前，校验所有 URI 是否完成了审计 + 质量验收。
从 audit_checklist.md 读取状态，检查 per_uri_audit/ 目录的文件质量。

模式说明：
  【全量校验】python validate_audit_quality.py --audit-dir <path>
    → 所有 URI 必须为以下三种状态之一:
      a) 审计状态 ✅审计完成 且 质量验收 ✅已通过
      b) 审计状态 ⚠️存疑待验证（终态豁免，计入 waived_uris，需人工复核）
      c) 审计状态 ❌无法审计（终态豁免，计入 waived_uris，需人工复核）
    → 用途：Step 3.5 最终 Gate
    → v1.1 修复: 原逻辑把存疑/无法审计计入 pending_uris，导致 Gate 永不通过
      （与 SKILL.md 声明的完成条件矛盾，一个无法审计的 URI 即卡死全流程）

  【增量校验】python validate_audit_quality.py --audit-dir <path> --incremental --uri-ids "ADM-001,ADM-002"
    → 只校验指定 URI 的审计文件格式和质量
    → 用途：Step 3 子Agent完成后立即触发增量质量检查
    → 终态豁免 URI（存疑/无法审计）使用宽松校验（仅要求文件存在且非空），
      不做 6 章节结构校验（豁免文件本来就允许缺章节）

  【JSON输出】加 --json
  【自动更新 checklist】加 --update-checklist

Exit code 0: ALL CLEAR
Exit code 1: Gate failed
Exit code 2: 增量模式部分通过

Usage:
  # 全量校验（Step 3.5 最终 Gate）
  python validate_audit_quality.py --audit-dir <path>

  # Step 3 增量校验 + 自动更新 checklist
  python validate_audit_quality.py --audit-dir <path> --incremental --uri-ids "ADM-001,ADM-002" --update-checklist

  # JSON 输出
  python validate_audit_quality.py --audit-dir <path> --incremental --uri-ids "ADM-001" --json
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path


# ============================================================
# 审计文件质量检查规则
# ============================================================

# 审计文件必须包含的章节（每个章节支持多个别名）
REQUIRED_SECTIONS = [
    "基本信息",
    "参数分析",
    "调用链",
    "发现漏洞",
    "安全控制评估",
    "审计结论",
]

# 章节别名映射：auditor 可能使用的替代名称
SECTION_ALIASES = {
    "调用链": ["调用链分析", "调用链", "调用链追踪"],
    "发现漏洞": ["发现漏洞", "漏洞分析", "漏洞发现"],
    "安全控制评估": ["安全控制评估", "安全评估"],
}

# 每个漏洞必须包含的字段
REQUIRED_VULN_FIELDS = [
    "严重等级",
    "漏洞类型",
    "位置",
    "修复建议",
]

# 修复建议最小长度（字符）
MIN_FIX_LENGTH = 10

# 调用链最小深度（层数）
MIN_CALL_DEPTH = 3

# 终态豁免的审计状态（v1.1: 与 SKILL.md Step 3 完成条件对齐）
# 这些状态的 URI 计入 waived_uris（需人工复核），不阻塞 Gate
WAIVED_AUDIT_STATES = ("⚠️存疑待验证", "❌无法审计")

# 豁免审计文件的最小内容长度（宽松校验）
MIN_WAIVED_FILE_SIZE = 50

# ============================================================
# 报告驱动数据完整性要求（v2.0）
# ============================================================
# 以下检查确保审计文件能产出合格报告，缺失项直接打回

REPORT_REQUIRED_CHECKS = {
    "调用链": "报告 §6 漏洞详情 的调用链展示依赖此章节。缺失则报告显示'数据缺失'。",
    "修复建议": "报告 §6 漏洞详情 的修复建议依赖此字段。缺失则报告无修复建议。",
    "参数分析": "报告 §5 接口审计结果 的参数分析依赖此章节。缺失则报告表格不完整。",
    "发现漏洞": "报告 §4 漏洞汇总 和 §6 漏洞详情 依赖此章节。缺失则报告无漏洞数据。",
}


# ============================================================
# Checklist 解析
# ============================================================

def parse_checklist(checklist_path: str) -> dict:
    """
    解析 audit_checklist.md，返回每个 URI 的状态

    返回格式:
    {
        "ADM-001": {"assign_status": "📋未分配", "audit_status": "✅审计完成", "quality_status": "✅已通过"},
        "ADM-002": {"assign_status": "📌已分配", "audit_status": "⏳待审计", "quality_status": "⏳待验收"},
        ...
    }
    """
    if not os.path.exists(checklist_path):
        return {}

    with open(checklist_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # 匹配表格行: | 序号 | URI-ID | 方法 | URI路径 | 模块 | 鉴权 | 分配状态 | 审计状态 | 质量验收 |
    # 使用更宽松的正则（9列）
    pattern = r'\|\s*\d+\s*\|\s*([A-Z]{3,4}-\d{3})\s*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|\s*(\S.*?)\s*\|\s*(\S.*?)\s*\|\s*(\S.*?)\s*\|'

    result = {}
    for match in re.finditer(pattern, content):
        uri_id = match.group(1)
        assign_status = match.group(2).strip()
        audit_status = match.group(3).strip()
        quality_status = match.group(4).strip()
        result[uri_id] = {
            "assign_status": assign_status,
            "audit_status": audit_status,
            "quality_status": quality_status,
        }

    return result


def get_uri_ids_from_checklist(checklist_path: str) -> list:
    """从 checklist 中提取所有 URI ID"""
    statuses = parse_checklist(checklist_path)
    return list(statuses.keys())


# ============================================================
# 审计文件质量检查
# ============================================================

def _find_section(content, section_name):
    """在内容中查找章节（支持别名），返回章节起始位置"""
    aliases = SECTION_ALIASES.get(section_name, [section_name])
    for alias in aliases:
        if alias in content:
            return content.index(alias)
    return -1


def _get_section_content(content, start_section, end_section, default_len=500):
    """提取两个章节之间的内容"""
    start_idx = _find_section(content, start_section)
    if start_idx == -1:
        return ""
    after_start = content[start_idx:]
    end_idx = _find_section(after_start, end_section)
    if end_idx == -1:
        return after_start[:default_len]
    return after_start[:end_idx]


def check_audit_file(audit_file_path: str, relaxed: bool = False) -> dict:
    """
    检查单个审计文件的质量

    Args:
        audit_file_path: 审计文件路径
        relaxed: 宽松模式（用于终态豁免 URI: ⚠️存疑待验证/❌无法审计）。
                 只要求文件存在且内容非空（≥50字节），不做章节/字段结构校验。

    返回:
    {
        "passed": True/False,
        "errors": [...],
        "warnings": [...],
        "vuln_count": 0,
        "call_depth": 0,
        "has_poc": False,
    }
    """
    result = {
        "passed": True,
        "errors": [],
        "warnings": [],
        "vuln_count": 0,
        "call_depth": 0,
        "has_poc": False,
    }

    if not os.path.exists(audit_file_path):
        result["passed"] = False
        result["errors"].append("审计文件不存在")
        return result

    try:
        with open(audit_file_path, 'r', encoding='utf-8') as f:
            content = f.read()
    except Exception as e:
        result["passed"] = False
        result["errors"].append(f"无法读取文件: {e}")
        return result

    # 宽松模式（终态豁免）: 仅要求非空内容
    if relaxed:
        if len(content) < MIN_WAIVED_FILE_SIZE:
            result["passed"] = False
            result["errors"].append(
                f"终态豁免文件内容过短 ({len(content)} 字节，要求 >= {MIN_WAIVED_FILE_SIZE})，"
                f"应包含存疑/无法审计的原因说明"
            )
        return result

    # 检查文件大小（至少 200 字节）
    if len(content) < 200:
        result["passed"] = False
        result["errors"].append(f"文件内容过短 ({len(content)} 字节)")

    # 检查必要章节（支持别名）
    for section in REQUIRED_SECTIONS:
        aliases = SECTION_ALIASES.get(section, [section])
        found = any(alias in content for alias in aliases)
        if not found:
            result["passed"] = False
            result["errors"].append(f"缺少必要章节: {section}（或别名: {', '.join(aliases)}）")

    # 检查调用链深度
    # 统计 [L1] [L2] [SINK] 等标记
    sink_matches = re.findall(r'\[SINK\]', content)
    l1_matches = re.findall(r'\[L1\]', content)
    l2_matches = re.findall(r'\[L2\]', content)
    l3_matches = re.findall(r'\[L3\]', content)

    call_depth = len(l1_matches) + len(l2_matches) + len(l3_matches) + 1  # +1 for entry
    result["call_depth"] = call_depth

    if len(sink_matches) == 0 and _find_section(content, "审计结论") >= 0:
        # 如果没有 SINK 且审计结论为"安全"，这是正常的
        if _find_section(content, "发现漏洞") >= 0:
            vuln_section = _get_section_content(content, "发现漏洞", "安全控制评估")
            if "无发现" not in vuln_section[:200]:
                result["warnings"].append("未找到 [SINK] 标记但有漏洞发现，请检查调用链完整性")
    elif len(sink_matches) == 0 and "安全" in content:
        # 安全接口无 SINK 是正常的
        pass
    elif call_depth < MIN_CALL_DEPTH:
        result["warnings"].append(f"调用链深度不足 ({call_depth} 层，建议 >= {MIN_CALL_DEPTH})")

    # 检查漏洞发现部分
    vuln_headers = re.findall(r'###\s+漏洞\s*\d+', content)
    result["vuln_count"] = len(vuln_headers)

    # 检查是否有 PoC（代码块）
    poc_blocks = re.findall(r'```\s*\n(POST|GET|PUT|DELETE|PATCH)\s+', content)
    if poc_blocks:
        result["has_poc"] = True

    # ============================================================
    # 报告驱动数据完整性检查（v2.0）
    # ============================================================
    # 以下检查确保审计文件能产出合格报告，缺失项直接打回

    # 检查每个漏洞是否都有修复建议和调用链
    if result["vuln_count"] > 0:
        vuln_blocks = re.findall(r'###\s+漏洞\s*\d+.*?\n(.*?)(?=\n###\s+漏洞|\n##\s|\Z)', content, re.DOTALL)
        vulns_with_fix = 0
        vulns_with_cc = 0
        vulns_with_poc = 0
        for vb in vuln_blocks:
            # 修复建议
            m = re.search(r'(?:-\s*\*\*)?修复建议(?:\*\*)?[：:]\s*(\S.*?)(?=\n\s*(?:-\s*\*\*)?(?:调用链|PoC|评分|位置|严重|漏洞类型|CVSS|影响|触发)(?:\*\*)?[：:]|\n###|\Z)', vb, re.DOTALL)
            if m and len(m.group(1).strip()) >= MIN_FIX_LENGTH:
                vulns_with_fix += 1
            # 调用链
            if re.search(r'(?:-\s*\*\*)?调用链(?:\*\*)?[：:]', vb):
                vulns_with_cc += 1
            # PoC
            if re.search(r'(?:-\s*\*\*)?(?:PoC|poc)(?:\*\*)?[：:]', vb):
                vulns_with_poc += 1
        if vulns_with_fix < result["vuln_count"]:
            result["passed"] = False
            result["errors"].append(
                f"修复建议不完整: {vulns_with_fix}/{result['vuln_count']} 个漏洞有修复建议 "
                f"(要求每个漏洞都包含 >= {MIN_FIX_LENGTH} 字符的修复建议)"
            )
        if vulns_with_cc < result["vuln_count"]:
            result["passed"] = False
            result["errors"].append(
                f"调用链不完整: {vulns_with_cc}/{result['vuln_count']} 个漏洞有调用链 "
                f"(要求每个漏洞都包含独立的 `- **调用链**: ` 代码块)"
            )
        if vulns_with_poc < result["vuln_count"]:
            result["passed"] = False
            result["errors"].append(
                f"PoC 不完整: {vulns_with_poc}/{result['vuln_count']} 个漏洞有 PoC "
                f"(要求每个漏洞都包含 `- **PoC**: ` 代码块，含完整 HTTP 请求报文)"
            )

    # 检查调用链是否包含 file:line 标记
    call_chain_lines = re.findall(r'→\s*(\S+\.(?:php|py|java|go|js|ts|rb|cs|rs):\d+)', content)
    if not call_chain_lines and "[SINK]" in content:
        result["warnings"].append("调用链中未找到 file:line 标记")

    # 检查参数表
    if _find_section(content, "参数分析") >= 0:
        param_section = _get_section_content(content, "参数分析", "调用链")
        param_rows = re.findall(r'\|\s*(\w+)\s*\|', param_section)
        if len(param_rows) == 0:
            result["warnings"].append("参数分析表为空或格式不正确")

    return result


# ============================================================
# 全量 Gate 校验
# ============================================================

def run_full_gate(audit_dir: str, json_output: bool = False, update_checklist: bool = False) -> dict:
    """
    全量 Gate 校验：检查所有 URI 是否完成审计 + 质量验收

    v1.1: ⚠️存疑待验证 / ❌无法审计 视为终态豁免（waived），不再计入 pending。
    Gate 通过条件: 所有 URI 为 (✅审计完成+✅已通过) 或 终态豁免状态。

    返回:
    {
        "passed": True/False,
        "total_uris": N,
        "completed_uris": [...]  # 审计完成 + 质量验收通过的 URI
        "waived_uris": [...]     # 终态豁免(存疑/无法审计)的 URI，需人工复核
        "pending_uris": [...]    # 审计状态未完成的 URI
        "failed_uris": [...]     # 质量验收未通过的 URI
        "errors": [...],
        "warnings": [...],
    }
    """
    checklist_path = os.path.join(audit_dir, "audit_checklist.md")
    audit_dir_path = os.path.join(audit_dir, "per_uri_audit")

    report = {
        "passed": True,
        "total_uris": 0,
        "completed_uris": [],
        "waived_uris": [],
        "pending_uris": [],
        "failed_uris": [],
        "errors": [],
        "warnings": [],
    }

    if not os.path.exists(checklist_path):
        report["passed"] = False
        report["errors"].append("audit_checklist.md 不存在")
        return report

    statuses = parse_checklist(checklist_path)
    report["total_uris"] = len(statuses)

    if len(statuses) == 0:
        report["passed"] = False
        report["errors"].append("checklist 中无 URI 条目")
        return report

    # 检查每个 URI 的状态（v1.1: 终态豁免不再阻塞 Gate）
    for uri_id, state in statuses.items():
        a_status = state["audit_status"]
        q_status = state["quality_status"]
        if a_status in WAIVED_AUDIT_STATES:
            report["waived_uris"].append(uri_id)
        elif a_status == "✅审计完成" and q_status == "✅已通过":
            report["completed_uris"].append(uri_id)
        elif a_status != "✅审计完成":
            report["pending_uris"].append(uri_id)
        else:  # 审计完成但验收未通过（待验收/已打回）
            report["failed_uris"].append(uri_id)

    if report["pending_uris"]:
        report["passed"] = False
        report["errors"].append(f"还有 {len(report['pending_uris'])} 个 URI 未完成审计: {', '.join(report['pending_uris'][:10])}")

    if report["failed_uris"]:
        report["passed"] = False
        report["errors"].append(f"还有 {len(report['failed_uris'])} 个 URI 未通过质量验收: {', '.join(report['failed_uris'][:10])}")

    # 检查审计文件是否存在（含豁免 URI）
    for uri_id in report["completed_uris"] + report["waived_uris"]:
        audit_file = os.path.join(audit_dir_path, f"{uri_id}_audit.md")
        if not os.path.exists(audit_file):
            report["warnings"].append(f"{uri_id}: checklist 标记为完成但审计文件不存在")

    if report["passed"]:
        print(f"[PASS] 全量 Gate 通过: {len(report['completed_uris'])}/{report['total_uris']} 个 URI 已完成审计+质量验收")
        if report["waived_uris"]:
            print(f"[INFO] {len(report['waived_uris'])} 个 URI 为终态豁免(存疑/无法审计)，不阻塞 Gate，需人工复核:")
            print(f"   {', '.join(report['waived_uris'][:20])}{' ...' if len(report['waived_uris']) > 20 else ''}")
    else:
        print(f"[FAIL] 全量 Gate 未通过: {len(report['completed_uris'])}/{report['total_uris']} 已完成, "
              f"{len(report['pending_uris'])} 待审计, {len(report['failed_uris'])} 待验收, "
              f"{len(report['waived_uris'])} 终态豁免")

    return report


# ============================================================
# 增量质量校验
# ============================================================

def run_incremental_check(audit_dir: str, uri_ids: list, json_output: bool = False, update_checklist: bool = False) -> dict:
    """
    增量质量校验：检查指定 URI 的审计文件质量

    v1.1: URI 的审计状态为终态豁免(⚠️存疑待验证/❌无法审计)时，
    使用宽松校验（仅文件存在+非空），避免豁免文件因缺 6 章节被打回死循环。

    返回:
    {
        "passed": True/False,
        "passed_uris": [...],
        "failed_uris": [...],
        "details": {
            "ADM-001": {"passed": True, "errors": [], "warnings": [], ...},
            ...
        }
    }
    """
    audit_dir_path = os.path.join(audit_dir, "per_uri_audit")
    checklist_path = os.path.join(audit_dir, "audit_checklist.md")

    # 读取 checklist 状态，确定每个 URI 是否为终态豁免
    statuses = parse_checklist(checklist_path)

    report = {
        "passed": True,
        "passed_uris": [],
        "failed_uris": [],
        "details": {},
    }

    for uri_id in uri_ids:
        audit_file = os.path.join(audit_dir_path, f"{uri_id}_audit.md")
        is_waived = statuses.get(uri_id, {}).get("audit_status", "") in WAIVED_AUDIT_STATES
        check_result = check_audit_file(audit_file, relaxed=is_waived)
        if is_waived:
            check_result["relaxed"] = True
        report["details"][uri_id] = check_result

        if check_result["passed"]:
            report["passed_uris"].append(uri_id)
        else:
            report["failed_uris"].append(uri_id)
            report["passed"] = False

    # 自动更新 checklist
    if update_checklist:
        for uri_id in report["passed_uris"]:
            _update_checklist_quality(checklist_path, uri_id, "已通过")
        for uri_id in report["failed_uris"]:
            # 终态豁免文件不删除、不打回（避免豁免→打回→重审→再豁免死循环）
            if statuses.get(uri_id, {}).get("audit_status", "") in WAIVED_AUDIT_STATES:
                print(f"  [WAIVE] {uri_id}: 终态豁免文件未通过宽松校验，保留并提示人工处理（不打回）")
                continue
            _update_checklist_quality(checklist_path, uri_id, "已打回")
            # BUGFIX v1.1: 验收失败时仅更新质量状态为"已打回"，保留审计状态为"审计完成"
            # 重置审计状态会导致 agent 成果物从 tracker 统计中消失，agent 永远无法被判为完成
            # 打回后由新 auditor 重新覆盖即可
            _update_checklist_assign(checklist_path, uri_id, "未分配")
            # 标记不合格的审计文件（重命名保留，不删除）
            _delete_audit_file(audit_dir_path, uri_id)

    if report["passed"]:
        print(f"[PASS] 增量校验通过: {len(report['passed_uris'])}/{len(uri_ids)} 个 URI 质量合格")
    else:
        print(f"[FAIL] 增量校验未通过: {len(report['passed_uris'])}/{len(uri_ids)} 通过, {len(report['failed_uris'])} 失败")

    return report


def _atomic_write(path: str, text: str):
    """原子写文件: 先写 .tmp 再 os.replace，避免与 auditor 并发写时产生半截文件"""
    tmp = path + ".tmp"
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(tmp, path)


def _update_checklist_quality(checklist_path: str, uri_id: str, status: str):
    """更新 checklist 中的质量验收状态"""
    if not os.path.exists(checklist_path):
        return

    quality_map = {
        "已通过": "✅已通过",
        "已打回": "❌已打回",
    }
    if status not in quality_map:
        return

    display = quality_map[status]
    with open(checklist_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # 匹配: | 序号 | URI-ID | ... | 分配状态 | 审计状态 | 质量验收 |
    pattern = rf'^(\|\s*\d+\s*\|\s*{re.escape(uri_id)}\s*\|.*?\|.*?\|.*?\|.*?\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|.*)$'

    lines = content.split('\n')
    for i, line in enumerate(lines):
        match = re.match(pattern, line, re.MULTILINE)
        if match:
            lines[i] = f"{match.group(1)}{match.group(2)}{match.group(3)}{match.group(4)}{match.group(5)}{display}{match.group(7)}"
            break

    _atomic_write(checklist_path, '\n'.join(lines))


def _update_checklist_audit(checklist_path: str, uri_id: str, status: str):
    """更新 checklist 中的审计状态"""
    if not os.path.exists(checklist_path):
        return

    audit_map = {
        "待审计": "⏳待审计",
    }
    if status not in audit_map:
        return

    display = audit_map[status]
    with open(checklist_path, 'r', encoding='utf-8') as f:
        content = f.read()

    pattern = rf'^(\|\s*\d+\s*\|\s*{re.escape(uri_id)}\s*\|.*?\|.*?\|.*?\|.*?\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|.*)$'

    lines = content.split('\n')
    for i, line in enumerate(lines):
        match = re.match(pattern, line, re.MULTILINE)
        if match:
            lines[i] = f"{match.group(1)}{match.group(2)}{match.group(3)}{display}{match.group(5)}{match.group(6)}{match.group(7)}"
            break

    _atomic_write(checklist_path, '\n'.join(lines))


def _update_checklist_assign(checklist_path: str, uri_id: str, status: str):
    """更新 checklist 中的分配状态"""
    if not os.path.exists(checklist_path):
        return

    assign_map = {
        "未分配": "📋未分配",
    }
    if status not in assign_map:
        return

    display = assign_map[status]
    with open(checklist_path, 'r', encoding='utf-8') as f:
        content = f.read()

    pattern = rf'^(\|\s*\d+\s*\|\s*{re.escape(uri_id)}\s*\|.*?\|.*?\|.*?\|.*?\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|.*)$'

    lines = content.split('\n')
    for i, line in enumerate(lines):
        match = re.match(pattern, line, re.MULTILINE)
        if match:
            lines[i] = f"{match.group(1)}{display}{match.group(3)}{match.group(4)}{match.group(5)}{match.group(6)}{match.group(7)}"
            break

    _atomic_write(checklist_path, '\n'.join(lines))


def _delete_audit_file(audit_dir_path: str, uri_id: str):
    """标记不合格的审计文件为已打回（重命名保留，不删除）"""
    audit_file = os.path.join(audit_dir_path, f"{uri_id}_audit.md")
    if os.path.exists(audit_file):
        try:
            # 重命名为 _rejected 后缀，保留文件作为 agent 工作证据
            rejected_file = os.path.join(audit_dir_path, f"{uri_id}_audit_rejected.md")
            if os.path.exists(rejected_file):
                os.remove(rejected_file)  # 移除旧打回文件
            os.rename(audit_file, rejected_file)
            print(f"  [REJECT] {uri_id}_audit.md → _rejected.md (质量不通过，保留证据)")
        except Exception as e:
            print(f"  [WARN] 无法重命名 {uri_id}_audit.md: {e}")


# ============================================================
# 主入口
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="审计质量 Gate 校验 — Step 3 增量质量验收 + Step 3.5 全量 Gate (v1.0)"
    )
    parser.add_argument(
        "--audit-dir",
        required=True,
        help="审计输出目录（包含 audit_checklist.md 和 per_uri_audit/）"
    )
    parser.add_argument(
        "--incremental",
        action="store_true",
        help="增量校验模式：只校验指定 URI 的文件质量"
    )
    parser.add_argument(
        "--uri-ids",
        default=None,
        help="要校验的 URI ID 列表（逗号分隔），与 --incremental 配合使用"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="以 JSON 格式输出结果"
    )
    parser.add_argument(
        "--update-checklist",
        action="store_true",
        help="自动更新 checklist 中的质量验收状态"
    )

    args = parser.parse_args()

    if not os.path.isdir(args.audit_dir):
        print(f"[ERROR] 审计目录不存在: {args.audit_dir}")
        sys.exit(1)

    if args.incremental:
        # 增量模式
        if args.uri_ids:
            uri_ids = [uid.strip() for uid in args.uri_ids.split(",")]
        else:
            # 不指定时，检查所有审计状态为"审计完成"但质量验收为"待验收"的 URI
            checklist_path = os.path.join(args.audit_dir, "audit_checklist.md")
            statuses = parse_checklist(checklist_path)
            uri_ids = [
                uid for uid, state in statuses.items()
                if state["audit_status"] == "✅审计完成" and state["quality_status"] in ("⏳待验收", "❌已打回")
            ]
            if not uri_ids:
                print("[INFO] 没有待验收的 URI")
                sys.exit(0)

        report = run_incremental_check(args.audit_dir, uri_ids, args.json, args.update_checklist)

        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))

        if report["passed"]:
            sys.exit(0)
        elif len(report["passed_uris"]) > 0:
            sys.exit(2)  # 部分通过
        else:
            sys.exit(1)  # 全部失败
    else:
        # 全量模式
        report = run_full_gate(args.audit_dir, args.json, args.update_checklist)

        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))

        if report["passed"]:
            sys.exit(0)
        else:
            sys.exit(1)


if __name__ == "__main__":
    main()