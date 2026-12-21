#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
代码安全审计 Excel 漏洞清单生成器 (v5.0 — 基于当前数据流重写)

用法: python generate_vulnlist.py --input audit_data.json

数据结构:
  - vulnerabilities: [{id, severity, cvss, type, dimension, name, affected_uris,
                       uris, files, principle, description, call_chains, auth,
                       controllability, fix_summary, fix, poc}]
  - call_chains: [{"uri": "...", "steps": [[level, desc, loc, note], ...]}]
  - files: [[filename, lineno], ...]
  - fix: [["fix text", "code"], ...]
  - fix_summary: "1. xxx\n2. yyy"
"""

import argparse, json, os, re, sys
from datetime import datetime

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
except ImportError:
    # v5.1: 移除 os.system("pip install ...") —— 改为明确报错退出（同 generate_report.py）
    print("[ERROR] 缺少依赖 openpyxl，请先在当前 Python 环境安装: pip install openpyxl")
    sys.exit(1)

HEADERS = [
    "漏洞编号", "严重等级", "CVSS评分", "漏洞类型", "安全维度", "漏洞名称",
    "受影响URI", "漏洞文件", "漏洞原理", "调用链",
    "鉴权要求", "输入可控性", "修复建议", "状态"
]

SEV_FILLS = {
    "Critical": PatternFill(start_color='FFCCCC', end_color='FFCCCC', fill_type='solid'),
    "High":     PatternFill(start_color='FFE0CC', end_color='FFE0CC', fill_type='solid'),
    "Medium":   PatternFill(start_color='FFF2CC', end_color='FFF2CC', fill_type='solid'),
    "Low":      PatternFill(start_color='E8F5E9', end_color='E8F5E9', fill_type='solid'),
}

HEADER_FONT  = Font(name='微软雅黑', bold=True, color='FFFFFF', size=10)
HEADER_FILL  = PatternFill(start_color='2E4057', end_color='2E4057', fill_type='solid')
HEADER_ALIGN = Alignment(horizontal='center', vertical='center', wrap_text=True)
DATA_FONT    = Font(name='微软雅黑', size=9)
DATA_ALIGN   = Alignment(vertical='top', wrap_text=True)
THIN_BORDER  = Border(left=Side('thin'), right=Side('thin'), top=Side('thin'), bottom=Side('thin'))
COL_WIDTHS   = [16, 10, 8, 12, 8, 22, 30, 25, 45, 45, 10, 12, 45, 8]


def _call_chains_text(chains):
    """将多条调用链拼接为一个字符串"""
    if not chains: return "-"
    parts = []
    for i, c in enumerate(chains):
        uri = c.get("uri", "")
        parts.append(f"--- 接口 {i+1}: {uri} ---")
        steps = c.get("steps", [])
        if not steps:
            parts.append("  （无调用链详情）")
            continue
        for step in steps:
            if len(step) >= 4:
                parts.append(f"  [{step[0]}] {step[1]} → {step[2]}")
                if step[3]:
                    parts.append(f"    {step[3]}")
            elif len(step) >= 3:
                parts.append(f"  [{step[0]}] {step[1]} → {step[2]}")
            elif len(step) >= 2:
                parts.append(f"  [{step[0]}] {step[1]}")
    return "\n".join(parts)


def _fix_text(fix_items, fix_summary):
    """优先使用 fix_summary，否则从 fix 列表构建"""
    if fix_summary:
        return fix_summary
    if not fix_items:
        return "-"
    lines = []
    for i, item in enumerate(fix_items):
        desc = item[0] if isinstance(item, (list, tuple)) and len(item) >= 1 else str(item)
        if desc:
            lines.append(f"{i+1}. {desc}")
    return "\n".join(lines) if lines else "-"


def _affected_uris_text(affected_uris, uris, poc):
    """格式化受影响URI列表"""
    if affected_uris:
        return affected_uris
    if uris:
        return "\n".join(uris)
    return "-"


def _files_text(files):
    """合并文件路径+行号"""
    if not files: return "-"
    seen = set()
    lines = []
    for f, l in files:
        key = f"{f}:{l}" if l else f
        if key not in seen:
            seen.add(key)
            lines.append(key)
    return "\n".join(lines)


def generate_vulnlist(data):
    wb = Workbook()

    # ====== Sheet 1: 漏洞清单 ======
    ws = wb.active
    ws.title = "漏洞清单"

    vulns = data.get("vulnerabilities", [])
    rows = []
    for v in vulns:
        rows.append([
            v.get("id", ""),
            v.get("severity", ""),
            v.get("cvss", ""),
            v.get("type", ""),
            v.get("dimension", ""),
            v.get("name", ""),
            _affected_uris_text(v.get("affected_uris",""), v.get("uris",[]), v.get("poc",{})),
            _files_text(v.get("files", [])),
            v.get("principle", "") or v.get("description", ""),
            _call_chains_text(v.get("call_chains", [])),
            v.get("auth", ""),
            v.get("controllability", "") or v.get("input_control", ""),
            _fix_text(v.get("fix", []), v.get("fix_summary", "")),
            "未修复"
        ])

    # Header
    for ci, h in enumerate(HEADERS, 1):
        c = ws.cell(row=1, column=ci, value=h)
        c.font = HEADER_FONT; c.fill = HEADER_FILL; c.alignment = HEADER_ALIGN; c.border = THIN_BORDER

    # Data
    for ri, row in enumerate(rows, 2):
        for ci, val in enumerate(row, 1):
            c = ws.cell(row=ri, column=ci, value=val)
            c.font = DATA_FONT; c.alignment = DATA_ALIGN; c.border = THIN_BORDER
            if ci == 2:  # 严重等级列着色
                fill = SEV_FILLS.get(val)
                if fill:
                    c.fill = fill

    # Column widths
    for i, w in enumerate(COL_WIDTHS, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = 'A2'
    ws.auto_filter.ref = f"A1:{get_column_letter(len(HEADERS))}{len(rows)+1}"

    # ====== Sheet 2: 统计看板 ======
    ws2 = wb.create_sheet("统计看板")
    sev_order = ["Critical", "High", "Medium", "Low"]
    sev_counts = {s: sum(1 for r in rows if r[1] == s) for s in sev_order}

    ws2.cell(row=1, column=1, value="按严重度分布").font = Font(bold=True, size=11)
    ws2.cell(row=2, column=1, value="严重等级").font = Font(bold=True)
    ws2.cell(row=2, column=2, value="数量").font = Font(bold=True)
    for i, s in enumerate(sev_order):
        ws2.cell(row=3+i, column=1, value=s)
        ws2.cell(row=3+i, column=2, value=sev_counts[s])

    type_counts = {}
    for r in rows:
        t = r[3]; type_counts[t] = type_counts.get(t, 0) + 1
    ws2.cell(row=9, column=1, value="按类型分布").font = Font(bold=True, size=11)
    ws2.cell(row=10, column=1, value="漏洞类型").font = Font(bold=True)
    ws2.cell(row=10, column=2, value="数量").font = Font(bold=True)
    for i, (t, c) in enumerate(sorted(type_counts.items(), key=lambda x: -x[1])):
        ws2.cell(row=11+i, column=1, value=t); ws2.cell(row=11+i, column=2, value=c)

    dim_counts = {}
    for r in rows:
        d = r[4]; dim_counts[d] = dim_counts.get(d, 0) + 1
    ws2.cell(row=9, column=4, value="按维度分布").font = Font(bold=True, size=11)
    ws2.cell(row=10, column=4, value="安全维度").font = Font(bold=True)
    ws2.cell(row=10, column=5, value="数量").font = Font(bold=True)
    for i, (d, c) in enumerate(sorted(dim_counts.items())):
        ws2.cell(row=11+i, column=4, value=d); ws2.cell(row=11+i, column=5, value=c)

    ws2.column_dimensions['A'].width = 14; ws2.column_dimensions['B'].width = 10
    ws2.column_dimensions['D'].width = 14; ws2.column_dimensions['E'].width = 10

    proj = data.get("project", {})
    proj_name = proj.get("name", "report")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = data.get("output", {}).get("excel_report",
        f'{proj_name}_漏洞清单_{timestamp}.xlsx')
    # 如果约定的路径已存在，替换时间戳
    if out and not re.search(r'_\d{8}_\d{6}', out):
        d = os.path.dirname(out) or "."
        base = os.path.splitext(os.path.basename(out))[0]
        base = re.sub(r'_\d{8}_\d{4,6}$', '', base)
        out = os.path.join(d, f"{base}_{timestamp}.xlsx")
    wb.save(out)
    print(f"[+] Excel 漏洞清单已生成: {os.path.abspath(out)}")
    return os.path.abspath(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="代码安全审计 Excel 漏洞清单生成器 v5.0")
    parser.add_argument("--input", "-i", required=True, help="审计数据JSON文件路径")
    args = parser.parse_args()
    with open(args.input, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    generate_vulnlist(data)