#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
代码安全审计 Word 报告生成器 (v5.0 — 基于当前数据流重写)

用法: python generate_report.py --input audit_data.json

数据结构说明:
  - audited_uris: [uri_id, method, request_uri, file_line, auth, vuln_ids_str, vuln_ids, conclusion]
  - vulnerabilities: [{id, name, severity, type, cvss, dimension, principle, description,
                       uris, affected_uris, auth, call_chains, controls, poc, poc_summary,
                       fix, fix_summary, files, reference, controllability, input_control, trigger}]
  - call_chains: [{"uri": "...", "steps": [[level, desc, loc, note], ...], "poc": None}]
  - controls: [[item, status, note], ...]
  - fix: [["fix text", "code"], ...]
  - files: [[filename, line], ...]
"""

import argparse, json, os, re, sys
from datetime import datetime

try:
    from docx import Document
    from docx.shared import Inches, Pt, Cm, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml.ns import qn
except ImportError:
    # v5.1: 移除 os.system("pip install ...") —— 运行时静默装包会污染全局环境，
    # 离线/无权限时还会产生难以排查的级联失败。改为明确报错退出。
    print("[ERROR] 缺少依赖 python-docx，请先在当前 Python 环境安装: pip install python-docx")
    sys.exit(1)

SEVERITY_COLORS = {
    "Critical": RGBColor(200, 0, 0), "High": RGBColor(220, 80, 0),
    "Medium": RGBColor(180, 130, 0), "Low": RGBColor(0, 100, 0),
}
HEADING_SIZES = {1: Pt(16), 2: Pt(14), 3: Pt(12), 4: Pt(10.5), 5: Pt(10.5)}
SEV_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
SEV_DISPLAY = {"Critical": "严重", "High": "高危", "Medium": "中危", "Low": "低危"}
SEV_FILL = {"Critical": "FFCCCC", "High": "FFE0CC", "Medium": "FFF2CC", "Low": "E8F5E9",
            # v5.1: 接口风险等级表使用中文等级
            "严重": "FFCCCC", "高": "FFE0CC", "中": "FFF2CC", "低": "E8F5E9", "安全": "E8F5E9"}

# v6.0: 正文宋体五号（10.5pt），宽表格用小五（9pt）
BODY_FONT = "宋体"
BODY_SIZE = Pt(10.5)     # 五号
TABLE_SIZE = Pt(9)       # 小五（宽列表格）
MONO_FONT = "Courier New"


def set_heading_style(heading, level):
    sz = HEADING_SIZES.get(level, Pt(12))
    for run in heading.runs:
        run.font.color.rgb = RGBColor(0, 0, 0)
        run.font.size = sz
        run.font.name = BODY_FONT
        run.element.rPr.rFonts.set(qn('w:eastAsia'), BODY_FONT)


def add_styled_heading(doc, text, level):
    h = doc.add_heading(text, level=level)
    set_heading_style(h, level)
    return h


def set_cell_shading(cell, color):
    s = cell._element.get_or_add_tcPr()
    s.append(s.makeelement(qn('w:shd'), {qn('w:fill'): color, qn('w:val'): 'clear'}))


def add_hcell(cell, text):
    p = cell.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(str(text))
    r.bold = True; r.font.size = TABLE_SIZE; r.font.name = BODY_FONT
    r.element.rPr.rFonts.set(qn('w:eastAsia'), BODY_FONT)
    set_cell_shading(cell, "2E4057")
    r.font.color.rgb = RGBColor(255, 255, 255)


def add_dcell(cell, text, fs=None, bold=False, color=None, align=None):
    if fs is None:
        fs = TABLE_SIZE
    p = cell.paragraphs[0]
    if align: p.alignment = align
    r = p.add_run(str(text))
    r.font.size = fs; r.bold = bold; r.font.name = BODY_FONT
    r.element.rPr.rFonts.set(qn('w:eastAsia'), BODY_FONT)
    if color: r.font.color.rgb = color


def add_table(doc, headers, rows, widths=None, sev_col=None):
    """
    v5.1: 严重等级底色列通过 sev_col 显式指定（原实现硬编码 ci==1，
    但多数表格第 2 列并非严重等级，导致着色永不生效）。
    sev_col: 严重等级所在列的 0-based 索引；None 表示不着色。
    """
    tbl = doc.add_table(rows=1 + len(rows), cols=len(headers))
    tbl.style = 'Table Grid'; tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers): add_hcell(tbl.rows[0].cells[i], h)
    for ri, row in enumerate(rows):
        for ci, val in enumerate(row):
            add_dcell(tbl.rows[ri + 1].cells[ci], val)
            # 严重等级着色
            if sev_col is not None and ci == sev_col and val in SEV_FILL:
                set_cell_shading(tbl.rows[ri + 1].cells[ci], SEV_FILL[val])
    if widths:
        for i, w in enumerate(widths):
            for row in tbl.rows:
                row.cells[i].width = Cm(w)
    return tbl


def add_kv_table(doc, pairs, lw=4, rw=12):
    """2列表格（左键右值）。v6.0: 键列底色+宋体五号，支持多段落值文本。"""
    tbl = doc.add_table(rows=len(pairs), cols=2)
    tbl.style = 'Table Grid'; tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, (k, v) in enumerate(pairs):
        set_cell_shading(tbl.rows[i].cells[0], "EEEEEE")
        add_dcell(tbl.rows[i].cells[0], k, fs=BODY_SIZE, bold=True)
        # 值支持多行文本：按 \n 拆分为多段（首段用 cell 自带段落）
        val_lines = str(v).split("\n") if v is not None else [""]
        cell = tbl.rows[i].cells[1]
        for li, ln in enumerate(val_lines):
            p = cell.paragraphs[0] if li == 0 else cell.add_paragraph()
            r = p.add_run(ln)
            r.font.size = BODY_SIZE; r.font.name = BODY_FONT
            r.element.rPr.rFonts.set(qn('w:eastAsia'), BODY_FONT)
    if len(tbl.columns) >= 2:
        tbl.columns[0].width = Cm(lw); tbl.columns[1].width = Cm(rw)
    return tbl


def add_call_chain_raw(doc, raw_text):
    """直接渲染原始调用链文本（保持 audit.md 中的缩进格式）"""
    if not raw_text: return
    add_styled_heading(doc, "完整调用链（从入口到 Sink）", 5)
    for line in raw_text.split("\n"):
        if not line.strip(): continue
        # 用等宽字体渲染，保留原始缩进
        p = doc.add_paragraph()
        r = p.add_run(line)
        r.font.name = MONO_FONT; r.font.size = Pt(8)
        # SINK 行红色标注
        if '[SINK]' in line or 'SINK' in line:
            r.font.color.rgb = RGBColor(180, 0, 0)
    # 图例
    p2 = doc.add_paragraph()
    r2 = p2.add_run("[入口]=HTTP入口  [L1/L2]=调用层级  [SINK]=危险函数/最终落入点  [分支]=条件分支")
    r2.font.size = Pt(7); r2.font.color.rgb = RGBColor(150, 150, 150)


def add_poc_section(doc, poc):
    """渲染 PoC。直接使用 raw 字段（与 audit.md 一致），回退到结构化 dict"""
    if not poc: return
    raw = poc.get("raw", "") if isinstance(poc, dict) else ""
    if raw:
        p = doc.add_paragraph()
        for line in raw.split("\n"):
            r = p.add_run(line + '\n')
            r.font.name = MONO_FONT; r.font.size = Pt(9)
        return
    if isinstance(poc, str):
        p = doc.add_paragraph()
        r = p.add_run(poc)
        r.font.name = MONO_FONT; r.font.size = Pt(9)
        return
    if not poc.get("method"): return
    lines = [f"{poc.get('method','GET')} {poc.get('uri','/')} HTTP/1.1",
             f"Host: {poc.get('host','target.com')}"]
    if poc.get("headers"):
        for h in poc["headers"].split("\n"):
            if h.strip(): lines.append(h)
    lines.append("")
    if poc.get("body"):
        lines.append(poc["body"])
    p = doc.add_paragraph()
    for l in lines:
        r = p.add_run(l + '\n')
        r.font.name = MONO_FONT; r.font.size = Pt(9)


# ============================================================
# v6.0: PoC 自动构造（可直接复用的 HTTP 报文）
# ============================================================

def _sample_value(param_name):
    """按参数名启发式生成样例值（构造可复现的 PoC 报文）"""
    n = (param_name or "").lower()
    if not n:
        return "test"
    # url/redirect 类优先于 path/file 类（"redirect" 含 "dir" 子串，顺序不能颠倒）
    if any(k in n for k in ("url", "link", "site", "host", "domain", "target", "redirect", "callback", "avatar", "img", "image", "pic", "photo")):
        return "http://evil.example.com/x"
    if any(k in n for k in ("path", "file", "dir", "template", "page_name")):
        return "../../../etc/passwd"
    if any(k in n for k in ("cmd", "command", "exec", "shell")):
        return "id"
    if any(k in n for k in ("sql", "query", "order", "sort", "column", "field")):
        return "1' or '1'='1"
    if any(k in n for k in ("keyword", "search", "kw", "content", "msg", "message", "text", "comment", "desc")):
        return "<script>alert(1)</script>"
    if any(k in n for k in ("token", "secret", "auth")):
        return "{{TOKEN}}"
    if any(k in n for k in ("password", "passwd", "pwd", "pass")):
        return "123456"
    if any(k in n for k in ("email", "mail")):
        return "test@example.com"
    if any(k in n for k in ("phone", "mobile", "tel")):
        return "13800000000"
    # id/数值类优先于 user/name 类（user_id=1 比 user_id=admin 更合理）
    if any(k in n for k in ("id", "num", "page", "size", "limit", "offset", "count", "type", "status", "level", "state", "code", "year", "amount", "price", "score", "rank")):
        return "1"
    if any(k in n for k in ("user", "name", "account", "author", "owner")):
        return "admin"
    return "test"


def _quote_for_qs(value):
    """对 query string 中的样例值做 URL 编码（保留 & = 等）"""
    import urllib.parse
    return urllib.parse.quote(str(value), safe="")


def synthesize_poc(method, uri, params, auth=""):
    """
    根据参数分析表自动构造可直接复用的 HTTP 请求报文 (v6.0)。

    - GET/DELETE: 参数编码进 query string
    - POST/PUT/PATCH: form-encoded body（参数含 JSON 特征时用 application/json）
    - 需登录接口附带 Cookie 占位符
    - Host 使用 {{TARGET_HOST}} 占位符，复查时替换为目标主机即可
    """
    method = (method or "GET").split("/")[0].strip().upper() or "GET"
    uri = uri or "/"
    params = [p for p in (params or []) if p.get("name")]

    if not uri.startswith("/"):
        uri = "/" + uri
    # 先替换 URI 中的路径参数占位（用全量参数）
    original_uri = uri
    for p in params:
        uri = uri.replace("{" + p["name"] + "}", _quote_for_qs(_sample_value(p["name"])))
    # 再过滤掉路径参数（已编入 URI，不再进 query/body）
    params = [p for p in params if ("{" + p["name"] + "}") not in original_uri]

    needs_auth = any(k in (auth or "") for k in ("登录", "管理员", "认证", "会话"))

    lines = []
    if method in ("GET", "DELETE", "HEAD"):
        if params:
            qs = "&".join(f"{p['name']}={_quote_for_qs(_sample_value(p['name']))}" for p in params)
            uri = uri + ("&" if "?" in uri else "?") + qs
        lines.append(f"{method} {uri} HTTP/1.1")
        lines.append("Host: {{TARGET_HOST}}")
        if needs_auth:
            lines.append("Cookie: {{SESSION_COOKIE}}")
    else:
        lines.append(f"{method} {uri} HTTP/1.1")
        lines.append("Host: {{TARGET_HOST}}")
        # JSON 特征：参数名/类型提示对象结构
        json_hint = any((p.get("type") or "").lower().startswith("json") or
                        (p.get("source") or "").lower().find("json") >= 0 for p in params)
        if json_hint:
            lines.append("Content-Type: application/json")
            if needs_auth:
                lines.append("Cookie: {{SESSION_COOKIE}}")
            lines.append("")
            import json as _json
            body_obj = {p["name"]: _sample_value(p["name"]) for p in params}
            lines.append(_json.dumps(body_obj, ensure_ascii=False))
        else:
            lines.append("Content-Type: application/x-www-form-urlencoded")
            if needs_auth:
                lines.append("Cookie: {{SESSION_COOKIE}}")
            lines.append("")
            if params:
                lines.append("&".join(f"{p['name']}={_quote_for_qs(_sample_value(p['name']))}" for p in params))
    return "\n".join(lines)


# ============================================================
# v6.0: 漏洞类型 → 潜在威胁兜底（与 generate_audit_data.py 保持一致）
# ============================================================

TYPE_THREATS = {
    "SQL注入": "攻击者可构造恶意 SQL 语句读取、篡改或删除数据库内容；若数据库账号权限过高，可进一步读写文件或执行系统命令，导致数据泄露或服务器被接管。",
    "命令注入": "攻击者可注入并执行任意操作系统命令，直接获取服务器控制权，造成数据窃取、横向渗透或服务破坏。",
    "SSRF": "攻击者可诱导服务器向内网任意地址发起请求，探测内网拓扑、访问内网服务，或借助云平台元数据接口窃取临时凭证。",
    "XSS": "攻击者可注入恶意脚本在受害者浏览器执行，窃取会话 Cookie、伪造用户操作或进行钓鱼欺诈。",
    "SSTI": "攻击者可注入模板表达式执行任意代码，导致服务器被完全控制。",
    "XXE": "攻击者可构造恶意 XML 实体读取服务器任意文件、发起内网请求，在特定环境下可远程执行代码。",
    "文件读取": "攻击者可通过路径穿越读取服务器任意文件（配置、源码、密钥），获取敏感信息后发起进一步攻击。",
    "文件上传": "攻击者可上传恶意脚本文件（WebShell）并触发执行，直接获取服务器控制权。",
    "文件写入": "攻击者可控制写入路径与内容，覆盖关键文件（如定时任务、启动脚本）实现任意代码执行或破坏。",
    "认证绕过": "攻击者可跳过认证直接访问受保护功能，以未授权身份执行敏感操作。",
    "认证缺陷": "认证机制存在弱点，攻击者可伪造、重放或爆破凭证，冒充合法用户访问系统。",
    "反序列化": "攻击者可构造恶意序列化数据触发任意代码执行，直接接管服务器。",
    "信息泄露": "敏感信息暴露降低了攻击者的信息收集成本，可被用于构造精准攻击（如已知账号爆破、密钥直接登录）。",
    "硬编码凭证": "凭证一旦随代码泄露（仓库泄露、源码暴露、离职人员），攻击者可直接利用其访问对应系统。",
    "安全配置": "不安全配置扩大了攻击面（调试信息暴露、跨域放行等），为其他攻击提供便利。",
    "越权": "攻击者可访问或操作不属于自己权限的数据，造成横向越权（篡改他人数据）或垂直越权（执行管理员功能）。",
    "业务逻辑": "业务规则存在缺陷，攻击者可绕过限制进行刷单、薅羊毛、批量注册等滥用行为，造成直接经济损失。",
    "开放重定向": "攻击者可利用受信任域名构造钓鱼跳转链接，提升钓鱼攻击成功率。",
    "CSRF": "攻击者可诱导已登录用户在不知情下执行敏感操作（改密、转账、下单）。",
}


def add_fix_section(doc, fix_items):
    add_styled_heading(doc, "修复建议", 3)
    if not fix_items: return
    for i, item in enumerate(fix_items):
        desc = item[0] if isinstance(item, (list, tuple)) and len(item) >= 1 else str(item)
        if not desc: continue
        code = item[1] if isinstance(item, (list, tuple)) and len(item) >= 2 else ""
        p = doc.add_paragraph()
        r = p.add_run(f"{i+1}. {desc}"); r.font.size = Pt(9)
        if code:
            r2 = p.add_run(f"\n  {code}"); r2.font.name = 'Courier New'; r2.font.size = Pt(8)
            r2.font.color.rgb = RGBColor(0, 0, 180)


def compute_uri_risk(vuln_ids_str, vuln_sev_map):
    if not vuln_ids_str or not str(vuln_ids_str).strip(): return "安全"
    ids = [vid.strip() for vid in str(vuln_ids_str).split(",") if vid.strip()]
    if not ids: return "安全"
    scores = [SEV_ORDER.get(vuln_sev_map.get(vid, ""), 0) for vid in ids]
    scores = [s for s in scores if s > 0]
    if not scores: return "安全"
    ms = max(scores)
    if sum(1 for s in scores if s == ms) >= 2 and ms < 4: ms += 1
    return {4: "严重", 3: "高", 2: "中", 1: "低", 0: "安全"}.get(ms, "安全")


def generate_report(data):
    doc = Document()
    # v6.0: 正文宋体五号
    st = doc.styles['Normal']; st.font.name = BODY_FONT; st.font.size = BODY_SIZE
    st.element.rPr.rFonts.set(qn('w:eastAsia'), BODY_FONT)

    proj = data.get("project", {})
    stats = data.get("stats", {})
    c_c, h_c, m_c, l_c = stats.get("critical",0), stats.get("high",0), stats.get("medium",0), stats.get("low",0)
    uris = data.get("audited_uris", [])
    vulns = data.get("vulnerabilities", [])
    vuln_sev_map = {v["id"]: v.get("severity","") for v in vulns}

    proj_name = proj.get("name", "未知项目")
    if not proj_name or proj_name == "未知项目":
        p = proj.get("path", "").rstrip("/\\")
        proj_name = os.path.basename(p)
        if "_audit_" in proj_name:
            proj_name = proj_name.split("_audit_")[0]

    # ---- 封面 ----
    for _ in range(6): doc.add_paragraph("")
    for txt, sz, clr in [("代码安全审计报告", 26, RGBColor(46,64,87)),
                          (f'审计目标: {proj_name}', 14, RGBColor(100,100,100)),
                          (f'审计日期: {proj.get("audit_date","")}', 11, RGBColor(100,100,100)),
                          ("审计工具: web-code-audit v6.0", 10, RGBColor(150,150,150))]:
        p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(txt); r.bold = (sz == 26); r.font.size = Pt(sz); r.font.color.rgb = clr
        r.font.name = BODY_FONT
        r.element.rPr.rFonts.set(qn('w:eastAsia'), BODY_FONT)
    doc.add_page_break()

    # ====== 1. 项目概览 ======
    add_styled_heading(doc, "1. 项目概览", 1)
    code_stats = proj.get("code_stats") or {}
    add_kv_table(doc, [
        ("项目名称", proj_name),
        ("目标路径", proj.get("source_path") or proj.get("path","")),
        ("审计时间", proj.get("audit_date","")),
        ("技术栈", proj.get("tech_stack","") or "未识别"),
        ("审计接口总数", str(proj.get("total_uris", 0))),
    ])

    # 1.1 源代码信息 (v6.0: 代码统计，对齐人工报告的"源代码信息表")
    add_styled_heading(doc, "1.1 源代码信息", 2)
    if code_stats.get("total_files"):
        add_kv_table(doc, [
            ("源代码名称", proj_name),
            ("开发语言", code_stats.get("primary_language", "") or "未识别"),
            ("源代码文件数", str(code_stats.get("total_files", 0))),
            ("源代码行数", str(code_stats.get("total_lines", 0))),
        ])
        by_lang = code_stats.get("by_language") or {}
        if len(by_lang) > 1:
            add_styled_heading(doc, "按语言分布", 3)
            lang_rows = [[lang, str(v.get("files", 0)), str(v.get("lines", 0))]
                         for lang, v in sorted(by_lang.items(), key=lambda x: -x[1].get("lines", 0))]
            add_table(doc, ["语言", "文件数", "代码行数"], lang_rows, [4, 3, 4])
    else:
        doc.add_paragraph("（未提供 --project 参数，无代码统计信息）")

    # ====== 2. 中间件信息 ======
    middlewares = data.get("middlewares", [])
    add_styled_heading(doc, "2. 中间件信息", 1)
    if middlewares:
        mw_rows = []
        for m in middlewares:
            while len(m) < 4: m.append("")
            mw_rows.append(m[:4])
        add_table(doc, ["中间件名称", "版本", "类型", "说明"],
                  mw_rows, [3, 2.5, 3, 7.5])
    else:
        doc.add_paragraph("（无中间件信息）")

    # ====== 3. 全局发现 ======
    auth_analysis = data.get("auth_analysis", {}) or {}
    exempt_paths = auth_analysis.get("exempt_paths", [])
    coverage_gaps = auth_analysis.get("coverage_gaps", [])
    hardcoded_secrets = data.get("hardcoded_secrets", [])
    config_issues = data.get("config_issues", {}) or {}
    dependency_risks = data.get("dependency_risks", [])
    other_findings = data.get("other_findings", [])
    has_global = bool(exempt_paths or coverage_gaps or hardcoded_secrets
                      or config_issues or dependency_risks or other_findings)

    if has_global:
        add_styled_heading(doc, "3. 全局发现", 1)
        doc.add_paragraph("以下发现源于 Step 2 全局配置审计，每个条目均标注了具体文件位置和整改建议，需优先修复。")

        # 动态编号：只对实际有内容的章节编号
        gf_counter = 0

        # 认证中间件缺陷
        if exempt_paths or coverage_gaps:
            gf_counter += 1
            add_styled_heading(doc, f"3.{gf_counter} 认证中间件缺陷", 2)
            if exempt_paths:
                add_styled_heading(doc, "豁免路径（无需认证即可访问）", 3)
                ep_rows = []
                for p in exempt_paths:
                    loc_match = re.search(r'([\w/.\\]+\.\w+)\s*:?\s*(\d+)', p)
                    ep_rows.append([loc_match.group(1) if loc_match else "-",
                                   loc_match.group(2) if loc_match else "-",
                                   p[:120]])
                if ep_rows:
                    add_table(doc, ["文件", "行号", "豁免说明"], ep_rows, [5, 2, 9])
                else:
                    for p in exempt_paths:
                        doc.add_paragraph(f"- {p}", style='List Bullet')
            if coverage_gaps:
                add_styled_heading(doc, "覆盖缺口", 3)
                cg_rows = []
                for g in coverage_gaps:
                    loc_match = re.search(r'([\w/.\\]+\.\w+)\s*:?\s*(\d+)', g)
                    cg_rows.append([loc_match.group(1) if loc_match else "-",
                                   loc_match.group(2) if loc_match else "-",
                                   g[:120]])
                if cg_rows:
                    add_table(doc, ["文件", "行号", "缺口说明"], cg_rows, [5, 2, 9])
                else:
                    for g in coverage_gaps:
                        doc.add_paragraph(f"- {g}", style='List Bullet')

        # 配置安全风险
        if config_issues:
            gf_counter += 1
            add_styled_heading(doc, f"3.{gf_counter} 配置安全风险", 2)
            for sec_name, rows in config_issues.items():
                if not rows: continue
                add_styled_heading(doc, sec_name, 3)
                ci_rows = []
                for r in rows:
                    while len(r) < 4: r.append("")
                    ci_rows.append(r[:4])
                add_table(doc, ["检查项", "当前值", "风险说明", "位置"],
                          ci_rows, [3, 3, 7, 3])

        # 硬编码凭据
        if hardcoded_secrets:
            gf_counter += 1
            add_styled_heading(doc, f"3.{gf_counter} 硬编码凭据", 2)
            hc_rows = []
            for s in hardcoded_secrets:
                while len(s) < 4: s.append("")
                hc_rows.append(s[:4])
            add_table(doc, ["类型", "值", "文件", "行号"], hc_rows, [3, 4, 6, 2], sev_col=None)
            doc.add_paragraph("修复建议: 将以上所有凭据移至环境变量或密钥管理服务(KMS)，代码中通过环境变量读取，禁止硬编码。")

        # 高危依赖
        if dependency_risks:
            gf_counter += 1
            add_styled_heading(doc, f"3.{gf_counter} 高危依赖", 2)
            dep_rows = []
            for d in dependency_risks:
                dep_rows.append([d.get("name",""), d.get("version",""),
                                d.get("cve",""), d.get("severity",""),
                                d.get("description","")[:100]])
            add_table(doc, ["依赖名", "版本", "CVE", "严重度", "风险说明"],
                      dep_rows, [3, 2.5, 3, 1.5, 6])

        # 其他安全发现
        if other_findings:
            gf_counter += 1
            add_styled_heading(doc, f"3.{gf_counter} 其他安全发现", 2)
            of_rows = []
            for o in other_findings:
                of_rows.append([o.get("item",""), o.get("description","")[:120],
                               o.get("location","")])
            add_table(doc, ["发现项", "说明", "位置"], of_rows, [4, 8, 4])

    # ====== 4. 漏洞汇总 ======
    add_styled_heading(doc, "4. 漏洞汇总", 1)
    total_v = c_c + h_c + m_c + l_c
    add_styled_heading(doc, "漏洞等级分类表", 2)
    add_table(doc, ["严重等级", "数量", "占比"], [
        ("Critical（严重）", str(c_c), f'{c_c*100//max(total_v,1)}%'),
        ("High（高危）", str(h_c), f'{h_c*100//max(total_v,1)}%'),
        ("Medium（中危）", str(m_c), f'{m_c*100//max(total_v,1)}%'),
        ("Low（低危）", str(l_c), f'{l_c*100//max(total_v,1)}%'),
        ("合计", str(total_v), "100%"),
    ], [5, 3, 4], sev_col=0)

    # 接口风险等级分类表
    risk_counts = {"严重": 0, "高": 0, "中": 0, "低": 0, "安全": 0}
    for u in uris:
        uid = u[0]; vids = u[6] if len(u) > 6 else ""
        rl = compute_uri_risk(vids, vuln_sev_map)
        if rl in risk_counts: risk_counts[rl] += 1
        else: risk_counts["安全"] += 1
    uris_count = len(uris)
    add_styled_heading(doc, "接口风险等级分类表", 2)
    add_table(doc, ["风险等级", "接口数量", "占比"], [
        ("严重", str(risk_counts["严重"]), f'{risk_counts["严重"]*100//max(uris_count,1)}%'),
        ("高", str(risk_counts["高"]), f'{risk_counts["高"]*100//max(uris_count,1)}%'),
        ("中", str(risk_counts["中"]), f'{risk_counts["中"]*100//max(uris_count,1)}%'),
        ("低", str(risk_counts["低"]), f'{risk_counts["低"]*100//max(uris_count,1)}%'),
        ("安全", str(risk_counts["安全"]), f'{risk_counts["安全"]*100//max(uris_count,1)}%'),
    ], [4, 4, 4], sev_col=0)

    # 漏洞涉及接口表
    if vulns:
        add_styled_heading(doc, "漏洞涉及接口表", 2)
        v_rows = []
        for vi, v in enumerate(vulns, 1):
            aff = v.get("affected_uris", "")
            # 格式化：每行 "URI-ID METHOD /path"
            parts_display = []
            for part in aff.split("\n"):
                part = part.strip()
                if not part: continue
                m = re.match(r'(\w+-\d+)\s+(\S+)\s+(/\S.*)', part)
                if m:
                    parts_display.append(f"{m.group(1)} {m.group(2)} {m.group(3)}")
                else:
                    parts_display.append(part)
            aff_display = "\n".join(parts_display) if parts_display else "（全局配置）"
            v_rows.append([str(vi), v["id"], v.get("name","")[:50], v["severity"],
                           v.get("type",""), aff_display])
        add_table(doc, ["序号", "漏洞编号", "漏洞名称", "严重等级", "漏洞类型", "涉及接口"],
                  v_rows, [0.7, 2.2, 3.5, 1.8, 2.5, 5.3], sev_col=3)

    # ====== 5. URI 接口审计结果 ======
    add_styled_heading(doc, "5. URI 接口审计结果", 1)
    if uris:
        uri_with_risk = []
        for u in uris:
            uid = u[0]; vids = u[6] if len(u) > 6 else ""
            rl = compute_uri_risk(vids, vuln_sev_map)
            sev_num = {"严重": 4, "高": 3, "中": 2, "低": 1, "安全": 0}.get(rl, 0)
            uri_with_risk.append((sev_num, uid, u, rl))
        uri_with_risk.sort(key=lambda x: (-x[0], x[1]))

        uri_rows = []
        for seq, (sev_num, uid, u, rl) in enumerate(uri_with_risk, 1):
            # u: [uri_id, method, request_uri, file_line, auth, vuln_ids_str, vuln_ids, conclusion]
            uri_rows.append([str(seq), uid, u[1], u[2], u[3], u[4], rl, u[6] if len(u)>6 else ""])
        add_table(doc, ["序号", "编号", "方法", "请求URI", "入口文件:行号", "鉴权", "风险等级", "发现漏洞"],
                  uri_rows, [0.8, 1.6, 1.1, 3.5, 4, 2.5, 1.2, 3.5])
    else:
        doc.add_paragraph("（无URI审计数据）")

    # ====== 6. 漏洞详情 ======
    add_styled_heading(doc, "6. 漏洞详情", 1)
    for vuln in vulns:
        sev = vuln.get("severity", "")
        vtype = vuln.get("type", "") or ""
        h = doc.add_heading("", level=2)
        run = h.add_run(f'{vuln.get("id","")}: {vuln.get("name", vtype)}')
        run.font.color.rgb = SEVERITY_COLORS.get(sev, RGBColor(0,0,0))
        set_heading_style(h, 2)

        chains = vuln.get("call_chains", [])

        # --- 入口文件（取第一条链的入口，用于漏洞名称与调用链标题）---
        first_entry = chains[0].get("entry_file", "") if chains else ""
        if not first_entry:
            files0 = vuln.get("files", [])
            first_entry = (f"{files0[0][0]}:{files0[0][1]}" if files0 and files0[0][1] else
                           (files0[0][0] if files0 else ""))

        # --- 漏洞名称（对齐人工报告格式: "类型 — 名称（入口文件）"）---
        vuln_title = vtype or "漏洞"
        if vuln.get("name"):
            vuln_title = f"{vuln_title} — {vuln['name']}"
        if first_entry:
            vuln_title = f"{vuln_title}（{first_entry}）"

        # --- 描述 / 潜在威胁 ---
        description = vuln.get("description", "") or vuln.get("principle", "") or "（详情请参考审计文件）"
        threat = vuln.get("threat", "") or TYPE_THREATS.get(vtype, "")
        if not threat:
            threat = "需结合业务场景评估具体威胁。"

        # --- 问题行数（完整调用链，对齐人工报告格式）---
        chain_cell_lines = []
        for ci, chain in enumerate(chains):
            entry_f = chain.get("entry_file", "")
            raw = chain.get("raw", "")
            if len(chains) > 1:
                chain_cell_lines.append(f"— 接口 {ci+1}: {chain.get('uri','')} —")
            if raw:
                if entry_f:
                    chain_cell_lines.append(f"完整调用链（入口文件：{entry_f}）")
                chain_cell_lines.append(raw)
            else:
                chain_cell_lines.append(
                    f"完整调用链（入口文件：{entry_f or '未知'}）\n（调用链数据缺失 — 请重新审计此接口）")
        if not chain_cell_lines:
            chain_cell_lines.append("（不涉及具体接口，为全局配置类漏洞）")
        chain_cell_text = "\n".join(chain_cell_lines)

        # --- 修改建议 ---
        fix_items = vuln.get("fix", [])
        if vuln.get("fix_summary"):
            fix_text = vuln["fix_summary"]
        elif fix_items:
            fix_text = "\n".join(f"{i+1}. {f[0]}" for i, f in enumerate(fix_items) if f and f[0])
        else:
            fix_text = "（无修复建议数据）"

        # --- 2 列详情表（对齐人工报告: 漏洞名称/漏洞等级/描述/潜在威胁/问题行数/修改建议）---
        sev_disp = SEV_DISPLAY.get(sev, sev)
        cvss_val = vuln.get("cvss", "")
        sev_line = f"{sev_disp} (CVSS {cvss_val})" if cvss_val else sev_disp
        aff_raw = vuln.get("affected_uris", "")
        if aff_raw:
            aff_parts = []
            for part in aff_raw.split("\n"):
                part = part.strip()
                if not part: continue
                m = re.match(r'(\w+-\d+)\s+(\S+)\s+(/\S.*)', part)
                if m: aff_parts.append(f"{m.group(1)} {m.group(2)} {m.group(3)}")
                else: aff_parts.append(part)
            aff_display = "\n".join(aff_parts)
        else:
            aff_display = "（不涉及具体接口，为全局配置类漏洞）"

        add_kv_table(doc, [
            ("漏洞名称", vuln_title),
            ("漏洞编号", vuln.get("id", "")),
            ("漏洞等级", sev_line),
            ("受影响URI", aff_display),
            ("鉴权要求", vuln.get("auth", "") or "-"),
            ("描    述", description),
            ("潜在威胁", threat),
            ("问题行数", chain_cell_text),
            ("修改建议", fix_text),
        ], lw=2.8, rw=13.2)

        # --- PoC 验证请求（v6.0: auditor 原始报文优先，缺失时自动构造可复用报文）---
        pocs = vuln.get("pocs", [])
        if not pocs and vuln.get("poc"):
            pocs = [vuln["poc"]]
        if pocs:
            add_styled_heading(doc, "PoC 验证请求", 3)
            for pi, poc in enumerate(pocs):
                if len(pocs) > 1:
                    add_styled_heading(doc, f"PoC {pi+1}", 5)
                add_poc_section(doc, poc)
        else:
            # 自动构造：基于参数分析表生成可直接复用的报文
            synth = synthesize_poc(vuln.get("poc_method"), vuln.get("poc_uri"),
                                   vuln.get("poc_params"), vuln.get("auth", ""))
            if synth and vuln.get("poc_uri"):
                add_styled_heading(doc, "PoC 验证请求（自动构造，样例值请按实际业务调整）", 3)
                p = doc.add_paragraph()
                for line in synth.split("\n"):
                    r = p.add_run(line + '\n')
                    r.font.name = MONO_FONT; r.font.size = Pt(9)

        # 安全控制评估
        controls = vuln.get("controls", [])
        if controls and len(controls) > 0:
            add_styled_heading(doc, "安全控制评估", 3)
            ctrl_rows = []
            for c in controls:
                if len(c) >= 3:
                    ctrl_rows.append([c[0], c[1], c[2]])
                elif len(c) >= 2:
                    ctrl_rows.append([c[0], c[1], ""])
            if ctrl_rows:
                add_table(doc, ["控制项", "状态", "说明"], ctrl_rows, [3, 2.5, 10.5])

        doc.add_page_break()

    # ====== 7. 安全加固建议 ======
    add_styled_heading(doc, "7. 安全加固建议", 1)
    recs = data.get("recommendations", [])
    if recs:
        vid_to_name = {v["id"]: v.get("name","") for v in vulns}
        rec_rows = []
        for i, (cat, rec, prio, ref) in enumerate(recs):
            if not isinstance(ref, str): ref = str(ref)
            vname = vid_to_name.get(ref, "")
            rec_rows.append([str(i+1), cat, vname[:40] if vname else ref, rec[:120], prio, ref])
        add_table(doc, ["序号", "类别", "漏洞名称", "建议", "优先级", "对应编号"],
                  rec_rows, [0.7, 2, 3.5, 6, 1.8, 2])
    else:
        doc.add_paragraph("（无加固建议数据）")

    # ====== 8. 附录 ======
    add_styled_heading(doc, "8. 附录", 1)
    doc.add_paragraph("本报告由 web-code-audit (v6.0) 自动生成。")
    doc.add_paragraph("审计方法: 白盒静态代码分析 + 数据流追踪 + 调用链逐层审计。")

    add_styled_heading(doc, "8.1 安全维度覆盖矩阵", 2)
    cov = data.get("coverage", [])
    if cov:
        add_table(doc, ["维度", "名称", "审计方式", "状态", "产出"], cov, [1.5, 2, 3, 2, 5])
    else:
        doc.add_paragraph("（无维度覆盖数据）")

    add_styled_heading(doc, "8.2 免责声明", 2)
    doc.add_paragraph("本报告仅用于合法授权的安全测试。使用者须拥有审计目标代码的合法授权。")
    doc.add_paragraph("报告内容基于静态代码分析，所标记的漏洞需结合实际部署环境和运行配置进行验证。")

    # 保存
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    spec = data.get("output", {}).get("word_report", "")
    if spec:
        d = os.path.dirname(spec); base = os.path.splitext(os.path.basename(spec))[0]
        base = re.sub(r'_\d{8}_\d{4,6}$', '', base)
        out = os.path.join(d, f"{base}_{timestamp}.docx")
    else:
        out = f'{proj_name}_安全审计报告_{timestamp}.docx'
    doc.save(out)
    print(f"[+] Word 报告已生成: {os.path.abspath(out)}")
    return os.path.abspath(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="代码安全审计 Word 报告生成器 v5.0")
    parser.add_argument("--input", "-i", required=True, help="审计数据JSON文件路径")
    with open(parser.parse_args().input, "r", encoding="utf-8-sig") as f:
        generate_report(json.load(f))