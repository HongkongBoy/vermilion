#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从 Step 1/2/3 的输出文件自动生成 audit_data.json（v2.0）
用法:
  python generate_audit_data.py --audit-dir {输出目录}

v2.0 重写:
  - 基于实际审计文件格式解析（6 章节：基本信息/参数分析/调用链/发现漏洞/安全控制评估/审计结论）
  - 调用链 steps 格式: [level, description, location, note]
  - controls 格式: 三列展开为 [[item, status, note], ...]
  - 漏洞同名归一化合并（跨 URI 聚合）
  - 修复建议从 per-vuln fix_text 提取
  - PoC 从审计文件内联代码块提取
  - files 从调用链和原理描述中提取文件+行号
"""

import argparse, json, os, re, sys
from datetime import datetime

SEVERITY_MAP = {"CRITICAL":"Critical","CRIT":"Critical","HIGH":"High","MEDIUM":"Medium","LOW":"Low"}
SEV_CLEAN  = {"Critical":"Critical","High":"High","Medium":"Medium","Low":"Low"}
SEV_ORDER  = {"Critical":4,"High":3,"Medium":2,"Low":1}

TYPE_KEYWORDS = [
    (re.compile(r'SQL\s*注入|参数注入', re.I), "SQL注入"),
    (re.compile(r'命令注入|RCE|代码执行|反射RCE|反射实例化|Class\.forName', re.I), "命令注入"),
    (re.compile(r'(?<!\w)SSRF(?!\w)|服务端请求', re.I), "SSRF"),
    (re.compile(r'(?<!\w)XSS(?!\w)|跨站脚本', re.I), "XSS"),
    (re.compile(r'(?<!\w)SSTI(?!\w)|模板注入', re.I), "SSTI"),
    (re.compile(r'(?<!\w)XXE(?!\w)', re.I), "XXE"),
    (re.compile(r'文件读取|路径遍历|文件包含|目录遍历|LFI|RFI', re.I), "文件读取"),
    (re.compile(r'文件上传', re.I), "文件上传"),
    (re.compile(r'文件写入|文件操作', re.I), "文件写入"),
    (re.compile(r'认证绕过|未授权|@IgnoreAuth|认证缺失|无认证|匿名访问|跳过.*校验|绕过.*校验', re.I), "认证绕过"),
    (re.compile(r'认证缺陷|密.*缺陷|Token.*弱|会话固定', re.I), "认证缺陷"),
    (re.compile(r'反序列化|序列化|unserialize|readObject', re.I), "反序列化"),
    (re.compile(r'信息泄露|数据泄露|敏感信息|错误暴露|stacktrace|源码泄露', re.I), "信息泄露"),
    (re.compile(r'硬编码|明文密码|密钥泄露|API.*Key|密码.*明文', re.I), "硬编码凭证"),
    (re.compile(r'安全配置|DEBUG.*开启|Debug.*模式|不安全.*配置|CORS.*\*|安全.*头.*未', re.I), "安全配置"),
    (re.compile(r'越权|权限控制缺失|权限关联|水平越权|垂直越权', re.I), "越权"),
    (re.compile(r'业务逻辑|Mass.*Assignment|二次确认|频率限制|数据污染|无校验|仅非空', re.I), "业务逻辑"),
    (re.compile(r'开放重定向|重定向.*未校验', re.I), "开放重定向"),
    (re.compile(r'CSRF|跨站请求', re.I), "CSRF"),
]

# ============================================================
# v2.1 新增: 代码统计 / 文件路径解析 / 潜在威胁兜底
# ============================================================

# 扩展名 -> 语言（用于代码统计）
LANG_BY_EXT = {
    ".py": "Python", ".php": "PHP", ".java": "Java", ".js": "JavaScript",
    ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".vue": "Vue",
    ".go": "Go", ".rb": "Ruby", ".rs": "Rust", ".cs": "C#", ".c": "C/C++",
    ".cpp": "C/C++", ".cc": "C/C++", ".h": "C/C++", ".hpp": "C/C++",
    ".kt": "Kotlin", ".swift": "Swift", ".scala": "Scala", ".m": "Objective-C",
    ".sql": "SQL", ".sh": "Shell", ".html": "HTML", ".htm": "HTML",
    ".css": "CSS", ".scss": "CSS", ".less": "CSS",
}

# 代码统计/文件索引的排除目录
STATS_SKIP_DIRS = {
    "node_modules", "vendor", ".git", ".svn", "__pycache__", "dist", "build",
    "target", "out", "bin", "obj", "coverage", ".nyc_output", ".idea", ".vscode",
    "bower_components", "packages", "third_party", "uploads", "storage", "logs",
    "tmp", "temp", ".venv", "venv", "env", ".cache", "cache",
}

# 漏洞类型 -> 潜在威胁兜底文案（auditor 未写"潜在威胁"字段时使用）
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
    "其他": "需结合业务场景评估具体威胁。",
}


def collect_code_stats(project_path):
    """
    统计项目代码规模 (v2.1): 按语言统计文件数与行数。
    返回 {"total_files", "total_lines", "by_language": {lang: {"files","lines"}}, "primary_language"}
    """
    by_lang = {}
    total_files = 0
    total_lines = 0
    for root, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in STATS_SKIP_DIRS]
        for fn in files:
            ext = os.path.splitext(fn)[1].lower()
            lang = LANG_BY_EXT.get(ext)
            if not lang:
                continue
            total_files += 1
            n = 0
            try:
                with open(os.path.join(root, fn), "r", encoding="utf-8", errors="replace") as f:
                    n = sum(1 for _ in f)
            except Exception:
                n = 0
            total_lines += n
            if lang not in by_lang:
                by_lang[lang] = {"files": 0, "lines": 0}
            by_lang[lang]["files"] += 1
            by_lang[lang]["lines"] += n
    primary = ""
    if by_lang:
        primary = max(by_lang.items(), key=lambda x: x[1]["lines"])[0]
    return {
        "total_files": total_files, "total_lines": total_lines,
        "by_language": by_lang, "primary_language": primary,
    }


def build_file_index(project_path):
    """
    构建 文件名 -> 项目根相对路径 索引 (v2.1)。
    同名文件取路径最短者。用于把审计文件中的裸文件名（如 Other.php:85）
    解析为项目根相对路径（如 application/admin/controller/Other.php:85）。
    """
    index = {}
    if not project_path or not os.path.isdir(project_path):
        return index
    for root, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in STATS_SKIP_DIRS]
        for fn in files:
            rel = os.path.relpath(os.path.join(root, fn), project_path).replace("\\", "/")
            cur = index.get(fn)
            if cur is None or len(rel) < len(cur):
                index[fn] = rel
    return index


# 匹配代码引用中的文件名（含可选扩展名链），用于调用链文本中的裸文件名解析
_CODE_REF_RE = re.compile(
    r'[\w\-]+(?:\.[\w\-]+)*\.(?:py|php|java|jsx|js|ts|tsx|vue|go|rb|rs|cs|c|cc|cpp|h|hpp|kt|swift|scala|m|sql|mts|cts)'
)


def resolve_bare_filenames(text, index):
    """把文本中的裸文件名替换为项目根相对路径（已含目录的不动）"""
    if not text or not index:
        return text

    def _rep(m):
        ref = m.group(0)
        if "/" in ref or "\\" in ref:
            return ref
        return index.get(ref, ref)

    return _CODE_REF_RE.sub(_rep, text)

def infer_type(name, description=""):
    text = name + " " + (description or "")
    for pattern, typename in TYPE_KEYWORDS:
        if pattern.search(text):
            return typename
    return "其他"

def _read_file(path):
    with open(path, "r", encoding="utf-8-sig") as f:
        return f.read()

def _dynamic_mask(value):
    """动态脱敏：根据长度决定显示策略
    - 1-3位: 显示 `*`（全隐藏，因为太短无法有意义脱敏）
    - 4-6位: 显示 `首**尾`（首尾各1位）
    - 7-10位: 显示 `首***尾`（首尾各1位）
    - 10+位: 显示 `首2***尾2`（首尾各2位）
    """
    value = str(value).strip()
    if not value: return "***"
    n = len(value)
    if n <= 3: return "*" * n
    if n <= 6: return value[0] + "*" * (n - 2) + value[-1]
    if n <= 10: return value[0] + "*" * min(3, n - 2) + value[-1]
    return value[:2] + "*" * min(3, n - 4) + value[-2:]


# ============== STEP 1: URI CHECKLIST ==============

def parse_uri_checklist(json_path):
    data = json.loads(_read_file(json_path))
    return data.get("entries", []), data


# ============== STEP 2: GLOBAL FINDINGS ==============

def _extract_md_table_rows(section_text, num_cols=3):
    """提取 markdown 表格中的数据行"""
    rows = []
    section_text = section_text.strip()
    if not section_text: return rows
    lines = section_text.split("\n")
    if len(lines) < 2: return rows
    # 跳过头行（表头）和分隔行
    for ln in lines[2:]:
        if not ln.strip().startswith("|"): continue
        cells = [c.strip() for c in ln.split("|")[1:-1]]
        if len(cells) >= num_cols and cells[0] and not cells[0].startswith("---"):
            rows.append(cells[:num_cols])
    return rows

def parse_global_findings(md_path):
    text = _read_file(md_path)

    # --- 技术栈 ---
    tech_stack = ""
    tech_section = re.search(r'##\s*\d*\.*\s*项目技术栈画像\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if tech_section:
        for k, v in re.findall(r'\|\s*([^|]+)\s*\|\s*([^|]+)\s*\|', tech_section.group(1)):
            k = k.strip(); v = v.strip()
            if k in ("所属框架", "检测框架", "主要语言"):
                tech_stack = v

    total_files = 0
    if tech_section:
        # 从表格中提取: | 文件总数 | 968 |
        m = re.search(r'\|\s*文件总数\s*\|\s*(\d+)\s*\|', tech_section.group(1))
        if m: total_files = int(m.group(1))

    # --- 中间件 (列顺序: 名称 | 类型 | 版本 | 说明) ---
    middlewares = []
    mw_section = re.search(r'##\s*\d*\.*\s*中间件清单\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if mw_section:
        for row in _extract_md_table_rows(mw_section.group(1), num_cols=4):
            while len(row) < 4: row.append("")
            # 重新排列为: 名称 | 版本 | 类型 | 说明
            middlewares.append([row[0], row[2] if len(row)>2 else "", row[1] if len(row)>1 else "", row[3] if len(row)>3 else ""])

    # --- 认证分析 ---
    exempt_paths = []
    coverage_gaps = []
    auth_section = re.search(r'##\s*\d*\.*\s*认证中间件分析\s*\n(.*?)(?=\n##\s*\d*\.*\s*[^#]|\Z)', text, re.DOTALL)
    if auth_section:
        auth_text = auth_section.group(1)
        # 豁免路径 - 过滤"未扫描"等占位数据
        ep_sec = re.search(r'###\s*豁免路径.*?\n(.*?)(?=\n###|\n##|\Z)', auth_text, re.DOTALL)
        if ep_sec:
            for row in _extract_md_table_rows(ep_sec.group(1), num_cols=4):
                path = row[0] if len(row)>0 else ""
                if path and "未扫描" not in path and "待Step" not in path:
                    exempt_paths.append(f"{row[0]}:{row[1]} | {row[3]}" if len(row)>=4 else row[0])
        # 覆盖缺口 - 过滤"未扫描"等占位数据
        cg_sec = re.search(r'###\s*覆盖缺口.*?\n(.*?)(?=\n###|\n##|\Z)', auth_text, re.DOTALL)
        if cg_sec:
            for row in _extract_md_table_rows(cg_sec.group(1), num_cols=3):
                gap = row[0] if len(row)>0 else ""
                if gap and "未扫描" not in gap and "待Step" not in gap:
                    coverage_gaps.append(f"{row[0]}:{row[1]} | {row[2]}" if len(row)>=3 else row[0])

    # --- 配置安全风险 (跳过"未发现"章节) ---
    config_issues = {}
    cfg_section = re.search(r'##\s*\d*\.*\s*配置文件安全检查\s*\n(.*?)(?=\n##\s*\d*\.*\s*[^#]|\Z)', text, re.DOTALL)
    if cfg_section:
        cfg_text = cfg_section.group(1)
        for sub in re.finditer(r'###\s*(.+?)\s*\n(.*?)(?=\n###|\n##|\Z)', cfg_text, re.DOTALL):
            sec_name = sub.group(1).strip()
            sub_text = sub.group(2)
            # 跳过"未发现"相关章节
            if re.search(r'未发现|未检测到', sub_text): continue
            rows = _extract_md_table_rows(sub_text, num_cols=4)
            if rows:
                config_issues[sec_name] = [r[:4] for r in rows]

    # --- 硬编码凭据 (列顺序: 凭据类型 | 位置 | 严重度 | 值) ---
    # v2.1: 不脱敏，直接输出原始值（用户明确要求，便于报告编写与复核）
    hardcoded_secrets = []
    hc_section = re.search(r'##\s*\d*\.*\s*硬编码敏感信息\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if hc_section:
        for row in _extract_md_table_rows(hc_section.group(1), num_cols=4):
            cred_type = row[0] if len(row)>0 else ""
            location = row[1] if len(row)>1 else ""
            severity = row[2] if len(row)>2 else ""
            value = row[3] if len(row)>3 else ""
            # 拆分位置为文件+行号
            m = re.match(r'([\w./\\-]+\.\w+)\s*[:：]\s*(\d+)', location)
            if m:
                hardcoded_secrets.append([cred_type, value, m.group(1), m.group(2)])
            else:
                hardcoded_secrets.append([cred_type, value, location, ""])

    # --- 高危依赖 (跳过"待扫描"等占位数据) ---
    dependency_risks = []
    dep_section = re.search(r'##\s*\d*\.*\s*高危依赖\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if dep_section:
        for row in _extract_md_table_rows(dep_section.group(1), num_cols=5):
            name = row[0] if len(row)>0 else ""
            if name and "待扫描" not in name:
                dep = {"name": name, "version": row[1] if len(row)>1 else "",
                       "cve": row[2] if len(row)>2 else "", "severity": row[3] if len(row)>3 else "",
                       "description": row[4] if len(row)>4 else ""}
                dependency_risks.append(dep)

    # --- 其他安全发现 (跳过"无"等占位数据) ---
    other_findings = []
    other_section = re.search(r'##\s*\d*\.*\s*其他安全发现\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if other_section:
        for row in _extract_md_table_rows(other_section.group(1), num_cols=3):
            item = row[0] if len(row)>0 else ""
            if item and "无" not in item:
                other_findings.append({"item": item, "description": row[1] if len(row)>1 else "",
                                      "location": row[2] if len(row)>2 else ""})

    return {
        "tech_stack": tech_stack, "total_files": total_files,
        "middlewares": middlewares, "exempt_paths": exempt_paths,
        "coverage_gaps": coverage_gaps, "config_issues": config_issues,
        "hardcoded_secrets": hardcoded_secrets, "dependency_risks": dependency_risks,
        "other_findings": other_findings,
    }


# ============== STEP 3: AUDIT FILE PARSING ==============

def _extract_sev(text):
    t = text.upper().strip()
    # 先检查英文关键词
    for k in SEVERITY_MAP:
        if k in t: return SEVERITY_MAP[k]
    # 回退到中文关键词
    if "严重" in t or "CRITICAL" in t: return "Critical"
    if "高" in t: return "High"
    if "中" in t: return "Medium"
    if "低" in t: return "Low"
    return "Medium"

def _extract_files_from_text(text):
    """从文本中提取文件路径和行号"""
    files = set()
    for m in re.finditer(r'([\w./\\-]+\.(?:py|php|java|js|ts|go|rb|cs|rs|c|cpp|h))\s*[:：]\s*(\d+)', text):
        fname = m.group(1)
        if len(fname) > 3:
            files.add((fname, int(m.group(2))))
    # 也匹配不带后缀的文件引用
    for m in re.finditer(r'([\w./\\-]+\.\w+)\s*[:：]\s*(\d+)', text):
        fname = m.group(1)
        if len(fname) > 3:
            files.add((fname, int(m.group(2))))
    return sorted(files)

def parse_call_chain(text):
    """解析调用链章节，返回 (raw_text, steps)
    raw_text: 原始调用链文本（用于报告直接渲染）
    steps: 解析后的步骤列表 [level, desc, loc, note]
    """
    steps = []
    raw_text = ""
    for sec_name in [r'调用链', r'调用链追踪', r'调用链分析']:
        chain_sec = re.search(fr'##\s*\d*\.*\s*{sec_name}\s*\n', text)
        if not chain_sec: continue
        snippet = text[chain_sec.end():]
        end_match = re.search(r'\n##\s', snippet)
        if end_match: snippet = snippet[:end_match.start()]

        # 提取代码块内容作为原始文本
        code_block = re.search(r'```\n(.*?)\n```', snippet, re.DOTALL)
        if code_block:
            raw_text = code_block.group(1).rstrip()
            for ln in raw_text.split("\n"):
                s = ln.strip()
                if not s: continue
                # 保留缩进深度
                indent = len(ln) - len(ln.lstrip())
                # 解析标签
                m = re.match(r'\[(\w+)\]\s*(.+?)(?:\s*→\s*(.+?))?\s*$', s)
                if m:
                    level = m.group(1); desc = m.group(2).strip()
                    rest = (m.group(3) or "").strip()
                    loc = ""
                    fm = re.search(r'\(([\w./\\-]+\.\w+)\s*[:：]\s*([\d/-]+)\)', desc)
                    if fm:
                        loc = f"{fm.group(1)}:{fm.group(2)}"
                        desc = desc.replace(fm.group(0), "").strip().rstrip("→").strip()
                    if rest:
                        fm2 = re.search(r'\(([\w./\\-]+\.\w+)\s*[:：]\s*([\d/-]+)\)', rest)
                        if fm2:
                            if not loc: loc = f"{fm2.group(1)}:{fm2.group(2)}"
                            rest = rest.replace(fm2.group(0), "").strip().lstrip("-").strip()
                    steps.append([f"[{level}]", desc, loc, rest, indent])
                    continue
                m = re.match(r'→\s*(.+?)(?:\s*→\s*(.+?))?\s*$', s)
                if m:
                    desc = m.group(1).strip(); rest = (m.group(2) or "").strip()
                    loc = ""
                    fm = re.search(r'\(([\w./\\-]+\.\w+)\s*[:：]\s*([\d/-]+)\)', desc)
                    if fm:
                        loc = f"{fm.group(1)}:{fm.group(2)}"
                        desc = desc.replace(fm.group(0), "").strip()
                    steps.append(["步骤", desc, loc, rest, indent])
                    continue
                m = re.match(r'\[(分支\d+|条件)[：:]\s*(.+?)\](?:\s*→\s*(.+?))?\s*$', s)
                if m:
                    level = m.group(1); desc = m.group(2).strip()
                    rest = (m.group(3) or "").strip()
                    loc = ""
                    fm = re.search(r'\(([\w./\\-]+\.\w+)\s*[:：]\s*([\d/-]+)\)', desc)
                    if fm:
                        loc = f"{fm.group(1)}:{fm.group(2)}"
                        desc = desc.replace(fm.group(0), "").strip()
                    steps.append([f"[{level}]", desc, loc, rest, indent])
                    continue
                steps.append(["步骤", s[:120], "", "", indent])
            break
        break
    return raw_text, steps

def parse_vulns_section(text, method, request_uri, uri_id=""):
    """解析 '发现漏洞' 章节，返回漏洞列表"""
    vulns = []
    sec = re.search(r'##\s*\d*\.*\s*发现漏洞\s*\n(.*?)(?=\n##\s*\d*\.*\s*(?:安全控制|审计结论|修复)|\n##\s*$|\Z)', text, re.DOTALL)
    if not sec: return vulns

    content = sec.group(1)
    # 按 ### 标题分割漏洞（支持行首和非行首的 ###）
    parts = re.split(r'(?:^|\n)###\s+', content, flags=re.MULTILINE)
    for part in parts[1:]:  # 跳过第一个空白
        if not part.strip(): continue
        lines = part.split("\n")
        name = lines[0].strip() if lines else "未命名漏洞"
        body = "\n".join(lines[1:])

        sev = "Medium"
        vtype = "其他"
        location = ""
        description = ""
        threat = ""   # v2.1: 潜在威胁（报告"潜在威胁"栏，缺失时由 TYPE_THREATS 兜底）
        fix_text = ""
        poc_texts = []
        cvss = ""

        # 提取严重等级 (支持多种格式：- **严重等级**: 🟠 High / 严重等级: High / 风险等级: 🟠 High)
        m = re.search(r'(?:-?\s*\*\*)?(?:严重|风险)等级(?:\*\*)?[：:]\s*(.+?)$', body, re.MULTILINE)
        if m: sev = _extract_sev(m.group(1))

        # 提取漏洞类型
        m = re.search(r'(?:-?\s*\*\*)?漏洞类型(?:\*\*)?[：:]\s*(.+?)$', body, re.MULTILINE)
        if m: vtype = m.group(1).strip()

        # 提取CVSS
        m = re.search(r'CVSS[：:]\s*([\d.]+)', body, re.I)
        if m: cvss = m.group(1)
        m = re.search(r'(?:-?\s*\*\*)?(?:评分|CVSS)(?:\*\*)?[：:]\s*.*?(\d+\.?\d*)', body)
        if m and not cvss: cvss = m.group(1)

        # 提取位置
        m = re.search(r'(?:-?\s*\*\*)?位置(?:\*\*)?[：:]\s*(.+?)$', body, re.MULTILINE)
        if m: location = m.group(1).strip()

        # 提取描述（修复建议前截止）
        # 终止条件：遇到"修复建议""调用链""PoC"等下一字段
        m = re.search(r'(?:-?\s*\*\*)?描述(?:\*\*)?[：:]\s*(.*?)(?=\n\s*(?:-?\s*\*\*)?(?:调用链|修复建议|PoC|潜在威胁|评分|位置|严重|漏洞类型|CVSS|影响|触发|缓解)(?:\*\*)?[：:]|\n\s*###|\Z)', body, re.DOTALL)
        if m: description = m.group(1).strip()

        # 提取潜在威胁 (v2.1)
        m = re.search(r'(?:-?\s*\*\*)?潜在威胁(?:\*\*)?[：:]\s*(.*?)(?=\n\s*(?:-?\s*\*\*)?(?:调用链|修复建议|PoC|评分|位置|严重|漏洞类型|CVSS|影响|触发|描述|缓解)(?:\*\*)?[：:]|\n\s*###|\Z)', body, re.DOTALL)
        if m: threat = m.group(1).strip()

        # 提取修复建议
        m2 = re.search(r'(?:-?\s*\*\*)?修复建议(?:\*\*)?[：:]\s*(.*?)(?=\n\s*(?:-?\s*\*\*)?(?:调用链|PoC|评分|位置|严重|漏洞类型|CVSS|影响|触发|缓解)(?:\*\*)?[：:]|\n\s*###|\Z)', body, re.DOTALL)
        if m2: fix_text = m2.group(1).strip()

        # 提取PoC（支持多个 `- **PoC**: ```...``` ` 及后续裸 ``` 块）
        poc_end = 0
        for poc_m in re.finditer(r'(?:-?\s*\*\*)?(?:PoC|poc)(?:\*\*)?[：:]\s*```(?:http)?\n(.*?)\n```', body, re.DOTALL):
            poc_texts.append(poc_m.group(1).strip())
            poc_end = poc_m.end()
        # 收集 PoC 之后紧邻的裸 ``` 块（无前缀的第二个 PoC）
        if poc_end > 0:
            remaining = body[poc_end:]
            for extra in re.finditer(r'```(?:http)?\n(.*?)\n```', remaining, re.DOTALL):
                extra_text = extra.group(1).strip()
                # 只收集非空且非调用链的块
                if extra_text and not re.search(r'\[入口\]|\[L\d\]|\[SINK\]|\[分支\]', extra_text):
                    poc_texts.append(extra_text)

        # 提取每漏洞调用链
        per_vuln_cc = ""
        cc_m = re.search(r'(?:-\s*\*\*)?调用链(?:\*\*)?[：:]\s*```\n(.*?)\n```', body, re.DOTALL)
        if cc_m: per_vuln_cc = cc_m.group(1).rstrip()

        vulns.append({
            "name": name, "severity": sev, "type": vtype, "cvss": cvss,
            "location": location, "description": description, "threat": threat,
            "fix_text": fix_text, "poc_texts": poc_texts,
            "method": method, "request_uri": request_uri,
            "per_vuln_cc": per_vuln_cc,
        })
    return vulns

def parse_controls(text):
    """解析'安全控制评估'章节，返回 controls 列表"""
    controls = []
    ctrl_m = re.search(r'##\s*\d*\.*\s*安全控制评估\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if not ctrl_m: return controls

    content = ctrl_m.group(1)
    # 解析表格
    rows = _extract_md_table_rows(content, num_cols=3)
    for row in rows:
        if len(row) >= 3 and row[0]:
            controls.append([row[0], row[1], row[2]])
    return controls

def _parse_fixes(section_text):
    """从修复建议章节提取修复列表"""
    fixes = []
    lines = section_text.strip().split("\n")
    for ln in lines:
        ln = ln.strip()
        if not ln: continue
        # 去掉编号前缀
        ln = re.sub(r'^\d+[\.\)、]\s*', '', ln)
        ln = re.sub(r'^[-•]\s*', '', ln)
        if ln and len(ln) > 5:
            fixes.append([ln, ""])
    return fixes

def parse_params_section(text):
    """解析'参数分析'章节表格 (v2.1): 返回 [{"name","source","type","check","controllability"}]"""
    params = []
    sec = re.search(r'##\s*\d*\.*\s*参数分析\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if not sec:
        return params
    for row in _extract_md_table_rows(sec.group(1), num_cols=5):
        params.append({
            "name": row[0],
            "source": row[1] if len(row) > 1 else "",
            "type": row[2] if len(row) > 2 else "",
            "check": row[3] if len(row) > 3 else "",
            "controllability": row[4] if len(row) > 4 else "",
        })
    return params


def parse_audit_file(filepath, file_index=None):
    text = _read_file(filepath)
    basename = os.path.basename(filepath)
    uri_id = basename.replace("_audit.md", "")

    method = ""; request_uri = ""; entry_file_line = ""; auth = ""
    conclusion = "安全"; fix_suggestions_global = []

    # --- 标题行: # URI 审计: METHOD /path ---
    m = re.search(r'^#\s*URI 审计:\s*(\S+)\s+(/\S.*?)$', text, re.MULTILINE)
    if m: method = m.group(1); request_uri = m.group(2)

    # --- 基本信息 ---
    tab = re.search(r'##\s*\d*\.*\s*基本信息\s*\n(.*?)(?=\n##\s|\n---|\Z)', text, re.DOTALL)
    if tab:
        for ln in tab.group(1).strip().split("\n"):
            ln = ln.strip()
            if not ln.startswith("|") or "---" in ln: continue
            cells = [c.strip() for c in ln.split("|")[1:-1]]
            if len(cells) < 2: continue
            k, v = cells[0], cells[1] if len(cells)>1 else ""
            if "请求方法" in k: method = method or v
            elif "URI路径" in k: request_uri = request_uri or v
            elif "入口文件" in k: entry_file_line = v
            elif "行号" in k and not entry_file_line: entry_file_line = v
            elif "鉴权" in k: auth = v
            elif "审计结论" in k: conclusion = v

    if not method: method = "GET"

    # --- 参数分析 (v2.1: 供报告 PoC 自动构造使用) ---
    params = parse_params_section(text)

    # --- 调用链 ---
    call_chain_raw, call_chain_steps = parse_call_chain(text)

    # v2.1: 调用链文本中的裸文件名 → 项目根相对路径
    if file_index:
        call_chain_raw = resolve_bare_filenames(call_chain_raw, file_index)

    # --- 发现漏洞 ---
    vuln_findings = parse_vulns_section(text, method, request_uri, uri_id)
    if file_index:
        for vf in vuln_findings:
            if vf.get("per_vuln_cc"):
                vf["per_vuln_cc"] = resolve_bare_filenames(vf["per_vuln_cc"], file_index)
            if vf.get("location"):
                vf["location"] = resolve_bare_filenames(vf["location"], file_index)

    # --- 安全控制评估 ---
    controls = parse_controls(text)

    # --- 审计结论 (提取修复建议兜底) ---
    conc = re.search(r'##\s*\d*\.*\s*审计结论\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if conc:
        conc_text = conc.group(1)
        m = re.search(r'整体风险[：:]\s*(.+?)$', conc_text, re.MULTILINE)
        if m: conclusion = m.group(1).strip()
        # 从审计结论中提取修复建议作为兜底
        # 格式: 建议：(1) xxx；(2) xxx
        fix_m = re.search(r'建议[：:]\s*(.+?)$', conc_text, re.MULTILINE)
        if fix_m:
            fix_text = fix_m.group(1).strip()
            # 拆分为多条建议
            fix_items = re.split(r'(?:；(?=\()|(?<=\d)\s+(?=\())', fix_text)
            if len(fix_items) <= 1:
                fix_items = re.split(r'[；;]', fix_text)
            for item in fix_items:
                item = item.strip().strip('；;。，').strip()
                if item and len(item) > 5:
                    fix_suggestions_global.append([item, ""])

    # 独立修复建议章节
    fix_sec = re.search(r'##\s*\d*\.*\s*修复建议\s*\n(.*?)(?=\n##\s|\Z)', text, re.DOTALL)
    if fix_sec:
        for item in _parse_fixes(fix_sec.group(1)):
            fix_suggestions_global.append(item)

    return {
        "uri_id": uri_id, "method": method, "request_uri": request_uri,
        "entry_file_line": entry_file_line, "auth": auth, "conclusion": conclusion,
        "params": params,
        "vuln_findings": vuln_findings, "call_chain_raw": call_chain_raw,
        "call_chain_steps": call_chain_steps,
        "controls": controls, "fix_suggestions": fix_suggestions_global,
    }


# ============== AGGREGATION ==============

def _extract_poc_from_text(text, method, uri):
    """从审计文件文本中提取结构化 PoC"""
    poc = {"method": method, "uri": uri, "host": "target.com", "headers": "", "body": "", "note": ""}
    blk = re.search(r'```(?:http)?\n(POST\s+\S.*?)\n```', text, re.DOTALL)
    if not blk:
        blk = re.search(r'```(?:http)?\n(GET\s+\S.*?)\n```', text, re.DOTALL)
    if blk:
        raw = blk.group(1)
        lines = raw.strip().split("\n")
        first = lines[0].strip()
        parts = first.split(" ", 2)
        if len(parts) >= 2:
            poc["method"] = parts[0]
            poc["uri"] = parts[1] if len(parts) > 1 else uri
        header_lines = []
        body_lines = []
        in_body = False
        for ln in lines[1:]:
            if not ln.strip():
                in_body = True
                continue
            if in_body:
                body_lines.append(ln)
            elif ":" in ln:
                header_lines.append(ln)
        poc["headers"] = "\n".join(header_lines)
        poc["body"] = "\n".join(body_lines)
    return poc

def _norm_vuln_name(name):
    """标准化漏洞名称用于跨 URI 合并"""
    name = re.sub(r'^\d+[\.\)]\s*', '', name).strip()
    name = re.sub(r'漏洞\s*\d+[：:]', '', name).strip()
    name = re.sub(r'\s*\(.*?\)$', '', name).strip()
    return name[:80]

def generate_audit_data(audit_dir, project_path=None):
    # --- 读取输入 ---
    uri_path = os.path.join(audit_dir, "uri_checklist.json")
    global_path = os.path.join(audit_dir, "global_security_findings.md")
    audit_dir_path = os.path.join(audit_dir, "per_uri_audit")

    entries, uri_data = parse_uri_checklist(uri_path)
    global_data = parse_global_findings(global_path)

    print(f"[*] 读取 uri_checklist.json ...")
    print(f"[*] 读取 global_security_findings.md ...")

    # v2.1: 项目源码目录 → 文件索引（裸文件名→项目根相对路径）+ 代码统计
    file_index = {}
    code_stats = None
    if project_path and os.path.isdir(project_path):
        print(f"[*] 构建文件索引（项目: {project_path}）...")
        file_index = build_file_index(project_path)
        print(f"    索引文件数: {len(file_index)}")
        print(f"[*] 统计代码规模 ...")
        code_stats = collect_code_stats(project_path)
        print(f"    源码文件: {code_stats['total_files']}  行数: {code_stats['total_lines']}"
              f"  主语言: {code_stats['primary_language'] or '未知'}")
    else:
        print(f"[WARN] 未指定 --project：漏洞文件路径保持审计文件原样（可能只有文件名），且无代码统计")

    # --- 解析审计文件 ---
    audit_files = []
    if os.path.isdir(audit_dir_path):
        audit_files = sorted([f for f in os.listdir(audit_dir_path) if f.endswith("_audit.md")])
    print(f"[*] 扫描 per_uri_audit/ 目录 ...")
    print(f"    找到 {len(audit_files)} 个审计文件")

    print(f"[*] 解析审计文件 ...")
    all_entries = []
    for i, fname in enumerate(audit_files):
        if (i + 1) % 50 == 0:
            print(f"    进度: {i+1}/{len(audit_files)}")
        fpath = os.path.join(audit_dir_path, fname)
        all_entries.append(parse_audit_file(fpath, file_index))

    # --- 构建 audited_uris ---
    uri_map = {e["uri_id"]: e for e in entries}
    audited_uris = []
    for e in all_entries:
        uid = e["uri_id"]
        u = uri_map.get(uid, {})
        # v2.1: 入口文件优先取 uri_checklist.json 的完整项目根相对路径
        # （审计文件中 auditor 常只写文件名）
        entry_file_line = e["entry_file_line"]
        if u.get("file_path"):
            line = u.get("line_number", "")
            entry_file_line = f"{u['file_path']}:{line}" if line else u["file_path"]
        audited_uris.append([
            uid,
            e["method"],
            e["request_uri"],
            entry_file_line,
            e["auth"],
            "",  # vuln_ids_str (populated after merge)
            "",  # vuln_ids (populated after merge)
            e["conclusion"],
        ])

    # 构建审计条目查找表
    entry_lookup = {e["uri_id"]: e for e in all_entries}

    # --- 合并漏洞 ---
    print(f"[*] 合并漏洞 ...")
    vuln_groups = {}  # key: (normalized_name, severity, type) -> list of vuln_findings
    for e in all_entries:
        for vf in e["vuln_findings"]:
            vf["uri_id"] = e["uri_id"]  # 确保 vuln 携带 uri_id
            vf["method"] = vf.get("method") or e["method"]
            vf["request_uri"] = vf.get("request_uri") or e["request_uri"]
            key = (_norm_vuln_name(vf["name"]), vf["severity"], vf["type"])
            if key not in vuln_groups:
                vuln_groups[key] = []
            vuln_groups[key].append(vf)

    # --- 分配漏洞 ID ---
    sev_prefix = {"Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low"}
    counters = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    vulnerabilities = []
    vuln_to_uri = {}  # vuln_id -> list of affected_uri strings

    for key, vfs in sorted(vuln_groups.items(), key=lambda x: -SEV_ORDER.get(x[0][1], 0)):
        name, sev, vtype = key
        prefix = sev_prefix.get(sev, "Medium")
        counters[prefix] += 1
        vid = f"{prefix}-{counters[prefix]:03d}"

        # 聚合受影响 URI
        affected_uris_set = []
        seen_uris = set()
        all_call_chains = []
        all_fix = []
        all_controls = []
        all_files = set()
        all_pocs = []
        best_poc = {}

        for vf in vfs:
            uid = vf.get("uri_id", "")
            uri_str = f"{uid} {vf['method']} {vf['request_uri']}"
            if uri_str not in seen_uris:
                seen_uris.add(uri_str)
                affected_uris_set.append(uri_str)

            # 构建调用链 - 优先使用每漏洞的调用链，回退到全局调用链
            ee = entry_lookup.get(uid, {})
            per_vuln_cc = vf.get("per_vuln_cc", "")
            raw = per_vuln_cc if per_vuln_cc else (ee.get("call_chain_raw", "") if ee else "")
            steps = ee.get("call_chain_steps", []) if ee else []
            # v2.1: 附带入 口文件（优先 uri_checklist.json 的项目根相对路径）
            chain_entry_file = ""
            if uid in uri_map and uri_map[uid].get("file_path"):
                line = uri_map[uid].get("line_number", "")
                chain_entry_file = f"{uri_map[uid]['file_path']}:{line}" if line else uri_map[uid]["file_path"]
            elif ee.get("entry_file_line"):
                chain_entry_file = ee["entry_file_line"]
            all_call_chains.append({
                "uri": uri_str,
                "entry_file": chain_entry_file,
                "method": vf["method"],
                "request_uri": vf["request_uri"],
                "params": ee.get("params", []) if ee else [],
                "auth": ee.get("auth", "") if ee else "",
                "steps": steps,
                "raw": raw,
                "poc": None,
            })

            # 收集修复建议 - 优先使用 per-vuln fix_text，回退到 URI 级别的 fix_suggestions
            fix_text = vf.get("fix_text", "")
            if fix_text and fix_text.strip():
                all_fix.append([fix_text.strip(), ""])
            elif ee.get("fix_suggestions"):
                for fs in ee["fix_suggestions"]:
                    if isinstance(fs, (list, tuple)) and len(fs) >= 1:
                        fs_text = fs[0] if fs[0] else ""
                    else:
                        fs_text = str(fs)
                    if fs_text and fs_text not in [f[0] for f in all_fix]:
                        all_fix.append([fs_text, ""])

            # 收集控制评估
            ctrls = ee.get("controls", []) if ee else []
            if ctrls and not all_controls:
                all_controls = ctrls

            # 收集文件
            for ffn, fln in _extract_files_from_text(vf.get("description", "") + " " + vf.get("location", "")):
                # v2.1: 裸文件名 → 项目根相对路径
                if file_index and "/" not in ffn and "\\" not in ffn:
                    ffn = file_index.get(ffn, ffn)
                all_files.add((ffn, fln))
            el = ee.get("entry_file_line", "") if ee else ""
            if el:
                m = re.match(r'([\w./\\-]+\.\w+)\s*[:：]?\s*(\d+)?', el)
                if m:
                    efn = m.group(1)
                    if file_index and "/" not in efn and "\\" not in efn:
                        efn = file_index.get(efn, efn)
                    all_files.add((efn, int(m.group(2)) if m.group(2) else 0))
            # PoC（收集所有 PoC，去重）
            for pt in vf.get("poc_texts", []):
                if pt and pt not in [p.get("raw", "") for p in all_pocs]:
                    structured = _extract_poc_from_text(pt, vf["method"], vf["request_uri"])
                    structured["raw"] = pt
                    all_pocs.append(structured)
                    if not best_poc:
                        best_poc = structured

        # 合并修复建议
        fix_summary = "\n".join(f"{i+1}. {f[0]}" for i, f in enumerate(all_fix) if f[0]) if all_fix else ""

        # 合并潜在威胁 (v2.1: 任一 URI 的 auditor 写了即用；缺失时报告侧按类型兜底)
        threat_texts = [vf.get("threat", "").strip() for vf in vfs if vf.get("threat", "").strip()]
        threat = "\n\n".join(dict.fromkeys(threat_texts)) if threat_texts else ""

        # 推断类型
        if vtype == "其他":
            vtype = infer_type(name, vfs[0].get("description", "") if vfs else "")

        # 维度映射
        dim_map = {"SQL注入":"D1","命令注入":"D1","SSRF":"D6","XSS":"D7","SSTI":"D1",
                   "文件读取":"D5","文件上传":"D5","文件写入":"D5","认证绕过":"D2",
                   "认证缺陷":"D2","越权":"D3","反序列化":"D4","信息泄露":"D7",
                   "硬编码凭证":"D7","安全配置":"D8","业务逻辑":"D9","CSRF":"D9",
                   "开放重定向":"D9","XXE":"D4"}
        dimension = dim_map.get(vtype, "D9")

        # v2.1: PoC 构造所需的首个接口信息（参数取第一条链的参数分析表）
        first_chain = all_call_chains[0] if all_call_chains else {}

        vulnerabilities.append({
            "id": vid, "name": name, "severity": sev, "type": vtype,
            "cvss": vfs[0].get("cvss", "") if vfs else "",
            "dimension": dimension,
            "principle": vfs[0].get("description", "")[:600] if vfs else "",
            "description": vfs[0].get("description", "")[:600] if vfs else "",
            "threat": threat,
            "uris": list(seen_uris),
            "affected_uris": "\n".join(affected_uris_set),
            "auth": entry_lookup.get(vfs[0].get("uri_id", ""), {}).get("auth", "") if vfs else "",
            "call_chains": all_call_chains,
            "controls": all_controls,
            "poc": best_poc,
            "pocs": all_pocs,
            "poc_summary": "",
            # v2.1: PoC 自动构造素材
            "poc_method": first_chain.get("method", "GET"),
            "poc_uri": first_chain.get("request_uri", ""),
            "poc_params": first_chain.get("params", []),
            "fix": all_fix,
            "fix_summary": fix_summary,
            "files": [[f, l] for f, l in sorted(all_files)],
            "reference": "",
            "controllability": "完全可控",
            "input_control": "完全可控",
            "trigger": "",
        })

        # 记录映射
        for vs in affected_uris_set:
            uid = vs.split(" ")[0]
            vuln_to_uri.setdefault(uid, []).append(vid)

    # --- 更新 audited_uris 的漏洞 ID ---
    for au in audited_uris:
        uid = au[0]
        vids = vuln_to_uri.get(uid, [])
        au[5] = ", ".join(vids)  # vuln_ids_str
        au[6] = ", ".join(vids)  # vuln_ids (same)

    # --- 统计 ---
    stats = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulnerabilities:
        s = v["severity"].lower()
        if s in stats: stats[s] += 1

    # --- 生成建议 ---
    recommendations = []
    for v in vulnerabilities:
        fix = v.get("fix", [])
        if fix and fix[0] and fix[0][0]:
            recommendations.append([v["type"], fix[0][0][:200], v["severity"], v["id"]])

    # --- 构建最终 JSON ---
    proj_name = uri_data.get("project_name", "")
    if not proj_name:
        proj_name = os.path.basename(audit_dir.rstrip("/\\"))
        if "_audit_" in proj_name:
            proj_name = proj_name.split("_audit_")[0]

    # v2.1 技术栈优先级: scan_uri.py 的框架检测结果（依赖清单+import采样，准确）
    # > uri_checklist.json tech_stack > 全局配置扫描的框架列表（弱特征，仅兜底）
    # （原逻辑 global 优先，导致报告技术栈恒为 "ThinkPHP, Next.js, Express" 之类的误报）
    tech_stack = (uri_data.get("framework_detected")
                  or uri_data.get("tech_stack")
                  or global_data.get("tech_stack")
                  or "")

    result = {
        "project": {
            "name": proj_name,
            "path": os.path.abspath(audit_dir),
            "source_path": os.path.abspath(project_path) if project_path else "",
            "audit_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tech_stack": tech_stack,
            "total_files": global_data.get("total_files", 0),
            "total_uris": len(entries),
            # v2.1: 代码统计（源代码信息表）
            "code_stats": code_stats if code_stats is not None else {
                "total_files": 0, "total_lines": 0, "by_language": {}, "primary_language": "",
            },
        },
        "stats": stats,
        "audited_uris": audited_uris,
        "vulnerabilities": vulnerabilities,
        "middlewares": global_data["middlewares"],
        "auth_analysis": {
            "exempt_paths": global_data["exempt_paths"],
            "coverage_gaps": global_data["coverage_gaps"],
        },
        "hardcoded_secrets": global_data["hardcoded_secrets"],
        "config_issues": global_data["config_issues"],
        "dependency_risks": global_data["dependency_risks"],
        "other_findings": global_data["other_findings"],
        "recommendations": recommendations,
        "coverage": [
            # v2.1 诚实化: D10 实际只收集了依赖文件清单，未做 CVE 比对，
            # 不再声明"已完成"（对正式交付的审计报告是信誉风险）
            ["D1","注入","逐URI审计","已完成","见漏洞详情"],
            ["D2","认证","逐URI审计","已完成","见漏洞详情"],
            ["D3","授权","逐URI审计","已完成","见漏洞详情"],
            ["D4","反序列化","逐URI审计","已完成","见漏洞详情"],
            ["D5","文件操作","逐URI审计","已完成","见漏洞详情"],
            ["D6","SSRF","逐URI审计","已完成","见漏洞详情"],
            ["D7","加密/输出","逐URI审计","已完成","见漏洞详情"],
            ["D8","配置","全局配置扫描","已完成","见全局发现"],
            ["D9","业务逻辑","逐URI审计","已完成","见漏洞详情"],
            ["D10","供应链","依赖清单收集","部分完成","仅列出依赖文件，未做CVE比对(SCA)，建议接入OSV/pip-audit等工具复核"],
        ],
        "output": {
            "word_report": os.path.join(audit_dir, f"{proj_name}_安全审计报告.docx"),
            "excel_report": os.path.join(audit_dir, f"{proj_name}_漏洞清单.xlsx"),
        },
    }

    out_path = os.path.join(audit_dir, "audit_data.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    print(f"[+] audit_data.json 已生成: {out_path}")
    print(f"    接口数: {len(entries)}  漏洞数: {len(vulnerabilities)} "
          f"(C:{stats['critical']} H:{stats['high']} M:{stats['medium']} L:{stats['low']})")
    return out_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="从 Step1/2/3 输出自动生成 audit_data.json (v2.1)")
    parser.add_argument("--audit-dir", "-d", required=True, help="审计输出目录")
    parser.add_argument("--project", "-p", default=None,
                        help="项目源码根目录（推荐提供）：用于 ① 漏洞文件路径解析为项目根相对路径 "
                             "② 代码统计（语言/文件数/行数）③ 源代码信息表")
    args = parser.parse_args()
    generate_audit_data(args.audit_dir, project_path=args.project)