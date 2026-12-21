#!/usr/bin/env python3
r"""
脚本化全局配置安全审计 (v2.0)

独立收集项目文件 → 审计配置/部署/源码 → 直接生成 global_security_findings.md。
不依赖 checklist，不依赖子Agent，一步到位。

用法:
    python audit_config.py --project <项目路径> --audit-dir <审计输出目录>

    # 仅扫描指定子目录
    python audit_config.py --project <项目路径> --audit-dir <审计输出目录> --scope "src,config"

输出:
    global_security_findings.md  — 全局安全发现报告（供 Step 3 URI 审计引用）
"""

import argparse
import json
import os
import re
import sys
import subprocess
from datetime import datetime
from pathlib import Path
from collections import defaultdict

# ============================================================
# 硬编码凭据搜索模式
# ============================================================

CREDENTIAL_PATTERNS = [
    (re.compile(r'(?:password|passwd|pwd|passphrase)\s*[:=]\s*["\x27]([^"\x27]{3,})["\x27]', re.IGNORECASE),
     "硬编码密码", "高"),
    (re.compile(r'(?:mysql|postgresql|mongodb|redis|sqlite)://[^/\s]+:[^/\s]+@', re.IGNORECASE),
     "数据库连接字符串含凭据", "高"),
    (re.compile(r'(?:api[_-]?key|api[_-]?secret|app[_-]?key|app[_-]?secret|access[_-]?key|secret[_-]?key)\s*[:=]\s*["\x27]([^"\x27]{6,})["\x27]', re.IGNORECASE),
     "硬编码API密钥", "高"),
    (re.compile(r'(?:jwt[_-]?secret|token[_-]?key|encrypt[_-]?key|signing[_-]?key)\s*[:=]\s*["\x27]([^"\x27]{6,})["\x27]', re.IGNORECASE),
     "硬编码加密密钥", "高"),
    (re.compile(r'-----BEGIN (?:RSA|EC|DSA|OPENSSH) PRIVATE KEY-----', re.IGNORECASE),
     "私钥硬编码", "高"),
    (re.compile(r'(?:smtp[_-]?password|smtp[_-]?pass|mail[_-]?password)\s*[:=]\s*["\x27]([^"\x27]{3,})["\x27]', re.IGNORECASE),
     "SMTP邮件凭据", "高"),
    (re.compile(r'(?:aws[_-]?secret|azure[_-]?key|aliyun[_-]?secret|tencent[_-]?secret)\s*[:=]\s*["\x27]([^"\x27]{6,})["\x27]', re.IGNORECASE),
     "云服务API密钥", "高"),
]

CONFIG_RISK_PATTERNS = [
    (re.compile(r'(?:secret|app[_-]?key|encrypt[_-]?key)\s*[:=]\s*["\x27]([^"\x27]{3,})["\x27]', re.IGNORECASE),
     "密钥配置", "中"),
    (re.compile(r'(?:debug|DEBUG)\s*[:=]\s*(?:true|True|TRUE|1|on|yes|enabled)', re.IGNORECASE),
     "DEBUG模式开启", "中"),
    (re.compile(r'(?:allow[_-]?origin|access[_-]?control[_-]?allow[_-]?origin)\s*[:=]\s*["\x27]\*["\x27]', re.IGNORECASE),
     "CORS白名单配置为*", "中"),
    (re.compile(r'(?:session[_-]?http[_-]?only|http[_-]?only)\s*[:=]\s*(?:false|False|FALSE|0|no|off)', re.IGNORECASE),
     "Session HttpOnly未开启", "中"),
    (re.compile(r'(?:session[_-]?secure|secure[_-]?cookie)\s*[:=]\s*(?:false|False|FALSE|0|no|off)', re.IGNORECASE),
     "Session Secure未开启", "中"),
    (re.compile(r'(?:same[_-]?site)\s*[:=]\s*(?:none|NONE)', re.IGNORECASE),
     "SameSite设置为None", "中"),
    (re.compile(r'(?:admin|root|guest|test|user)\s*[:=]\s*["\x27](?:admin|root|guest|test|123456|password)["\x27]', re.IGNORECASE),
     "疑似默认凭据", "中"),
    (re.compile(r'(?:password|passwd|pwd)\s*[:=]\s*["\x27]([^"\x27]{1,2})["\x27]', re.IGNORECASE),
     "密码疑似为空或弱密码", "低"),
]

CONFIG_KEYWORD_RISKS = {
    "debug": ("DEBUG模式", "中"),
    "debug_mode": ("DEBUG模式", "中"),
    "app_debug": ("DEBUG模式", "中"),
    "verbose": ("详细日志输出", "低"),
    "log_level": ("日志级别", "低"),
    "error_reporting": ("错误报告", "中"),
    "display_errors": ("错误显示", "中"),
    "expose_php": ("PHP信息暴露", "中"),
    "allow_origin": ("CORS来源", "中"),
    "cors": ("CORS配置", "中"),
    "csrf": ("CSRF保护", "中"),
    "x_frame_options": ("点击劫持防护", "低"),
    "hsts": ("HSTS配置", "低"),
    "csp": ("CSP策略", "低"),
    "ssl": ("SSL/TLS配置", "低"),
    "tls": ("TLS配置", "低"),
    "verify": ("证书验证", "中"),
    "verify_ssl": ("SSL证书验证", "中"),
    "docker": ("Docker配置", "中"),
    "root": ("特权运行", "高"),
    "user": ("运行用户", "中"),
    "port": ("端口配置", "低"),
    "host": ("主机配置", "低"),
    "bind": ("绑定地址", "中"),
    "expose": ("端口暴露", "中"),
    "token_ttl": ("Token过期时间", "低"),
    "session_ttl": ("Session过期时间", "低"),
    "timeout": ("超时配置", "低"),
    "retry": ("重试配置", "低"),
    "rate_limit": ("速率限制", "低"),
    "throttle": ("节流配置", "低"),
    "max_upload": ("上传大小限制", "低"),
    "max_request": ("请求大小限制", "低"),
    "allowed_hosts": ("允许主机", "中"),
    "trusted_hosts": ("信任主机", "中"),
    "white_list": ("白名单", "低"),
    "black_list": ("黑名单", "低"),
}

# ============================================================
# 文件分类
# ============================================================

CONFIG_EXTENSIONS = {
    ".ini", ".yaml", ".yml", ".json", ".conf", ".cfg", ".env", ".toml",
    ".xml", ".properties", ".cnf", ".config", ".htaccess", ".htpasswd",
}

DEPLOY_EXTENSIONS = {
    ".dockerfile", ".dockerignore", ".gitignore", ".editorconfig",
    ".eslintrc", ".prettierrc", ".babelrc", ".stylelintrc",
}

SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".php",
    ".rb", ".c", ".cpp", ".cc", ".h", ".hpp", ".cs", ".swift",
    ".kt", ".rs", ".scala", ".m", ".mm", ".pl", ".pm", ".sh",
    ".bash", ".zsh", ".ps1", ".psm1", ".lua", ".r", ".sql",
    ".vue", ".svelte", ".asp", ".aspx", ".jsp", ".cshtml",
}

TEXT_EXTENSIONS = {
    ".html", ".htm", ".css", ".scss", ".sass", ".less",
    ".svg", ".twig", ".blade", ".ejs", ".pug", ".jade",
    ".md", ".markdown", ".txt", ".rst", ".csv", ".log",
}

SKIP_DIRS = {
    "node_modules", "vendor", ".git", ".svn", ".hg",
    "dist", "build", "__pycache__", ".idea", ".vscode",
    ".DS_Store", "target", "out", "bin", "obj",
    "cache", ".cache", "coverage", ".nyc_output",
    "bower_components", "packages", "lib", "third_party",
    "uploads", "storage", "logs", "tmp", "temp",
}

SKIP_FILES = {
    ".DS_Store", "Thumbs.db", "package-lock.json", "yarn.lock",
    "composer.lock", "Gemfile.lock", "poetry.lock", "Cargo.lock",
    "pnpm-lock.yaml", ".eslintcache", ".phpunit.result.cache",
}

# 技术栈检测特征
TECH_SIGNATURES = {
    "PHP": [".php", "composer.json", "artisan"],
    "Java": [".java", "pom.xml", "build.gradle", "build.gradle.kts"],
    "Python": [".py", "requirements.txt", "setup.py", "pyproject.toml", "Pipfile"],
    "JavaScript": [".js", "package.json"],
    "TypeScript": [".ts", ".tsx", "tsconfig.json"],
    "Go": [".go", "go.mod", "go.sum"],
    "C#": [".cs", ".csproj", ".sln", "packages.config"],
    "Ruby": [".rb", "Gemfile", "Rakefile"],
    "Rust": [".rs", "Cargo.toml"],
    "Kotlin": [".kt", "build.gradle.kts"],
    "Swift": [".swift", "Package.swift"],
    "C/C++": [".c", ".cpp", ".h", "CMakeLists.txt", "Makefile"],
    "Vue": [".vue", "nuxt.config.js"],
    "Shell": [".sh", ".bash", ".zsh"],
    "SQL": [".sql"],
}

# 框架检测
# v2.1: 移除过泛签名（"application"/"app"/"pages"/"routes"/"controllers"/"package.json"/
# "requirements.txt" 等单独出现不足以判定框架，是技术栈误报的主要来源）；
# 仅保留强特征；框架判定以 scan_uri.py FrameworkDetector（依赖清单+import采样）为主
FRAMEWORK_SIGNATURES = {
    "Laravel": ["artisan", "app/Http/Controllers", "routes/web.php"],
    "ThinkPHP": ["think", "route.php"],
    "Yii": ["yii", "config/web.php"],
    "Spring Boot": ["src/main/resources/application.properties", "src/main/resources/application.yml"],
    "Spring MVC": ["WEB-INF/web.xml", "dispatcher-servlet.xml"],
    "Django": ["manage.py"],
    "Next.js": ["next.config.js", "next.config.mjs", "next.config.ts"],
    "Nuxt.js": ["nuxt.config.js", "nuxt.config.ts"],
    "ASP.NET": ["Web.config", "Global.asax", "Startup.cs"],
    "Rails": ["config/routes.rb"],
}

# 中间件检测
MIDDLEWARE_SIGNATURES = {
    "Nginx": r"nginx",
    "Apache": r"apache|httpd",
    "Tomcat": r"tomcat|server\.xml",
    "MySQL": r"mysql|mysqli",
    "PostgreSQL": r"postgresql|psql",
    "Redis": r"redis",
    "MongoDB": r"mongodb",
    "RabbitMQ": r"rabbitmq|amqp",
    "Kafka": r"kafka",
    "Elasticsearch": r"elasticsearch|elastic",
    "Memcached": r"memcached|memcache",
    "Docker": r"docker|Dockerfile",
    "Docker Compose": r"docker-compose",
    "Kubernetes": r"kubernetes|k8s|deployment\.yaml",
    "Jenkins": r"jenkins|Jenkinsfile",
    "GitLab CI": r"gitlab-ci|\.gitlab-ci\.yml",
    "GitHub Actions": r"github.*workflow|\.github/workflows",
}

# 依赖文件映射
DEPENDENCY_FILES = {
    "composer.json": "PHP",
    "package.json": "JavaScript/Node.js",
    "requirements.txt": "Python",
    "Pipfile": "Python",
    "Pipfile.lock": "Python",
    "pyproject.toml": "Python",
    "pom.xml": "Java/Maven",
    "build.gradle": "Java/Gradle",
    "build.gradle.kts": "Java/Gradle",
    "go.mod": "Go",
    "Gemfile": "Ruby",
    "Gemfile.lock": "Ruby",
    "Cargo.toml": "Rust",
    "Cargo.lock": "Rust",
    "packages.config": "C#/NuGet",
    ".csproj": "C#",
    "Podfile": "Swift/iOS",
    "Podfile.lock": "Swift/iOS",
    "pubspec.yaml": "Dart/Flutter",
    "mix.exs": "Elixir",
}

# ============================================================
# 文件收集
# ============================================================

def collect_files(project_path, scope=None):
    """遍历项目目录，分类文件为 config/deploy/source/text"""
    project_path = os.path.abspath(project_path)
    config_files = []
    deploy_files = []
    source_files = []
    text_files = []
    total_files = 0
    all_files = []

    # 解析 scope 限制
    scope_dirs = None
    if scope:
        scope_dirs = [s.strip().lower() for s in scope.split(",") if s.strip()]

    for root, dirs, files in os.walk(project_path):
        # 跳过目录
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        # scope 过滤
        if scope_dirs:
            rel_root = os.path.relpath(root, project_path).replace("\\", "/").lower()
            if rel_root != "." and not any(
                rel_root == sd or rel_root.startswith(sd + "/") or rel_root.startswith(sd + "\\")
                for sd in scope_dirs
            ):
                continue

        for fname in files:
            if fname in SKIP_FILES:
                continue
            file_path = os.path.join(root, fname)
            ext = os.path.splitext(fname)[1].lower()
            rel_path = os.path.relpath(file_path, project_path).replace("\\", "/")

            # 也按文件名匹配（Dockerfile, .env 等无扩展名）
            fname_lower = fname.lower()

            if fname_lower == "dockerfile" or ext in DEPLOY_EXTENSIONS:
                deploy_files.append((rel_path, file_path))
            elif fname_lower in (".env", ".env.example", ".env.local", ".env.production", ".env.development", ".htaccess", ".htpasswd") or ext in CONFIG_EXTENSIONS:
                config_files.append((rel_path, file_path))
            elif ext in SOURCE_EXTENSIONS:
                source_files.append((rel_path, file_path))
            elif ext in TEXT_EXTENSIONS:
                text_files.append((rel_path, file_path))
            else:
                text_files.append((rel_path, file_path))

            total_files += 1
            all_files.append(rel_path)

    return {
        "config": config_files,
        "deploy": deploy_files,
        "source": source_files,
        "text": text_files,
        "total": total_files,
        "all": all_files,
    }

# ============================================================
# 凭据搜索
# ============================================================

def search_credentials_in_content(content, file_path):
    """搜索硬编码凭据 (v2.1: 凭据值不脱敏，直接输出原始字段)"""
    findings = []
    for pattern, desc, severity in CREDENTIAL_PATTERNS:
        for match in pattern.finditer(content):
            line_num = content[:match.start()].count('\n') + 1
            matched_text = match.group(0)
            value = match.group(1) if match.lastindex else matched_text
            findings.append({
                "type": desc,
                "severity": severity,
                "line": line_num,
                "matched": matched_text[:80],
                "value": value,
                "file": file_path,
            })
    return findings

def search_credentials_in_file(file_path, max_size=10*1024*1024):
    """在文件中搜索凭据，跳过二进制和大文件"""
    try:
        file_size = os.path.getsize(file_path)
        if file_size > max_size:
            return []
        if file_size == 0:
            return []
    except OSError:
        return []

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read()
    except Exception:
        return []

    rel_path = os.path.basename(file_path)
    return search_credentials_in_content(content, rel_path)

# ============================================================
# 配置风险搜索
# ============================================================

def search_config_risks(content, file_path):
    """搜索配置风险项"""
    findings = []
    for pattern, desc, severity in CONFIG_RISK_PATTERNS:
        for match in pattern.finditer(content):
            line_num = content[:match.start()].count('\n') + 1
            findings.append({
                "type": desc,
                "severity": severity,
                "line": line_num,
                "matched": match.group(0)[:80],
                "file": file_path,
            })

    content_lower = content.lower()
    for keyword, (desc, severity) in CONFIG_KEYWORD_RISKS.items():
        if keyword in content_lower:
            idx = content_lower.find(keyword)
            line_num = content[:idx].count('\n') + 1
            findings.append({
                "type": f"配置项 {keyword} ({desc})",
                "severity": severity,
                "line": line_num,
                "matched": f"发现 {keyword} 配置项",
                "file": file_path,
            })

    return findings

# ============================================================
# 技术栈检测
# ============================================================

def _framework_sig_match(sig, rel_path):
    """
    框架签名精确匹配 (v2.1 修复: 原子串匹配导致误报泛滥)

    原逻辑 `sig in f.lower()` 会把任何包含 "application" 的路径判为 ThinkPHP、
    任何包含 "routes" 的判为 Express、"pages"/"app" 判为 Next.js —— 几乎所有
    项目都同时命中这三个，导致报告技术栈恒为 "ThinkPHP, Next.js, Express"。

    新逻辑:
      - 含 "/" 的签名（如 "src/Controller"、"routes/web.php"）→ 路径前缀/全等匹配
      - 单段签名（如 "artisan"、"application"）→ 必须是独立的路径段（目录名或文件名）
    """
    p = rel_path.lower()
    if "/" in sig:
        return p == sig or p.startswith(sig + "/")
    return sig in p.split("/")


def detect_tech_stack(project_path, all_files):
    """检测项目技术栈和框架 (v2.1: 框架签名精确匹配，技术栈结论以 scan_uri.py 为准)"""
    project_path = os.path.abspath(project_path)
    techs = defaultdict(int)
    frameworks = []
    middlewares = []

    # 按扩展名统计
    for f in all_files:
        ext = os.path.splitext(f)[1].lower()
        for tech, sigs in TECH_SIGNATURES.items():
            if ext in sigs:
                techs[tech] += 1
                break

    # 检测框架（v2.1: 精确段匹配，见 _framework_sig_match）
    for fw_name, sigs in FRAMEWORK_SIGNATURES.items():
        for sig in sigs:
            if any(_framework_sig_match(sig, f) for f in all_files):
                frameworks.append(fw_name)
                break

    # 检测依赖文件
    dep_files = []
    for f in all_files:
        basename = os.path.basename(f).lower()
        if basename in DEPENDENCY_FILES:
            dep_files.append((basename, f))

    # 检测中间件
    middleware_found = set()
    for mw_name, pattern in MIDDLEWARE_SIGNATURES.items():
        for f in all_files:
            if re.search(pattern, f.lower()):
                middleware_found.add(mw_name)
                break

    # 也扫描配置文件内容中的中间件引用
    for f_rel, f_abs in collect_files(project_path)["config"]:
        try:
            with open(f_abs, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read().lower()
            for mw_name, pattern in MIDDLEWARE_SIGNATURES.items():
                if mw_name not in middleware_found and re.search(pattern, content):
                    middleware_found.add(mw_name)
        except Exception:
            pass

    # 排序：按文件数
    primary_tech = sorted(techs.items(), key=lambda x: x[1], reverse=True)
    primary_tech_name = primary_tech[0][0] if primary_tech else "未知"

    return {
        "primary": primary_tech_name,
        "techs": dict(primary_tech),
        "frameworks": list(set(frameworks)),
        "middlewares": sorted(middleware_found),
        "dep_files": dep_files,
    }

# ============================================================
# 摘要生成
# ============================================================

def _mask_value(value):
    """脱敏处理"""
    if len(value) > 6:
        return value[:3] + "***" + value[-3:]
    return "***"

def _summarize_config_risks(findings):
    """将配置风险按类别分组"""
    groups = defaultdict(list)
    for f in findings:
        groups[f["type"]].append(f)
    return dict(groups)

# ============================================================
# 报告生成
# ============================================================

def generate_report(project_path, audit_dir, collected, tech_info, credentials, config_risks, deploy_risks, source_creds):
    """生成 global_security_findings.md"""
    project_name = os.path.basename(project_path.rstrip("/\\")) or "project"

    # 去重凭据
    seen_creds = set()
    unique_creds = []
    for c in credentials:
        key = (c["type"], c["file"], c["line"], c.get("value", ""))
        if key not in seen_creds:
            seen_creds.add(key)
            unique_creds.append(c)

    # 去重配置风险
    seen_risks = set()
    unique_config_risks = []
    for r in config_risks:
        key = (r["type"], r["file"], r["line"])
        if key not in seen_risks:
            seen_risks.add(key)
            unique_config_risks.append(r)

    # 去重部署风险
    seen_deploy = set()
    unique_deploy_risks = []
    for r in deploy_risks:
        key = (r["type"], r["file"], r["line"])
        if key not in seen_deploy:
            seen_deploy.add(key)
            unique_deploy_risks.append(r)

    # 凭据按严重度分组
    high_creds = [c for c in unique_creds if c["severity"] == "高"]
    medium_creds = [c for c in unique_creds if c["severity"] == "中"]
    low_creds = [c for c in unique_creds if c["severity"] == "低"]

    # 配置风险按严重度分组
    high_risk = [r for r in unique_config_risks if r["severity"] == "高"]
    medium_risk = [r for r in unique_config_risks if r["severity"] == "中"]
    low_risk = [r for r in unique_config_risks if r["severity"] == "低"]

    # 汇总统计
    total_creds = len(unique_creds)
    total_risks = len(unique_config_risks) + len(unique_deploy_risks)
    high_total = len(high_creds) + len(high_risk)

    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    # 构建报告
    lines = []
    lines.append(f"# 全局安全发现 — {project_name}")
    lines.append("")
    lines.append(f"**审计时间**: {now}  ")
    lines.append(f"**审计工具**: audit_config.py v2.0 (脚本化全局配置审计)  ")
    lines.append(f"**项目路径**: {project_path}  ")
    lines.append("")
    lines.append("---")
    lines.append("")

    # === 1. 技术栈画像 ===
    lines.append("## 1. 项目技术栈画像")
    lines.append("")
    lines.append("| 项目 | 内容 |")
    lines.append("|------|------|")
    lines.append(f"| 项目名称 | {project_name} |")
    lines.append(f"| 主要语言 | {tech_info['primary']} |")
    lines.append(f"| 检测框架 | {', '.join(tech_info['frameworks']) if tech_info['frameworks'] else '未检测到已知框架'} |")
    lines.append(f"| 文件总数 | {collected['total']} |")
    lines.append(f"| 配置文件 | {len(collected['config'])} |")
    lines.append(f"| 源码文件 | {len(collected['source'])} |")
    lines.append(f"| 部署文件 | {len(collected['deploy'])} |")
    lines.append("")

    # 技术栈详情
    if tech_info["techs"]:
        lines.append("### 技术栈分布")
        lines.append("")
        lines.append("| 语言/技术 | 文件数 |")
        lines.append("|-----------|--------|")
        for tech, count in sorted(tech_info["techs"].items(), key=lambda x: x[1], reverse=True):
            lines.append(f"| {tech} | {count} |")
        lines.append("")

    # === 中间件清单 ===
    if tech_info["middlewares"]:
        lines.append("## 中间件清单")
        lines.append("")
        lines.append("| 中间件名称 | 类型 | 版本 | 说明 |")
        lines.append("|----------|------|------|------|")
        for mw in tech_info["middlewares"]:
            mw_type = ""
            if mw in ("Nginx", "Apache", "Tomcat"):
                mw_type = "Web服务器"
            elif mw in ("MySQL", "PostgreSQL", "MongoDB", "Redis", "Memcached", "Elasticsearch"):
                mw_type = "数据库/存储"
            elif mw in ("RabbitMQ", "Kafka"):
                mw_type = "消息队列"
            elif mw in ("Docker", "Docker Compose", "Kubernetes"):
                mw_type = "容器/编排"
            elif mw in ("Jenkins", "GitLab CI", "GitHub Actions"):
                mw_type = "CI/CD"
            lines.append(f"| {mw} | {mw_type} | 待确认 | 从配置文件中检测到 |")
        lines.append("")

    # === 配置文件安全检查 ===
    lines.append("## 2. 配置文件安全检查")
    lines.append("")

    # 2.1 数据库配置
    lines.append("### 数据库配置")
    lines.append("")
    db_risks = [r for r in unique_config_risks if "数据库" in r["type"] or "连接" in r["type"]]
    if db_risks:
        lines.append("| 检查项 | 当前值 | 风险说明 | 位置 |")
        lines.append("|--------|--------|----------|------|")
        for r in db_risks:
            lines.append(f"| {r['type']} | {r.get('matched', '')[:60]} | 硬编码数据库凭据 | {r['file']}:{r['line']} |")
    else:
        lines.append("未发现数据库配置相关的硬编码凭据。")
    lines.append("")

    # 2.2 加密与密钥
    lines.append("### 加密与密钥")
    lines.append("")
    key_risks = [r for r in unique_config_risks if "密钥" in r["type"] or "API" in r["type"] or "Key" in r["type"] or "Token" in r["type"]]
    if key_risks:
        lines.append("| 检查项 | 当前值 | 风险说明 | 位置 |")
        lines.append("|--------|--------|----------|------|")
        for r in key_risks:
            lines.append(f"| {r['type']} | {r.get('matched', '')[:60]} | 密钥硬编码 | {r['file']}:{r['line']} |")
    else:
        lines.append("未发现密钥硬编码。")
    lines.append("")

    # 2.3 CORS
    lines.append("### CORS")
    lines.append("")
    cors_risks = [r for r in unique_config_risks if "CORS" in r["type"]]
    if cors_risks:
        lines.append("| 检查项 | 当前值 | 风险说明 | 位置 |")
        lines.append("|--------|--------|----------|------|")
        for r in cors_risks:
            lines.append(f"| {r['type']} | {r.get('matched', '')[:60]} | CORS配置不安全 | {r['file']}:{r['line']} |")
    else:
        lines.append("未发现CORS配置风险。")
    lines.append("")

    # 2.4 Debug
    lines.append("### Debug")
    lines.append("")
    debug_risks = [r for r in unique_config_risks if "DEBUG" in r["type"] or "debug" in r["type"].lower()]
    if debug_risks:
        lines.append("| 检查项 | 当前值 | 风险说明 | 位置 |")
        lines.append("|--------|--------|----------|------|")
        for r in debug_risks:
            lines.append(f"| {r['type']} | {r.get('matched', '')[:60]} | 生产环境开启DEBUG模式 | {r['file']}:{r['line']} |")
    else:
        lines.append("未发现DEBUG模式开启。")
    lines.append("")

    # 2.5 安全响应头
    lines.append("### 安全响应头")
    lines.append("")
    sec_header_risks = [r for r in unique_config_risks if any(kw in r["type"] for kw in ["HSTS", "CSP", "x_frame", "frame", "XSS", "Content-Type"] if isinstance(kw, str))]
    if sec_header_risks:
        lines.append("| 检查项 | 当前值 | 风险说明 | 位置 |")
        lines.append("|--------|--------|----------|------|")
        for r in sec_header_risks:
            lines.append(f"| {r['type']} | {r.get('matched', '')[:60]} | 安全响应头配置问题 | {r['file']}:{r['line']} |")
    else:
        lines.append("未发现安全响应头配置问题（HSTS/CSP/X-Frame-Options等需结合实际部署验证）。")
    lines.append("")

    # 2.6 Session
    lines.append("### Session")
    lines.append("")
    session_risks = [r for r in unique_config_risks if "Session" in r["type"] or "SameSite" in r["type"]]
    if session_risks:
        lines.append("| 检查项 | 当前值 | 风险说明 | 位置 |")
        lines.append("|--------|--------|----------|------|")
        for r in session_risks:
            lines.append(f"| {r['type']} | {r.get('matched', '')[:60]} | Session安全配置问题 | {r['file']}:{r['line']} |")
    else:
        lines.append("未发现Session安全配置问题。")
    lines.append("")

    # 2.7 Cookie
    lines.append("### Cookie")
    lines.append("")
    cookie_risks = [r for r in unique_config_risks if "Cookie" in r["type"] or "cookie" in r["type"].lower()]
    if cookie_risks:
        lines.append("| 检查项 | 当前值 | 风险说明 | 位置 |")
        lines.append("|--------|--------|----------|------|")
        for r in cookie_risks:
            lines.append(f"| {r['type']} | {r.get('matched', '')[:60]} | Cookie安全配置问题 | {r['file']}:{r['line']} |")
    else:
        lines.append("未发现Cookie安全配置问题。")
    lines.append("")

    # === 3. 认证中间件分析 ===
    lines.append("## 3. 认证中间件分析")
    lines.append("")
    lines.append("### 豁免路径清单")
    lines.append("")
    lines.append("| 路径 | 豁免条件 | 影响范围 | 说明 |")
    lines.append("|------|----------|----------|------|")
    lines.append("| 未扫描 | 脚本化审计不分析认证逻辑 | 待Step 3 URI审计分析 | 此项需由子Agent逐接口分析 |")
    lines.append("")
    lines.append("### 覆盖缺口")
    lines.append("")
    lines.append("| 缺口描述 | 风险等级 | 建议 |")
    lines.append("|----------|----------|------|")
    lines.append("| 未扫描 | 未知 | 待Step 3 URI审计分析 |")
    lines.append("")

    # === 4. 硬编码敏感信息 ===
    lines.append("## 4. 硬编码敏感信息")
    lines.append("")

    if unique_creds:
        lines.append("| 凭据类型 | 位置 | 严重度 | 值 |")
        lines.append("|----------|------|--------|--------|")
        for c in sorted(unique_creds, key=lambda x: (0 if x["severity"] == "高" else 1 if x["severity"] == "中" else 2)):
            lines.append(f"| {c['type']} | {c['file']}:{c['line']} | {c['severity']} | {c.get('value', c.get('matched', '')[:30])} |")
    else:
        lines.append("未发现硬编码凭据。")
    lines.append("")

    # === 5. 部署安全 ===
    lines.append("## 5. 部署安全")
    lines.append("")
    if unique_deploy_risks:
        lines.append("| 风险项 | 位置 | 严重度 | 说明 |")
        lines.append("|--------|------|--------|------|")
        for r in unique_deploy_risks:
            lines.append(f"| {r['type']} | {r['file']}:{r['line']} | {r['severity']} | {r.get('matched', '')[:60]} |")
    else:
        lines.append("未发现部署安全风险。")
    lines.append("")

    # === 6. 高危依赖 ===
    lines.append("## 6. 高危依赖")
    lines.append("")
    if tech_info["dep_files"]:
        lines.append("| 依赖名 | 版本 | CVE | 严重度 | 描述 |")
        lines.append("|--------|------|-----|--------|------|")
        lines.append("| 待扫描 | - | - | - | 依赖版本已知漏洞扫描需引入SCA工具，当前版本仅列出依赖文件 |")
    else:
        lines.append("未检测到依赖管理文件。")
    lines.append("")

    if tech_info["dep_files"]:
        lines.append("### 依赖文件清单")
        lines.append("")
        lines.append("| 文件 | 语言/生态 |")
        lines.append("|------|----------|")
        for dep_name, dep_path in tech_info["dep_files"]:
            lang = DEPENDENCY_FILES.get(dep_name, "未知")
            lines.append(f"| {dep_path} | {lang} |")
        lines.append("")

    # === 7. 其他安全发现 ===
    lines.append("## 7. 其他安全发现")
    lines.append("")
    lines.append("| 发现项 | 描述 | 位置 |")
    lines.append("|--------|------|------|")
    lines.append("| 无 | 脚本化审计未发现其他配置层面的安全风险 | - |")
    lines.append("")

    # === 汇总统计 ===
    lines.append("---")
    lines.append("")
    lines.append("## 汇总统计")
    lines.append("")
    lines.append("| 指标 | 数值 |")
    lines.append("|------|------|")
    lines.append(f"| 扫描文件总数 | {collected['total']} |")
    lines.append(f"| 配置文件 | {len(collected['config'])} |")
    lines.append(f"| 源码文件 | {len(collected['source'])} |")
    lines.append(f"| 部署文件 | {len(collected['deploy'])} |")
    lines.append(f"| 硬编码凭据 | {total_creds} (高:{len(high_creds)} 中:{len(medium_creds)} 低:{len(low_creds)}) |")
    lines.append(f"| 配置风险 | {total_risks} (高:{len(high_risk)} 中:{len(medium_risk)} 低:{len(low_risk)}) |")
    lines.append(f"| 检测框架 | {', '.join(tech_info['frameworks']) if tech_info['frameworks'] else '未检测到'} |")
    lines.append(f"| 检测中间件 | {len(tech_info['middlewares'])} 个 |")
    lines.append("")

    report_path = os.path.join(audit_dir, "global_security_findings.md")
    with open(report_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))

    return report_path

# ============================================================
# 主流程
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="脚本化全局配置安全审计 v2.0")
    parser.add_argument("--project", required=True, help="项目路径")
    parser.add_argument("--audit-dir", required=True, help="审计输出目录")
    parser.add_argument("--scope", help="仅扫描指定子目录（逗号分隔，如 src,config）")
    parser.add_argument("--max-file-size", type=int, default=10, help="最大文件大小(MB)，默认10MB")
    args = parser.parse_args()

    project_path = os.path.abspath(args.project)
    audit_dir = os.path.abspath(args.audit_dir)
    max_size = args.max_file_size * 1024 * 1024

    os.makedirs(audit_dir, exist_ok=True)

    print(f"=== 全局配置安全审计 v2.0 ===")
    print(f"项目路径: {project_path}")
    print(f"审计目录: {audit_dir}")
    print()

    # [1/4] 收集文件
    print("[1/4] 收集项目文件...")
    collected = collect_files(project_path, args.scope)
    print(f"  配置文件: {len(collected['config'])}")
    print(f"  部署文件: {len(collected['deploy'])}")
    print(f"  源码文件: {len(collected['source'])}")
    print(f"  文本文件: {len(collected['text'])}")
    print(f"  总计: {collected['total']} 个文件")
    print()

    # [2/4] 检测技术栈
    print("[2/4] 检测技术栈...")
    tech_info = detect_tech_stack(project_path, collected["all"])
    print(f"  主要语言: {tech_info['primary']}")
    print(f"  检测框架: {', '.join(tech_info['frameworks']) if tech_info['frameworks'] else '无'}")
    print(f"  检测中间件: {len(tech_info['middlewares'])} 个")
    print(f"  依赖文件: {len(tech_info['dep_files'])} 个")
    print()

    # [3/4] 审计配置和部署文件
    print("[3/4] 审计配置和部署文件...")

    all_credentials = []
    all_config_risks = []
    all_deploy_risks = []

    # 审计配置文件
    for rel_path, abs_path in collected["config"]:
        try:
            file_size = os.path.getsize(abs_path)
            if file_size > max_size:
                continue
            with open(abs_path, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read()

            # 搜索凭据
            creds = search_credentials_in_content(content, rel_path)
            for c in creds:
                c["file"] = rel_path
            all_credentials.extend(creds)

            # 搜索配置风险
            risks = search_config_risks(content, rel_path)
            for r in risks:
                r["file"] = rel_path
            all_config_risks.extend(risks)

        except Exception as e:
            pass

    # 审计部署文件
    for rel_path, abs_path in collected["deploy"]:
        try:
            file_size = os.path.getsize(abs_path)
            if file_size > max_size:
                continue
            with open(abs_path, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read()

            # 部署文件主要搜索凭据和关键风险
            creds = search_credentials_in_content(content, rel_path)
            for c in creds:
                c["file"] = rel_path
            all_credentials.extend(creds)

            risks = search_config_risks(content, rel_path)
            for r in risks:
                r["file"] = rel_path
            all_deploy_risks.extend(risks)

        except Exception:
            pass

    print(f"  配置文件凭据: {len([c for c in all_credentials if c['file'] in dict(collected['config'])])}")
    print(f"  配置风险项: {len(all_config_risks)}")
    print(f"  部署风险项: {len(all_deploy_risks)}")
    print()

    # [4/4] 源码凭据 grep 扫描
    print("[4/4] 源码凭据 grep 扫描...")
    source_creds = []

    # 对源码文件进行 grep 扫描（只搜凭据，不搜配置风险）
    source_ext_groups = defaultdict(list)
    for rel_path, abs_path in collected["source"]:
        ext = os.path.splitext(rel_path)[1].lower()
        source_ext_groups[ext].append(abs_path)

    processed = 0
    total_source = len(collected["source"])
    for rel_path, abs_path in collected["source"]:
        creds = search_credentials_in_file(abs_path, max_size)
        for c in creds:
            c["file"] = rel_path
        source_creds.extend(creds)
        processed += 1
        if processed % 500 == 0:
            print(f"  进度: {processed}/{total_source}")

    all_credentials.extend(source_creds)
    print(f"  源码凭据: {len(source_creds)}")
    print()

    # 生成报告
    print("[*] 生成 global_security_findings.md ...")
    report_path = generate_report(
        project_path, audit_dir, collected, tech_info,
        all_credentials, all_config_risks, all_deploy_risks, source_creds
    )

    high_creds = len([c for c in all_credentials if c["severity"] == "高"])
    medium_creds = len([c for c in all_credentials if c["severity"] == "中"])
    high_cfg = len([r for r in all_config_risks + all_deploy_risks if r["severity"] == "高"])

    print()
    print(f"=== 审计完成 ===")
    print(f"扫描文件: {collected['total']} 个")
    print(f"硬编码凭据: {len(all_credentials)} (高:{high_creds} 中:{medium_creds})")
    print(f"配置风险: {len(all_config_risks) + len(all_deploy_risks)} (高:{high_cfg})")
    print(f"报告: {report_path}")

if __name__ == "__main__":
    main()