#!/usr/bin/env python3
"""
web-code-audit/scripts/scan_uri.py
通用URI全量扫描脚本 - 支持多语言多框架

使用方法:
    python scan_uri.py --project /path/to/project --output uri_checklist.json

支持的框架:
    PHP:   Laravel, ThinkPHP, Symfony, CodeIgniter, Yii
    Java:  Spring MVC, Spring Boot, JAX-RS, Play
    Python: Django, Flask, FastAPI, Tornado, Sanic, Bottle, AioHTTP
    Node.js: Express, Koa, NestJS, Fastify, Hapi
    Go:    Gin, Echo, Fiber, Beego
    C#/.NET: ASP.NET Core, ASP.NET MVC
    Ruby:  Rails, Sinatra
    Rust:  Axum, Actix-web

输出格式:
    {
        "project_name": "...",
        "tech_stack": "...",
        "total_uris": 0,
        "modules": {"ADM": 50, "HOME": 30},
        "entries": [
            {
                "uri_id": "ADM-001",
                "method": "GET/POST",
                "request_uri": "Admin/login",
                "file_path": "application/admin/controller/Admin.php",
                "line_number": 104,
                "function_name": "login",
                "parameters": [{"name": "username", "source": "Form"}],
                "auth_required": "无需认证",
                "module": "ADM"
            }
        ]
    }
"""

import os
import re
import json
import argparse
from pathlib import Path
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Optional, Callable, Type
from datetime import datetime
import sys

# ============================================================
# 数据结构
# ============================================================

@dataclass
class UriEntry:
    uri_id: str           # 唯一标识符，如 ADM-001
    method: str           # HTTP方法: GET/POST/PUT/DELETE/等
    request_uri: str     # 请求路径: module/controller/action
    file_path: str       # 入口文件路径
    line_number: int      # 函数定义行号
    function_name: str    # 函数/方法名
    parameters: List[Dict] = field(default_factory=list)  # [{"name": "id", "source": "Query"}]
    auth_required: str = "需登录"  # 无需认证/需登录/需管理员
    module: str = ""      # 模块名: ADM/HOME/USR/API

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class ScanResult:
    project_name: str
    tech_stack: str
    total_uris: int = 0
    modules: Dict[str, int] = field(default_factory=dict)
    entries: List[Dict] = field(default_factory=list)
    scan_time: str = ""
    framework_detected: str = ""
    scanner_version: str = "3.2.0"

    def to_dict(self) -> Dict:
        return asdict(self)


# ============================================================
# 框架检测器
# ============================================================

class FrameworkDetector:
    """自动检测项目使用的框架"""

    # 检测指标: 框架名 -> [检测文件/目录列表]
    INDICATORS: Dict[str, List[str]] = {
        # PHP
        "Laravel": ["artisan", "app/Http/Controllers", "routes/web.php"],
        "ThinkPHP": ["think", "application/", "route.php"],
        "Symfony": ["composer.json", "src/Controller", "config/routes.yaml"],
        "CodeIgniter": ["application/controllers", "system/"],
        "Yii2": ["controllers/", "models/", "config/web.php"],
        # Java
        "Spring Boot": ["pom.xml", "src/main/java", "src/main/resources"],
        "Spring MVC": ["web.xml", "src/main/webapp"],
        "JAX-RS": ["javax.ws.rs", "jakarta.ws.rs"],
        # Python
        "Django": ["manage.py", "settings.py", "urls.py"],
        "Flask": ["app.py", "requirements.txt"],
        "FastAPI": ["main.py", "__init__.py"],
        "Tornado": ["tornado", "ioloop"],
        "Sanic": ["sanic", "Sanic"],
        # Node.js
        "Express": ["package.json", "app.js", "routes/"],
        "NestJS": ["nest-cli.json", "@Controller"],
        "Koa": ["app.js", "routes/"],
        "Fastify": ["fastify", "Fastify"],
        # Go
        "Gin": ["go.mod", "main.go"],
        "Echo": ["go.mod", "main.go"],
        "Fiber": ["go.mod", "main.go"],
        # C#
        "ASP.NET Core": ["*.csproj", "Program.cs", "Controllers/"],
        # Ruby
        "Rails": ["Gemfile", "config/routes.rb", "app/controllers"],
        "Sinatra": ["Gemfile", "sinatra"],
        # Rust
        "Actix-web": ["Cargo.toml", "src/main.rs"],
        "Axum": ["Cargo.toml", "src/main.rs"],
        # Python custom frameworks
        "xnote": ["xurls", "xnote"],  # xnote 框架使用 xurls = (...) 路由定义
    }

    # Python 框架 import 特征（采样检测；v3.2 修复: requirements.txt 不再直接判定 Flask）
    PY_FRAMEWORK_IMPORTS: Dict[str, "re.Pattern"] = {
        "FastAPI": re.compile(r'^\s*(?:from\s+fastapi\b|import\s+fastapi\b)', re.MULTILINE),
        "Tornado": re.compile(r'^\s*(?:from\s+tornado\b|import\s+tornado\b)', re.MULTILINE),
        "Sanic":   re.compile(r'^\s*(?:from\s+sanic\b|import\s+sanic\b)', re.MULTILINE),
        "Django":  re.compile(r'^\s*(?:from\s+django\b|import\s+django\b)', re.MULTILINE),
        "Flask":   re.compile(r'^\s*(?:from\s+flask\b|import\s+flask\b)', re.MULTILINE),
    }

    # requirements.txt 内容回退映射（仅在 import 采样无命中时使用）
    PY_FRAMEWORK_REQUIREMENTS = {
        "django": "Django",
        "fastapi": "FastAPI",
        "flask": "Flask",
        "tornado": "Tornado",
        "sanic": "Sanic",
    }

    @classmethod
    def detect(cls, project_path: Path) -> str:
        """
        检测项目框架 (v3.2: 强特征优先，依赖清单只作兜底)

        检测顺序:
            1. composer.json / package.json（清单内容 + 强特征，最可靠）
            2. Python: 采样 .py 文件 import 特征（修复 requirements.txt 无条件判 Flask
               导致 Django/FastAPI/Tornado 项目路由全漏的问题）
            3. go.mod / Cargo.toml / Gemfile: 清单存在时进一步看 import/依赖内容
            4. Java: pom.xml / build.gradle，区分 Spring 与 JAX-RS
            5. 目录结构特征
            6. xnote 检测

        Returns:
            框架名称字符串，未识别则返回 "Unknown"
        """
        project_path = Path(project_path)

        # --- 1. PHP / Node 清单 ---
        if (project_path / "composer.json").exists():
            fw = cls._detect_php_framework(project_path)
            if fw:
                return fw
        if (project_path / "package.json").exists():
            fw = cls._detect_node_framework(project_path)
            if fw:
                return fw

        # --- 2. Python 框架（import 采样 > requirements.txt 内容） ---
        py_fw = cls._detect_python_framework(project_path)
        if py_fw:
            return py_fw

        # --- 3. Go / Rust / Ruby ---
        if (project_path / "go.mod").exists():
            return cls._detect_go_framework(project_path)
        if (project_path / "Cargo.toml").exists():
            return cls._detect_rust_framework(project_path)
        if (project_path / "Gemfile").exists():
            return cls._detect_ruby_framework(project_path)

        # --- 4. Java（pom.xml / build.gradle 可能在根目录，也可能在聚合 Maven/Gradle 项目的子模块）---
        if (project_path / "pom.xml").exists() or \
           (project_path / "build.gradle").exists() or \
           (project_path / "build.gradle.kts").exists() or \
           any(project_path.rglob("pom.xml")) or \
           any(project_path.rglob("build.gradle")) or \
           any(project_path.rglob("build.gradle.kts")):
            return cls._detect_java_framework(project_path)

        # --- 5. 基于目录结构检测 ---
        if (project_path / "app" / "Http" / "Controllers").exists():
            return "Laravel"
        if (project_path / "application").exists():
            return "ThinkPHP"
        if (project_path / "app").exists() and (project_path / "manage.py").exists():
            return "Django"
        if (project_path / "src" / "main" / "resources").exists():
            return "Spring Boot"

        # --- 6. xnote 框架检测: 搜索 .py 文件中是否包含 xurls 路由定义 ---
        if cls._detect_xnote(project_path):
            return "xnote"

        return "Unknown"

    @classmethod
    def _detect_php_framework(cls, project_path: Path) -> Optional[str]:
        """检测PHP具体框架"""
        composer_file = project_path / "composer.json"
        if not composer_file.exists():
            return "PHP"  # 通用PHP

        try:
            content = json.loads(composer_file.read_text(encoding='utf-8'))
            require = content.get("require", {})

            if "laravel/framework" in require:
                return "Laravel"
            if "topthink/framework" in require:
                return "ThinkPHP"
            if "symfony/framework-bundle" in require:
                return "Symfony"
            if "codeigniter/framework" in require:
                return "CodeIgniter"
            if "yiisoft/yii2" in require:
                return "Yii2"

            return "PHP"
        except:
            return "PHP"

    @classmethod
    def _detect_node_framework(cls, project_path: Path) -> Optional[str]:
        """检测Node.js具体框架"""
        package_file = project_path / "package.json"
        if not package_file.exists():
            return "Node.js"

        try:
            content = json.loads(package_file.read_text(encoding='utf-8'))
            dependencies = {**content.get("dependencies", {}), **content.get("devDependencies", {})}

            if "@nestjs/core" in dependencies:
                return "NestJS"
            if "fastify" in dependencies:
                return "Fastify"
            if "express" in dependencies:
                return "Express"
            if "koa" in dependencies:
                return "Koa"

            return "Node.js"
        except:
            return "Node.js"

    # Python 框架采样检测的排除目录
    _PY_DETECT_EXCLUDE = {
        "venv", ".venv", "env", "node_modules", "vendor", ".git",
        "__pycache__", "build", "dist", "test", "tests", "migrations",
    }

    @classmethod
    def _detect_python_framework(cls, project_path: Path) -> Optional[str]:
        """
        采样 .py 文件的 import 语句检测 Python Web 框架。

        采样上限 500 个文件，按命中文件数取最多者（避免 Django 项目中
        夹杂的零星 flask 脚本导致误判）。manage.py 是 Django 决定性特征。
        无 import 命中时回退到 requirements.txt 内容匹配。
        """
        # manage.py 是 Django 的决定性特征
        if (project_path / "manage.py").exists():
            return "Django"

        counts = {fw: 0 for fw in cls.PY_FRAMEWORK_IMPORTS}
        sampled = 0
        has_py = False
        for py_file in project_path.rglob("*.py"):
            rel_parts = py_file.relative_to(project_path).parts
            if any(p in cls._PY_DETECT_EXCLUDE for p in rel_parts):
                continue
            has_py = True
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for fw, pat in cls.PY_FRAMEWORK_IMPORTS.items():
                if pat.search(content):
                    counts[fw] += 1
            sampled += 1
            if sampled >= 500:
                break

        if sampled > 0 or has_py:
            best = max(counts, key=lambda k: counts[k])
            if counts[best] > 0:
                return best

        # 回退: requirements.txt 内容匹配（不再无条件判 Flask）
        req = project_path / "requirements.txt"
        if req.exists():
            try:
                text = req.read_text(encoding="utf-8", errors="ignore").lower()
                for pkg, fw in cls.PY_FRAMEWORK_REQUIREMENTS.items():
                    if re.search(rf'^\s*{pkg}\b', text, re.MULTILINE):
                        return fw
            except Exception:
                pass
        return None

    @classmethod
    def _detect_go_framework(cls, project_path: Path) -> str:
        """go.mod 只表明是 Go 项目；采样 .go 文件头部 import 区分 Gin/Echo/Fiber/Beego"""
        pats = {
            "Gin":   re.compile(r'"github\.com/gin-gonic/gin"'),
            "Echo":  re.compile(r'"github\.com/labstack/echo'),
            "Fiber": re.compile(r'"github\.com/gofiber/fiber'),
            "Beego": re.compile(r'"github\.com/beego/beego'),
        }
        sampled = 0
        for go_file in project_path.rglob("*.go"):
            sampled += 1
            if sampled > 300:
                break
            try:
                head = "\n".join(go_file.read_text(encoding="utf-8", errors="ignore").split("\n")[:40])
            except Exception:
                continue
            for fw, pat in pats.items():
                if pat.search(head):
                    return fw
        return "Gin"  # 默认（Gin 路由正则较通用，可兜底 net/http mux.HandleFunc）

    @classmethod
    def _detect_rust_framework(cls, project_path: Path) -> str:
        """Cargo.toml 依赖内容区分 Actix-web / Axum（原逻辑无条件判 Actix-web）"""
        try:
            text = (project_path / "Cargo.toml").read_text(encoding="utf-8", errors="ignore")
            if re.search(r'^\s*axum\s*=', text, re.MULTILINE):
                return "Axum"
            if re.search(r'^\s*actix-web\s*=', text, re.MULTILINE):
                return "Actix-web"
        except Exception:
            pass
        return "Actix-web"

    @classmethod
    def _detect_ruby_framework(cls, project_path: Path) -> str:
        """Gemfile 依赖内容区分 Rails / Sinatra（原逻辑无条件判 Rails）"""
        try:
            text = (project_path / "Gemfile").read_text(encoding="utf-8", errors="ignore")
            if re.search(r"['\"]sinatra['\"]", text):
                return "Sinatra"
        except Exception:
            pass
        return "Rails"

    @classmethod
    def _detect_java_framework(cls, project_path: Path) -> str:
        """区分 Spring 与 JAX-RS：采样 .java 文件 import 区"""
        sampled = 0
        for java_file in project_path.rglob("*.java"):
            sampled += 1
            if sampled > 300:
                break
            try:
                head = java_file.read_text(encoding="utf-8", errors="ignore")[:2000]
            except Exception:
                continue
            if "javax.ws.rs" in head or "jakarta.ws.rs" in head:
                return "JAX-RS"
        return "Spring Boot"

    @classmethod
    def get_supported_frameworks(cls) -> List[str]:
        """获取所有支持的框架列表"""
        return list(cls.INDICATORS.keys())

    @classmethod
    def _detect_xnote(cls, project_path: Path) -> bool:
        """
        检测项目是否使用 xnote 框架。

        特征: .py 文件中包含 xurls = (...) 路由定义。
        采样检测前 200 个 .py 文件以提高性能。
        """
        count = 0
        max_samples = 200
        for py_file in project_path.rglob("*.py"):
            # 排除目录
            exclude_dirs = {"vendor", "node_modules", ".git", "__pycache__",
                           ".idea", ".vscode", "dist", "build", "test", "tests",
                           "venv", ".venv", "env", "migrations"}
            rel = str(py_file.relative_to(project_path))
            parts = rel.replace("\\", "/").split("/")
            if any(p in exclude_dirs for p in parts):
                continue

            try:
                content = py_file.read_text(encoding='utf-8', errors='ignore')
                if re.search(r'^\s*xurls\s*=', content, re.MULTILINE):
                    return True
            except Exception:
                pass

            count += 1
            if count >= max_samples:
                break

        return False


# ============================================================
# URI扫描器基类
# ============================================================

class BaseUriScanner:
    """
    URI扫描器基类

    扩展方式:
        1. 继承此类
        2. 实现 scan() 方法
        3. 在 SCANNERS 字典中注册

    示例:
        class MyFrameworkScanner(BaseUriScanner):
            def scan(self) -> List[UriEntry]:
                # 扫描逻辑
                return self.entries
    """

    # HTTP方法列表
    HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]

    def __init__(self, project_path: Path):
        self.project_path = Path(project_path)
        self.entries: List[UriEntry] = []
        self._uri_counters: Dict[str, int] = {}  # 每个模块的计数器

    @staticmethod
    def _normalize_path(path: str) -> str:
        """
        确保路径以 / 开头（统一格式），同时清理多余斜杠。

        Args:
            path: 原始路径，如 "Admin/login" 或 "/admin/login"

        Returns:
            规范化后的路径，如 "/Admin/login"
        """
        if not path:
            return path
        # 确保前导斜杠
        if not path.startswith('/'):
            path = '/' + path
        # 清理多余斜杠
        path = re.sub(r'/+', '/', path)
        # 确保不以 / 结尾（除非是根路径）
        if path != '/' and path.endswith('/'):
            path = path.rstrip('/')
        return path

    @staticmethod
    def _strip_comments(lines: List[str], language: str = "python") -> List[str]:
        """
        去除注释行和行内注释，返回纯净的代码行。

        Args:
            lines: 源代码行列表
            language: 语言类型 (python, php, java, js, go, csharp, ruby)

        Returns:
            过滤后的代码行列表
        """
        comment_rules = {
            "python":  (r'#', None),           # # 行注释，无块注释
            "php":     (r'//|#', r'/\*.*?\*/'), # // 和 # 行注释，/* */ 块注释
            "java":    (r'//', r'/\*.*?\*/'),  # // 行注释，/* */ 块注释
            "js":      (r'//', r'/\*.*?\*/'),  # // 行注释，/* */ 块注释
            "go":      (r'//', r'/\*.*?\*/'),  # // 行注释，/* */ 块注释
            "csharp":  (r'//', r'/\*.*?\*/'),  # // 行注释，/* */ 块注释
            "ruby":    (r'#', r'=begin.*?=end'), # # 行注释，=begin/=end 块注释
        }

        line_comment, block_comment = comment_rules.get(language, (r'#', None))

        clean_lines = []
        for line in lines:
            stripped = line.strip()

            # 跳过空行
            if not stripped:
                continue

            # 跳过纯注释行
            if re.match(rf'^\s*({line_comment})', line):
                continue

            # 去除行内注释（保留注释前的代码）
            if block_comment:
                line = re.sub(block_comment, '', line, flags=re.DOTALL)
            line = re.sub(rf'\s*{line_comment}.*$', '', line)

            if line.strip():
                clean_lines.append(line)

        return clean_lines

    def scan(self) -> List[UriEntry]:
        """
        执行扫描（子类必须实现）

        Returns:
            扫描到的所有URI条目列表
        """
        raise NotImplementedError("子类必须实现scan()方法")

    def next_uri_id(self, module: str) -> str:
        """
        生成下一个URI ID

        Args:
            module: 模块前缀，如 ADM, HOME

        Returns:
            格式化ID，如 ADM-001
        """
        if module not in self._uri_counters:
            self._uri_counters[module] = 0

        self._uri_counters[module] += 1
        return f"{module}-{self._uri_counters[module]:03d}"

    def add_entry(self, entry: UriEntry):
        """添加一个URI条目"""
        self.entries.append(entry)

    def extract_params_from_signature(self, signature: str) -> List[Dict]:
        """
        从函数签名中提取参数

        Args:
            signature: 函数参数字符串，如 "$id, $name"

        Returns:
            参数列表，如 [{"name": "id", "source": "Query"}, ...]
        """
        params = []

        # 通用PHP风格参数
        php_params = re.findall(r'\$([a-zA-Z_][a-zA-Z0-9_]*)', signature)
        for p in php_params:
            if p not in ["request", "response", "app", "model"]:
                params.append({"name": p, "source": "Query/Form"})

        # Python风格参数: 按逗号切分后取每段首标识符（v3.2 修复）
        #   原 regex r'(\\w+)\\s*[=,]' 双重转义致永远匹配失败；
        #   新逻辑同时兼容类型注解与默认值: "user_id: int = 0, name: str" → user_id, name
        for part in signature.split(','):
            part = part.strip()
            if not part:
                continue
            m = re.match(r'\**([a-zA-Z_][a-zA-Z0-9_]*)', part)
            if not m:
                continue  # "$id" 等非 Python 风格片段交给上方 PHP 逻辑
            p = m.group(1)
            if p not in ["self", "cls", "request", "response", "args", "kwargs", "app", "model"]:
                if not any(x["name"] == p for x in params):
                    params.append({"name": p, "source": "Query"})

        # Java风格参数（v3.2 修复: 原正则双重转义致永远匹配失败）
        for p in re.findall(r'@(?:RequestParam|PathVariable)\s+\w+\s+(\w+)', signature):
            params.append({"name": p, "source": "Query/Path"})
        for p in re.findall(r'@(?:RequestParam|PathVariable)\(\s*["\'][^"\']+["\']\s*\)\s+\w+\s+(\w+)', signature):
            params.append({"name": p, "source": "Query/Path"})
        for p in re.findall(r'@RequestBody\s+\w+\s+(\w+)', signature):
            params.append({"name": p, "source": "Body"})

        # 路径参数 (Laravel/Spring {id} 和 Django <int:id> 风格)
        path_params = re.findall(r'\{([a-zA-Z_][a-zA-Z0-9_]*)\}', signature)
        for p in path_params:
            params.append({"name": p, "source": "Path"})

        # Django 路径参数（v3.2 修复: 原正则双重转义致永远匹配失败；支持无转换器写法 <id>）
        for p1, p2 in re.findall(r'<\w+:([a-zA-Z_][a-zA-Z0-9_]*)>|<([a-zA-Z_][a-zA-Z0-9_]*)>', signature):
            p = p1 or p2
            if p and not any(x["name"] == p for x in params):
                params.append({"name": p, "source": "Path"})

        return params


# ============================================================
# PHP框架扫描器
# ============================================================

class PhpLaravelScanner(BaseUriScanner):
    """Laravel框架扫描器"""

    def scan(self) -> List[UriEntry]:
        controllers_path = self.project_path / "app" / "Http" / "Controllers"

        if not controllers_path.exists():
            return self.entries

        for controller_file in controllers_path.rglob("*.php"):
            self._scan_file(controller_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个控制器文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        class_name = None
        controller_prefix = file_path.stem.replace('Controller', '').lower()

        for i, line in enumerate(lines):
            # 提取类名
            class_match = re.search(r'class\s+(\w+)', line)
            if class_match:
                class_name = class_match.group(1)
                if class_name.endswith('Controller'):
                    controller_prefix = class_name.replace('Controller', '').lower()

            # 提取public方法
            method_match = re.search(r'public\s+function\s+(\w+)\s*\((.*?)\)', line)
            if method_match and class_name:
                method_name = method_match.group(1)
                params_raw = method_match.group(2)

                # 跳过构造方法和私有方法
                if method_name in ["__construct", "__invoke"]:
                    continue
                if method_name.startswith("_"):
                    continue

                # 检测HTTP方法
                http_method = "GET/POST"
                route_path = f"{controller_prefix}/{method_name}"

                # 查找上方注解
                for j in range(max(0, i-10), i):
                    prev_line = lines[j].lower()

                    # HTTP方法检测
                    if 'get' in prev_line and 'post' not in prev_line:
                        http_method = "GET"
                    elif 'post' in prev_line:
                        http_method = "POST"
                    elif 'put' in prev_line:
                        http_method = "PUT"
                    elif 'delete' in prev_line:
                        http_method = "DELETE"
                    elif 'patch' in prev_line:
                        http_method = "PATCH"

                    # 路由路径
                    route_match = re.search(r"Route::(?:get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]", lines[j])
                    if route_match:
                        route_path = route_match.group(1)
                    elif "route(" in lines[j]:
                        rm = re.search(r"->name\(['\"]([^'\"]+)['\"]", lines[j])
                        if rm:
                            route_path = rm.group(1)

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id("LAR"),
                    method=http_method,
                    request_uri=self._normalize_path(route_path),
                    file_path=str(file_path.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=method_name,
                    parameters=self.extract_params_from_signature(params_raw),
                    auth_required=self._detect_auth(class_name),
                    module="LAR"
                ))

    def _detect_auth(self, class_name: str) -> str:
        """检测认证要求"""
        if any(x in class_name.lower() for x in ['auth', 'login', 'public']):
            return "无需认证"
        if any(x in class_name.lower() for x in ['admin', 'dashboard']):
            return "需管理员"
        return "需登录"


class PhpThinkPHPScanner(BaseUriScanner):
    """ThinkPHP框架扫描器"""

    # 豁免认证的控制器
    EXEMPT_CONTROLLERS = {"Ajax", "Base", "Index", "Login", "Public", "Ueditor", "Uploadify"}

    # 模块到前缀的映射
    MODULE_PREFIX_MAP = {
        "admin": "ADM",
        "home": "HOME",
        "user": "USR",
        "api": "API",
        "front": "HOME",
    }

    def scan(self) -> List[UriEntry]:
        """ThinkPHP扫描 - 支持多模块 (TP5: application/{module}/controller, TP6+: app/controller/{module})"""
        for module_name, prefix in self.MODULE_PREFIX_MAP.items():
            # ThinkPHP 5.x: application/{module}/controller
            module_path = self.project_path / "application" / module_name / "controller"
            if not module_path.exists():
                # ThinkPHP 6.x+: app/controller/{module}
                module_path = self.project_path / "app" / "controller" / module_name

            if module_path.exists():
                self._scan_module(module_path, prefix, module_name)

        # TP6: 也扫描 app/controller/ 根目录下的直接控制器
        root_controller = self.project_path / "app" / "controller"
        if root_controller.exists():
            for f in root_controller.glob("*.php"):
                if f.stem not in ["Base", "Index"]:
                    self._scan_file(f, "SYS", "system")

        return self.entries

    def _scan_module(self, controller_dir: Path, prefix: str, module: str):
        """扫描单个模块"""
        for controller_file in controller_dir.glob("*.php"):
            self._scan_file(controller_file, prefix, module)

    def _scan_file(self, file_path: Path, prefix: str, module: str):
        """扫描单个控制器文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        controller_name = file_path.stem
        is_exempt = controller_name in self.EXEMPT_CONTROLLERS

        for i, line in enumerate(lines):
            # 提取public方法
            method_match = re.search(r'public\s+function\s+(\w+)\s*\(', line)
            if method_match:
                method_name = method_match.group(1)

                # 跳过魔术方法（v3.2 修复: 原逻辑 pass 分支未 continue，
                # _initialize/_empty 会穿透并作为 URI 追加）
                if method_name in ["_initialize", "_empty", "__construct", "__destruct", "__invoke"]:
                    continue
                if method_name.startswith("_"):
                    continue

                # ThinkPHP路由: ?s=module/controller/action
                request_uri = f"{controller_name}/{method_name}"

                # Auth中间件检测
                if is_exempt:
                    auth_required = "无需认证"
                elif "admin" in controller_name.lower():
                    auth_required = "需管理员"
                else:
                    auth_required = "需登录"

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(prefix),
                    method="GET/POST",
                    request_uri=self._normalize_path(request_uri),
                    file_path=str(file_path.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=method_name,
                    parameters=[],
                    auth_required=auth_required,
                    module=prefix
                ))


class PhpSymfonyScanner(BaseUriScanner):
    """Symfony框架扫描器"""

    def scan(self) -> List[UriEntry]:
        src_controller = self.project_path / "src" / "Controller"
        if not src_controller.exists():
            return self.entries

        for controller_file in src_controller.rglob("*Controller.php"):
            self._scan_file(controller_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个控制器文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        for i, line in enumerate(lines):
            # 检测Route注解
            route_match = re.search(r'#\[Route\(["\']([^"\']+)["\'](?:,\s*methods\s*=\s*\[([^\]]+)\])?', line)
            if route_match:
                path = route_match.group(1)
                methods_str = route_match.group(2) or "'GET'"
                methods = re.findall(r"['\"](\w+)['\"]", methods_str)
                http_method = "/".join(m.upper() for m in methods) if methods else "GET"

                # 查找方法定义
                for j in range(i+1, min(i+15, len(lines))):
                    func_match = re.search(r'public\s+function\s+(\w+)\s*\(', lines[j])
                    if func_match:
                        func_name = func_match.group(1)
                        params_match = re.search(r'function\s+\w+\s*\((.*?)\)', lines[j])

                        self.entries.append(UriEntry(
                            uri_id=self.next_uri_id("SYM"),
                            method=http_method,
                            request_uri=path,
                            file_path=str(file_path.relative_to(self.project_path)),
                            line_number=j + 1,
                            function_name=func_name,
                            parameters=self.extract_params_from_signature(params_match.group(1) if params_match else ""),
                            auth_required="需登录",
                            module="SYM"
                        ))
                        break


# ============================================================
# Python框架扫描器
# ============================================================

class PythonDjangoScanner(BaseUriScanner):
    """Django框架扫描器"""

    def scan(self) -> List[UriEntry]:
        # 扫描urls.py获取路由
        urls_files = list(self.project_path.rglob("urls.py"))
        if not urls_files:
            # 尝试扫描views
            for views_file in self.project_path.rglob("views.py"):
                self._scan_views_file(views_file, "DJV")
            return self.entries

        for urls_file in urls_files:
            self._scan_urls_file(urls_file)

        return self.entries

    def _scan_urls_file(self, urls_file: Path):
        """扫描urls.py文件"""
        content = urls_file.read_text(encoding='utf-8', errors='ignore')
        module_name = urls_file.parent.name.upper()[:3]

        # 匹配 path() 或 url()
        for match in re.finditer(r"(?:path|url)\s*\(\s*['\"]([^'\"]+)['\"],\s*(\w+)\.(\w+)|"
                                   r"(?:path|url)\s*\(\s*['\"]([^'\"]+)['\"],\s*include\s*\(['\"]([^'\"]+)['\"]",
                                 content):
            if match.group(2) and match.group(3):  # path('xxx', views.func)
                path = match.group(1)
                view_module = match.group(2)
                func_name = match.group(3)

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(module_name),
                    method="GET/POST",
                    request_uri=path,
                    file_path=str(urls_file.relative_to(self.project_path)),
                    line_number=content[:match.start()].count('\n') + 1,
                    function_name=f"{view_module}.{func_name}",
                    parameters=[],
                    auth_required="需登录",
                    module=module_name
                ))

    def _scan_views_file(self, views_file: Path, prefix: str):
        """扫描views.py文件"""
        content = views_file.read_text(encoding='utf-8', errors='ignore')

        for match in re.finditer(r"@require_(?:POST|GET|http_methods)\s*\n|"
                                 r"@(?:method|decorator)", content):
            pass  # 装饰器检测


class PythonFlaskScanner(BaseUriScanner):
    """Flask框架扫描器"""

    def scan(self) -> List[UriEntry]:
        # 扫描所有 .py 文件
        for py_file in self.project_path.rglob("*.py"):
            if any(x in str(py_file) for x in ["test", "__pycache__", "venv", "env"]):
                continue
            self._scan_file(py_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        module_prefix = file_path.stem.upper()[:3]

        for i, line in enumerate(lines):
            # 检测 @app.route 或 @blueprint.route
            route_match = re.search(r'@(?:app|blueprint)\.route\s*\(\s*[\'"]([^\'"]+)[\'"]', line)
            if route_match:
                path = route_match.group(1)

                # 检测HTTP方法
                methods_match = re.search(r'methods\s*=\s*\[([^\]]+)\]', line)
                method = "GET"
                if methods_match:
                    methods = re.findall(r'["\'](\w+)["\']', methods_match.group(1))
                    method = "/".join(m.upper() for m in methods) if methods else "GET"

                # 查找函数定义
                for j in range(i+1, min(i+10, len(lines))):
                    func_match = re.search(r'def\s+(\w+)\s*\(', lines[j])
                    if func_match:
                        func_name = func_match.group(1)
                        params_match = re.search(r'def\s+\w+\s*\((.*?)\)', lines[j])

                        self.entries.append(UriEntry(
                            uri_id=self.next_uri_id(module_prefix),
                            method=method,
                            request_uri=path,
                            file_path=str(file_path.relative_to(self.project_path)),
                            line_number=j + 1,
                            function_name=func_name,
                            parameters=self.extract_params_from_signature(params_match.group(1) if params_match else ""),
                            auth_required="需登录" if "login" not in func_name.lower() else "无需认证",
                            module=module_prefix
                        ))
                        break


class PythonFastAPIScanner(BaseUriScanner):
    """FastAPI框架扫描器"""

    def scan(self) -> List[UriEntry]:
        for py_file in self.project_path.rglob("*.py"):
            if any(x in str(py_file) for x in ["test", "__pycache__", "venv"]):
                continue
            self._scan_file(py_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        for i, line in enumerate(lines):
            # 检测 @app 或 @router 装饰器
            route_match = re.search(r'@(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']', line, re.IGNORECASE)
            if route_match:
                method = route_match.group(1).upper()
                path = route_match.group(2)

                # 查找函数定义
                for j in range(i+1, min(i+10, len(lines))):
                    func_match = re.search(r'async\s+def\s+(\w+)\s*\(', lines[j])
                    if not func_match:
                        func_match = re.search(r'def\s+(\w+)\s*\(', lines[j])
                    if func_match:
                        func_name = func_match.group(1)
                        params_match = re.search(r'def\s+\w+\s*\((.*?)\)', lines[j])

                        self.entries.append(UriEntry(
                            uri_id=self.next_uri_id("FAI"),
                            method=method,
                            request_uri=path,
                            file_path=str(file_path.relative_to(self.project_path)),
                            line_number=j + 1,
                            function_name=func_name,
                            parameters=self.extract_params_from_signature(params_match.group(1) if params_match else ""),
                            auth_required="需登录",
                            module="FAI"
                        ))
                        break


class PythonTornadoScanner(BaseUriScanner):
    """Tornado 框架扫描器 — 支持装饰器 @gen.coroutine 和 handlers 列表"""

    def scan(self) -> List[UriEntry]:
        for py_file in self.project_path.rglob("*.py"):
            if any(x in str(py_file) for x in ["test", "__pycache__", "venv", "env"]):
                continue
            self._scan_file(py_file)
        return self.entries

    def _scan_file(self, file_path: Path):
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        for i, line in enumerate(lines):
            # 匹配 handlers 列表中的路由: (r"/path", HandlerClass)
            # v3.2 修复: 原正则过度宽松，os.path.join("/data/cache", name) 等任意
            # "字符串, 标识符"对都被误判为路由。收紧条件:
            #   1. 路径必须以 / 开头（Tornado 路由以 r"/..." 定义）
            #   2. handler 必须是首字母大写的类名
            #   3. 前驱字符必须是行首/[/=(/,（元组或 handlers 列表上下文）
            route_match = re.search(
                r'(?:^|[\[=(,]\s*)\(?\s*r?["\'](/[^"\']*)["\']\s*,\s*([A-Z]\w+)',
                line
            )
            if not route_match:
                continue
            path = route_match.group(1)
            handler = route_match.group(2)
            if not path.startswith('/'):
                continue

            # 查找附近的 def get/post/put/delete 方法
            http_method = "GET/POST"
            for j in range(i + 1, min(i + 20, len(lines))):
                method_match = re.search(r'def\s+(get|post|put|delete|patch|options|head)\s*\(', lines[j], re.IGNORECASE)
                if method_match:
                    http_method = method_match.group(1).upper()
                    break

            self.entries.append(UriEntry(
                uri_id=self.next_uri_id("TOR"),
                method=http_method,
                request_uri=self._normalize_path(path),
                file_path=str(file_path.relative_to(self.project_path)),
                line_number=i + 1,
                function_name=handler,
                parameters=[],
                auth_required="需登录",
                module="TOR"
            ))


class PythonSanicScanner(BaseUriScanner):
    """Sanic / Bottle 框架扫描器 — 支持 @app.route 装饰器"""

    def scan(self) -> List[UriEntry]:
        for py_file in self.project_path.rglob("*.py"):
            if any(x in str(py_file) for x in ["test", "__pycache__", "venv", "env"]):
                continue
            self._scan_file(py_file)
        return self.entries

    def _scan_file(self, file_path: Path):
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        for i, line in enumerate(lines):
            # Sanic: @app.route('/path', methods=['GET', 'POST'])
            # Bottle: @route('/path') 或 @get('/path')
            route_match = re.search(
                r"@(?:app\.)?(?:route|get|post|put|delete|patch)\s*\(\s*[\"']([^\"']+)[\"']",
                line, re.IGNORECASE
            )
            if not route_match:
                continue
            path = route_match.group(1)

            # 检测 HTTP 方法
            method = "GET"
            method_name = re.search(r'@(?:app\.)?(route|get|post|put|delete|patch)', line, re.IGNORECASE)
            if method_name:
                m = method_name.group(1).lower()
                method = "GET/POST" if m == "route" else m.upper()

            # 查找函数定义
            func_name = "unknown"
            func_line = i + 1
            for j in range(i + 1, min(i + 10, len(lines))):
                func_match = re.search(r'(?:async\s+)?def\s+(\w+)\s*\(', lines[j])
                if func_match:
                    func_name = func_match.group(1)
                    func_line = j + 1
                    break

            self.entries.append(UriEntry(
                uri_id=self.next_uri_id("SAN"),
                method=method,
                request_uri=self._normalize_path(path),
                file_path=str(file_path.relative_to(self.project_path)),
                line_number=func_line,
                function_name=func_name,
                parameters=[],
                auth_required="需登录",
                module="SAN"
            ))


class NodeFastifyScanner(BaseUriScanner):
    """Fastify 框架扫描器"""

    def scan(self) -> List[UriEntry]:
        for ext in ("*.js", "*.ts", "*.mjs"):
            for js_file in self.project_path.rglob(ext):
                if any(x in str(js_file) for x in ["test", "__pycache__", "node_modules"]):
                    continue
                self._scan_file(js_file)
        return self.entries

    def _scan_file(self, file_path: Path):
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        for i, line in enumerate(lines):
            # fastify.get('/path', handler) 或 fastify.route({method:'GET', url:'/path'})
            method_match = re.search(
                r'(?:fastify|app|server)\.(get|post|put|delete|patch|options|head)\s*\(\s*[\"\'`]([^\"\'`]+)[\"\'`]',
                line, re.IGNORECASE
            )
            if method_match:
                method = method_match.group(1).upper()
                path = method_match.group(2)

                handler = "anonymous"
                handler_part = line.split(',')[-1].strip().rstrip(');')
                handler_match = re.search(r'(\w+)', handler_part)
                if handler_match:
                    handler = handler_match.group(1)

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id("FST"),
                    method=method,
                    request_uri=self._normalize_path(path),
                    file_path=str(file_path.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=handler,
                    parameters=[],
                    auth_required="需登录",
                    module="FST"
                ))


# ============================================================
# xnote 框架扫描器（Python 自定义框架）
# ============================================================

class XnoteScanner(BaseUriScanner):
    """
    xnote 框架扫描器 — 解析 xurls = ( ... ) 格式的路由定义。

    xnote 框架使用 xurls = ( (r"/path", HandlerClass), ... ) 格式定义路由。
    由于 xurls 是纯 Python 代码，通用扫描器无法正确解析，需要专用扫描器。
    """

    def scan(self) -> List[UriEntry]:
        """扫描所有 .py 文件中的 xurls 路由定义"""
        xurls_files = self._find_xurls_files()

        if not xurls_files:
            print("[XnoteScanner] 未找到包含 xurls 定义的 .py 文件")
            return self.entries

        print(f"[XnoteScanner] 发现 {len(xurls_files)} 个包含 xurls 定义的文件")
        for py_file in xurls_files:
            self._scan_file(py_file)

        return self.entries

    def _find_xurls_files(self) -> List[Path]:
        """查找所有包含 xurls 定义的 .py 文件"""
        xurls_files = []

        for py_file in self.project_path.rglob("*.py"):
            rel = str(py_file.relative_to(self.project_path))
            # 排除目录
            exclude_dirs = {"vendor", "node_modules", ".git", "__pycache__",
                           ".idea", ".vscode", "dist", "build", "target",
                           "test", "tests", "spec", "specs", "venv", ".venv",
                           "env", "migrations", "seeds", "fixtures"}
            parts = rel.replace("\\", "/").split("/")
            if any(p in exclude_dirs for p in parts):
                continue

            try:
                # 快速检查文件是否包含 xurls
                content = py_file.read_text(encoding='utf-8', errors='ignore')
                if re.search(r'^\s*xurls\s*=', content, re.MULTILINE):
                    xurls_files.append(py_file)
            except Exception:
                continue

        return xurls_files

    def _parse_xurls_block(self, content: str, start_pos: int) -> tuple:
        """
        用平衡括号匹配解析 xurls = (...) 代码块。

        Args:
            content: 文件完整内容
            start_pos: xurls = 匹配的起始位置

        Returns:
            (block_text, block_end_pos) 或 (None, -1)
        """
        # 找到第一个 '('
        paren_start = content.find('(', start_pos)
        if paren_start == -1:
            return None, -1

        depth = 0
        pos = paren_start
        in_string = False
        string_char = None
        escape_next = False

        while pos < len(content):
            ch = content[pos]

            if escape_next:
                escape_next = False
                pos += 1
                continue

            if ch == '\\':
                escape_next = True
                pos += 1
                continue

            if in_string:
                if ch == string_char:
                    in_string = False
                pos += 1
                continue

            if ch in ('"', "'"):
                # 检查是否是多行字符串 (''' 或 """)
                if content[pos:pos+3] in ('"""', "'''"):
                    # 跳过三引号字符串
                    quote = content[pos:pos+3]
                    pos += 3
                    # 查找结束的三引号
                    end_pos = content.find(quote, pos)
                    if end_pos == -1:
                        return None, -1
                    pos = end_pos + 3
                    continue
                else:
                    in_string = True
                    string_char = ch
                    pos += 1
                    continue

            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth == 0:
                    block_text = content[paren_start + 1:pos]
                    return block_text, pos + 1

            pos += 1

        return None, -1

    # RFC 3986 允许的字符: unreserved + reserved + pct-encoded
    # 不允许: 反斜杠、正则捕获组、正则字符类、正则量词等
    # 注意: 替换顺序很重要，必须按以下顺序执行:
    #   1. 先匹配正则捕获组模式（含 \w \d 等正则转义）→ 命名参数
    #   2. 再处理反斜杠转义
    #   3. 最后处理字面括号
    _RFC_URI_REPLACEMENTS = [
        # 第1步: 通配符捕获组 → 命名路径参数
        (re.compile(r'\(\.\*\)'), '{param}'),     # (.*) → {param}
        (re.compile(r'\(\.\+\)'), '{param}'),     # (.+) → {param}
        # 第2步: 正则转义捕获组 → 命名路径参数（必须在反斜杠处理之前）
        (re.compile(r'\(\\w\+\)'), '{param}'),    # (\w+) → {param}
        (re.compile(r'\(\\d\+\)'), '{id}'),       # (\d+) → {id}
        # 第3步: 正则字符类捕获组 → 命名路径参数
        (re.compile(r'\(\[[^\]]+\]\+?\)'), '{param}'),  # ([\w\-]+) → {param}
        # 第4步: 正则交替 (a|b|c) → 命名路径参数
        (re.compile(r'\([^)]+\|[^)]+\)'), '{param}'),   # (edit|view) → {param}
        # 第5步: 反斜杠转义 → 移除反斜杠，保留被转义的字符本身
        # 例如: \. → . , \\ → \ , \( → ( , \) → )
        (re.compile(r'\\([.\\?*+()[\]{}|^$])'), r'\1'),
        # 第6步: 正则转义字符 → 移除转义符（处理不在捕获组中的 \w \d 等）
        (re.compile(r'\\d'), r'd'),   # \d → d
        (re.compile(r'\\w'), r'w'),   # \w → w
        (re.compile(r'\\s'), r's'),   # \s → s
        (re.compile(r'\\D'), r'D'),   # \D → D
        (re.compile(r'\\W'), r'W'),   # \W → W
        (re.compile(r'\\S'), r'S'),   # \S → S
        # 第7步: 字面括号（仅包含字母数字下划线）→ 移除括号
        # 例如: /note/recent_(created) → /note/recent_created
        (re.compile(r'\(([a-zA-Z_][a-zA-Z0-9_]*)\)'), r'\1'),
        # 第8步: 尾随正则量词 → 移除
        (re.compile(r'\.\*$'), ''),            # 移除尾部 .*
        (re.compile(r'\.\+$'), ''),            # 移除尾部 .+
        (re.compile(r'\?$'), ''),              # 移除尾部 ?
        (re.compile(r'\.\*\?$'), ''),          # 移除尾部 .*?
        # 第9步: 清理未被上述规则处理的剩余括号（如 (static/{param}) → static/{param}）
        (re.compile(r'\(([^)]+)\)'), r'\1'),
        # 第10步: 在括号清理后，移除残余的正则通配符
        (re.compile(r'\.\*'), ''),            # 移除残余 .*
        (re.compile(r'\.\+'), ''),            # 移除残余 .+
    ]

    @classmethod
    def _normalize_regex_uri(cls, raw_path: str) -> str:
        r"""
        将 Python 正则路由路径转换为标准化 URI。

        示例:
            r"/api/alarm/(.*)"       →  "/api/alarm/{param}"
            r"/api/alarm/(\w+)"      →  "/api/alarm/{param}"
            r"/system/user\.css"     →  "/system/user.css"
            r"/note/(edit|view)"     →  "/note/{param}"
            r"/note/(\d+)"           →  "/note/{id}"
            r"/note/recent_(created)" → "/note/recent_created"
            r"/note/([\w\-]+)"       →  "/note/{param}"

        返回标准化后的 URI，如果无法合理标准化则返回空字符串。
        """
        path = raw_path.strip()
        if not path:
            return path

        for pattern, replacement in cls._RFC_URI_REPLACEMENTS:
            path = pattern.sub(replacement, path)

        # 清理多余斜杠
        path = re.sub(r'/+', '/', path)

        # 确保不以 / 结尾（除非是根路径）
        if path != '/' and path.endswith('/'):
            path = path.rstrip('/')

        # 最终检查: 是否仍包含 RFC 3986 明确不允许的字符
        # 注意: {param}/{id} 是路径参数的通用表示，允许保留
        if re.search(r'[\\\[\]|^$]', path):
            return ""

        return path

    def _extract_routes_from_block(self, block_text: str) -> List[tuple]:
        """
        从 xurls 代码块中提取路由元组。

        xnote 的 xurls 格式为:
            xurls = (
                r"/path", HandlerClass,
                "/path2", AnotherHandler,
            )

        每条路由是 r"/path" 或 "/path" 后跟逗号和 HandlerClass，
        没有内层括号包裹。匹配模式: r"/path", HandlerClass
        返回: [(path, handler, line_offset), ...]

        注意: xnote 使用 Python 正则表达式定义路由，提取后会调用
        _normalize_regex_uri 将正则路径标准化为 RFC 3986 兼容格式。
        """
        routes = []
        # 正则匹配: r"/path" 或 "/path" 后跟逗号和 Handler 类名
        # 注意: xnote 的路由条目没有括号包裹
        pattern = re.compile(
            r'([rR])?[\"\']([^\"\']+)[\"\']\s*,\s*(\w+(?:\.\w+)?)',
            re.MULTILINE
        )

        for match in pattern.finditer(block_text):
            raw_path = match.group(2)
            handler = match.group(3)

            # 跳过非路由路径（不以 / 开头、注释、空路径）
            if not raw_path or not raw_path.startswith('/') or raw_path.startswith('#'):
                continue

            # 标准化正则 URI 为 RFC 3986 兼容格式
            path = self._normalize_regex_uri(raw_path)

            # 如果标准化后为空，说明无法转为合法 URI，跳过
            if not path:
                continue

            # 计算行号偏移
            line_offset = block_text[:match.start()].count('\n')

            routes.append((path, handler, line_offset))

        return routes

    def _scan_file(self, file_path: Path):
        """扫描单个包含 xurls 定义的 .py 文件"""
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            return

        lines = content.split('\n')

        # 查找所有 xurls = 定义
        xurls_pattern = re.compile(r'^\s*xurls\s*=\s*', re.MULTILINE)

        for match in xurls_pattern.finditer(content):
            block_text, block_end = self._parse_xurls_block(content, match.start())

            if block_text is None:
                continue

            # 计算 xurls 定义所在的行号（基于匹配位置之前的内容）
            xurls_line = content[:match.start()].count('\n') + 1

            routes = self._extract_routes_from_block(block_text)
            rel_path = str(file_path.relative_to(self.project_path))

            # 从文件路径推断模块
            parts = rel_path.replace("\\", "/").lower().split("/")
            module = "SYS"
            if "admin" in parts:
                module = "ADM"
            elif "api" in parts:
                module = "API"
            elif "user" in parts or "member" in parts:
                module = "USR"
            elif "home" in parts or "index" in parts or "front" in parts:
                module = "HOME"
            elif "plugin" in parts or "addon" in parts:
                module = "PLG"

            # 从路由路径推断模块
            for path, handler, line_offset in routes:
                path_lower = path.lower()
                if "admin" in path_lower:
                    route_module = "ADM"
                elif "api" in path_lower:
                    route_module = "API"
                elif "user" in path_lower or "member" in path_lower:
                    route_module = "USR"
                elif "plugin" in path_lower:
                    route_module = "PLG"
                else:
                    route_module = module

                # 推断 HTTP 方法
                http_method = "GET/POST"
                if handler.lower().endswith("api") or "api" in handler.lower():
                    http_method = "GET/POST"
                # 检查 handler 名称中的方法提示
                handler_lower = handler.lower()
                if any(m in handler_lower for m in ["delete", "remove", "destroy"]):
                    http_method = "DELETE" if "get" not in handler_lower else "GET/POST"
                elif "update" in handler_lower or "edit" in handler_lower:
                    http_method = "POST" if "get" not in handler_lower else "GET/POST"
                elif "create" in handler_lower or "add" in handler_lower or "insert" in handler_lower:
                    http_method = "POST"

                # 推断认证要求
                auth_required = "需登录"
                if "login" in handler_lower or "public" in handler_lower or "register" in handler_lower:
                    auth_required = "无需认证"
                if "admin" in handler_lower or "manage" in handler_lower:
                    auth_required = "需管理员"

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(route_module),
                    method=http_method,
                    request_uri=path,
                    file_path=rel_path,
                    line_number=xurls_line + line_offset,  # 修复: 加上 xurls 定义的行偏移
                    function_name=handler,
                    parameters=[],
                    auth_required=auth_required,
                    module=route_module
                ))


# ============================================================
# Node.js框架扫描器
# ============================================================

class NodeExpressScanner(BaseUriScanner):
    """Express框架扫描器"""

    def scan(self) -> List[UriEntry]:
        # 扫描 routes/ 和 controllers/ 目录
        for pattern in ["routes/**/*.js", "controllers/**/*.js", "**/*Route*.js", "**/routes/*.js"]:
            for js_file in self.project_path.glob(pattern):
                self._scan_file(js_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        module_prefix = file_path.parent.name.upper()[:3]

        for i, line in enumerate(lines):
            # 检测 router.get/post/put/delete
            method_match = re.search(r'(?:router|app)\.(get|post|put|delete|patch)\s*\(\s*[\'"]([^\'"]+)[\'"]\s*,', line, re.IGNORECASE)
            if method_match:
                method = method_match.group(1).upper()
                path = method_match.group(2)

                # 查找处理器
                handler = "anonymous"
                handler_part = line.split(',')[-1].strip()
                handler_match = re.search(r'(\w+)\s*[,\)]', handler_part)
                if handler_match:
                    handler = handler_match.group(1)

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(module_prefix),
                    method=method,
                    request_uri=path,
                    file_path=str(file_path.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=handler,
                    parameters=[],
                    auth_required="需登录",
                    module=module_prefix
                ))


class NodeNestJSScanner(BaseUriScanner):
    """NestJS框架扫描器"""

    def scan(self) -> List[UriEntry]:
        for controller_file in self.project_path.rglob("*Controller.ts"):
            self._scan_file(controller_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个控制器文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        controller_prefix = file_path.stem.replace('Controller', '').upper()[:3]
        base_path = ""

        for i, line in enumerate(lines):
            # 类级别路由
            class_route = re.search(r'@Controller\(["\']([^"\']+)["\']', line)
            if class_route:
                base_path = class_route.group(1)

            # 方法级别路由
            method_match = re.search(r'@(Get|Post|Put|Delete|Patch|Options)\(["\']([^"\']+)["\']', line)
            if method_match:
                http_method = method_match.group(1).upper()
                method_path = method_match.group(2)
                full_path = base_path + method_path

                # 查找方法定义
                for j in range(i+1, min(i+10, len(lines))):
                    func_match = re.search(r'async\s+(\w+)\s*\(|(\w+)\s*\(\s*(?:@|req)', lines[j])
                    if not func_match:
                        func_match = re.search(r'(?:async\s+)?(\w+)\s*\(', lines[j])
                    if func_match:
                        func_name = func_match.group(1) or func_match.group(2)

                        self.entries.append(UriEntry(
                            uri_id=self.next_uri_id(controller_prefix),
                            method=http_method,
                            request_uri=full_path,
                            file_path=str(file_path.relative_to(self.project_path)),
                            line_number=j + 1,
                            function_name=func_name,
                            parameters=[],
                            auth_required="需登录",
                            module=controller_prefix
                        ))
                        break


# ============================================================
# Java框架扫描器
# ============================================================

class JavaSpringBootScanner(BaseUriScanner):
    """Spring Boot扫描器"""

    def scan(self) -> List[UriEntry]:
        for java_file in self.project_path.rglob("*Controller.java"):
            self._scan_file(java_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个控制器文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        class_prefix = file_path.parent.name.upper()[:3]
        base_path = ""

        # 第一遍: 找到 public class 声明位置，提取Base Path
        # 只在 class 声明之前的 @RequestMapping 才算类级注解
        class_line_idx = -1
        for i, line in enumerate(lines):
            if re.search(r'public\s+class\s+', line):
                class_line_idx = i
                break
        if class_line_idx < 0:
            return

        # 提取类级 @RequestMapping（在 class 声明之前的注解）
        for i in range(class_line_idx):
            line = lines[i]
            # 支持 @RequestMapping("/path") 和 @RequestMapping(value="/path") 两种写法
            rm = re.search(r'@RequestMapping\s*\(\s*(?:value\s*=\s*)?\s*"([^"]+)"', line)
            if rm:
                base_path = rm.group(1)

        # 第二遍: 扫描方法级路由（从 class 声明之后开始）
        for i in range(class_line_idx + 1, len(lines)):
            line = lines[i]
            # 方法级别路由
            method_match = re.search(r'@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?\s*"([^"]+)"', line)
            if method_match:
                http_method = method_match.group(1)
                method_path = method_match.group(2)
                full_path = base_path + method_path

                if http_method == "Request":
                    http_method = "GET/POST"
                elif http_method != "Mapping":
                    http_method = http_method.upper()

                # 查找方法定义
                for j in range(i+1, min(i+15, len(lines))):
                    func_match = re.search(r'public\s+[\w<>\[\],\s]+\s+(\w+)\s*\(', lines[j])
                    if func_match:
                        func_name = func_match.group(1)

                        self.entries.append(UriEntry(
                            uri_id=self.next_uri_id(class_prefix),
                            method=http_method,
                            request_uri=full_path,
                            file_path=str(file_path.relative_to(self.project_path)),
                            line_number=j + 1,
                            function_name=func_name,
                            parameters=[],
                            auth_required="需登录",
                            module=class_prefix
                        ))
                        break


# ============================================================
# Go框架扫描器
# ============================================================

class GoGinScanner(BaseUriScanner):
    """Gin框架扫描器"""

    def scan(self) -> List[UriEntry]:
        for go_file in self.project_path.rglob("*.go"):
            if any(x in str(go_file) for x in ["test", "_test"]):
                continue
            self._scan_file(go_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        module_prefix = file_path.stem[:3].upper()

        for i, line in enumerate(lines):
            # 检测 gin.GET/post/put/delete
            method_match = re.search(r'(?:router|engine)\.(get|post|put|delete|patch)\s*\(\s*"([^"]+)"', line, re.IGNORECASE)
            if method_match:
                method = method_match.group(1).upper()
                path = method_match.group(2)

                # 查找处理器
                handler = "HandlerFunc"
                handler_part = line.split(',')[-1].strip()
                handler_match = re.search(r'(\w+)', handler_part)
                if handler_match:
                    handler = handler_match.group(1)

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(module_prefix),
                    method=method,
                    request_uri=path,
                    file_path=str(file_path.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=handler,
                    parameters=[],
                    auth_required="需登录",
                    module=module_prefix
                ))


# ============================================================
# C#框架扫描器
# ============================================================

class AspNetCoreScanner(BaseUriScanner):
    """ASP.NET Core扫描器"""

    def scan(self) -> List[UriEntry]:
        for cs_file in self.project_path.rglob("*Controller.cs"):
            self._scan_file(cs_file)

        return self.entries

    def _scan_file(self, file_path: Path):
        """扫描单个控制器文件"""
        content = file_path.read_text(encoding='utf-8', errors='ignore')
        lines = content.split('\n')

        class_prefix = file_path.stem.replace('Controller', '').upper()[:3]
        base_path = ""

        for i, line in enumerate(lines):
            # 类级别路由
            class_route = re.search(r'\[Route\(["\']([^"\']+)["\']', line)
            if class_route:
                base_path = class_route.group(1)

            # 方法级别路由
            method_match = re.search(r'\[(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)\s*\(\s*"([^"]+)"', line)
            if method_match:
                http_method = method_match.group(1)
                method_path = method_match.group(2)

                if http_method == "Route":
                    http_method = "GET/POST"
                else:
                    http_method = http_method.replace("Http", "").upper()

                full_path = base_path + "/" + method_path if method_path else base_path

                # 查找方法定义
                for j in range(i+1, min(i+15, len(lines))):
                    func_match = re.search(r'public\s+(?:async\s+)?\w+\s+(\w+)\s*\(', lines[j])
                    if func_match:
                        func_name = func_match.group(1)

                        self.entries.append(UriEntry(
                            uri_id=self.next_uri_id(class_prefix),
                            method=http_method,
                            request_uri="/" + full_path.strip("/"),
                            file_path=str(file_path.relative_to(self.project_path)),
                            line_number=j + 1,
                            function_name=func_name,
                            parameters=[],
                            auth_required="需登录",
                            module=class_prefix
                        ))
                        break


# ============================================================
# 通用扫描器 (Unknown 框架兜底)
# ============================================================

class UniversalScanner(BaseUriScanner):
    """
    通用扫描器 — 当框架无法识别时的兜底方案。

    策略：
    1. 按语言分类，使用通用正则模式匹配
    2. PHP: 扫描 public function 方法（controller 目录下）
    3. Python: 扫描 @app.route、@router.xxx 等装饰器
    4. JS/TS: 扫描 router.get/post 等模式和 @Get/@Post 装饰器
    5. Java: 扫描 @GetMapping 等注解
    6. Go: 扫描 router.GET 等模式
    7. C#: 扫描 [HttpGet] 等属性
    8. Ruby: 扫描 routes.rb 中的路由定义

    注意: UniversalScanner 的覆盖率低于专用扫描器。
    扫描结果中 module 字段统一使用 UNK 前缀，后续由 _normalize_prefixes 标准化。
    建议用户通过 --framework 参数指定框架以获得更精确的结果。
    """

    # 排除目录
    EXCLUDE_DIRS = {
        "vendor", "node_modules", ".git", "__pycache__",
        ".idea", ".vscode", "dist", "build", "target",
        "public", "assets", "static", "uploads", "storage",
        "cache", "tmp", "temp", "logs", "test", "tests",
        "spec", "specs", "examples", "samples", "demo",
        "migrations", "seeds", "fixtures", ".venv", "venv",
        "env", "bower_components", "packages",
    }

    # PHP 控制器特征目录
    PHP_CONTROLLER_DIRS = [
        "controller", "controllers", "Controller", "Controllers",
        "action", "actions", "handler", "handlers",
        "module", "modules", "component", "components",
    ]

    # Python 视图特征目录
    PYTHON_VIEW_DIRS = [
        "views", "routes", "api", "endpoints", "handlers",
        "controllers", "blueprints", "resources",
    ]

    # JS/TS 路由特征目录
    JS_ROUTE_DIRS = [
        "routes", "controllers", "api", "handlers",
        "middleware", "modules", "resources",
    ]

    # Java 控制器特征目录
    JAVA_CONTROLLER_DIRS = [
        "controller", "controllers", "api", "rest",
        "endpoint", "endpoints", "resource", "resources",
        "web", "handler", "handlers",
    ]

    # Go 路由特征目录
    GO_ROUTE_DIRS = [
        "router", "routes", "handler", "handlers",
        "controller", "controllers", "api", "endpoint",
    ]

    # C# 控制器特征目录
    CSHARP_CONTROLLER_DIRS = [
        "Controllers", "ApiControllers", "Endpoints",
        "Handlers", "WebApi",
    ]

    def __init__(self, project_path: Path):
        super().__init__(project_path)
        self._detected_languages = set()
        self._total_scanned = 0
        self._total_matched = 0

    def scan(self) -> List[UriEntry]:
        """执行通用扫描"""
        self._detect_languages()
        print(f"[UniversalScanner] 检测到语言: {', '.join(sorted(self._detected_languages))}")

        if "PHP" in self._detected_languages:
            self._scan_php()
        if "Python" in self._detected_languages:
            self._scan_python()
        if "JavaScript" in self._detected_languages or "TypeScript" in self._detected_languages:
            self._scan_js_ts()
        if "Java" in self._detected_languages:
            self._scan_java()
        if "Go" in self._detected_languages:
            self._scan_go()
        if "CSharp" in self._detected_languages:
            self._scan_csharp()
        if "Ruby" in self._detected_languages:
            self._scan_ruby()

        print(f"[UniversalScanner] 扫描完成: {self._total_scanned} 个文件, {self._total_matched} 个路由")
        return self.entries

    def _detect_languages(self):
        """检测项目使用的语言"""
        ext_map = {
            ".php": "PHP",
            ".py": "Python",
            ".js": "JavaScript",
            ".ts": "TypeScript",
            ".jsx": "JavaScript",
            ".tsx": "TypeScript",
            ".java": "Java",
            ".go": "Go",
            ".cs": "CSharp",
            ".rb": "Ruby",
        }

        for ext, lang in ext_map.items():
            try:
                first = next(self.project_path.rglob(f"*{ext}"), None)
                if first:
                    # 排除 vendor/node_modules 等
                    rel = str(first.relative_to(self.project_path))
                    if not any(x in rel.lower().split('/')[0] for x in self.EXCLUDE_DIRS):
                        self._detected_languages.add(lang)
            except StopIteration:
                pass

        # 如果 project_path 下直接有文件，也检查
        for f in self.project_path.iterdir():
            if f.is_file():
                ext = f.suffix.lower()
                if ext in ext_map:
                    self._detected_languages.add(ext_map[ext])

    def _is_excluded(self, rel_path: str) -> bool:
        """检查路径是否在排除目录中"""
        parts = rel_path.replace("\\", "/").split("/")
        for part in parts:
            if part in self.EXCLUDE_DIRS:
                return True
        return False

    def _is_in_dirs(self, rel_path: str, target_dirs: set) -> bool:
        """检查文件是否在目标目录中"""
        parts = rel_path.replace("\\", "/").lower().split("/")
        for part in parts:
            if part in target_dirs:
                return True
        return False

    # ============================================================
    # PHP 通用扫描
    # ============================================================

    def _scan_php(self):
        """扫描 PHP 项目"""
        php_dirs_lower = {d.lower() for d in self.PHP_CONTROLLER_DIRS}

        for php_file in self.project_path.rglob("*.php"):
            rel = str(php_file.relative_to(self.project_path))
            if self._is_excluded(rel):
                continue

            self._total_scanned += 1

            # 优先扫描 controller 目录下的文件
            in_controller_dir = self._is_in_dirs(rel, php_dirs_lower)

            try:
                content = php_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
            except Exception:
                continue

            matched = False
            for i, line in enumerate(lines):
                # 匹配 public function xxx()
                method_match = re.search(r'public\s+function\s+(\w+)\s*\(', line)
                if not method_match:
                    continue

                method_name = method_match.group(1)

                # 跳过魔术方法、构造方法、私有辅助方法
                if method_name in ("__construct", "__destruct", "__invoke", "__call",
                                    "__get", "__set", "__sleep", "__wakeup",
                                    "__toString", "_initialize", "_empty"):
                    continue
                if method_name.startswith("_") and not in_controller_dir:
                    continue

                # 确定模块前缀
                module = "UNK"
                # 尝试从目录名推断模块
                parts = rel.replace("\\", "/").lower().split("/")
                if "admin" in parts:
                    module = "ADM"
                elif "api" in parts:
                    module = "API"
                elif "home" in parts or "index" in parts:
                    module = "HOME"
                elif "user" in parts or "member" in parts:
                    module = "USR"

                # 尝试从类名推断
                class_match = re.search(r'class\s+(\w+)', content)
                class_name = class_match.group(1) if class_match else ""

                # 路由路径
                controller_name = php_file.stem
                request_uri = f"{controller_name}/{method_name}"

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(module),
                    method="GET/POST",
                    request_uri=request_uri,
                    file_path=str(php_file.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=f"{class_name}.{method_name}" if class_name else method_name,
                    parameters=[],
                    auth_required="需登录",
                    module=module
                ))
                matched = True
                self._total_matched += 1

            # 如果不在 controller 目录且没有匹配到方法，可能是纯函数文件
            # 但为了避免误报，不在 controller 目录的文件只匹配一次

    # ============================================================
    # Python 通用扫描
    # ============================================================

    def _scan_python(self):
        """扫描 Python 项目"""
        py_dirs_lower = {d.lower() for d in self.PYTHON_VIEW_DIRS}

        # 通用路由装饰器模式
        route_patterns = [
            # Flask / FastAPI / Tornado / Sanic / Bottle 等
            (r'@(?:app|router|bp|blueprint|api|web|handler)\.(?:route|get|post|put|delete|patch|options|head)\s*\(\s*["\']([^"\']+)["\']',
             "decorator"),
            # 通用装饰器 @route('/path')
            (r'@route\s*\(\s*["\']([^"\']+)["\']',
             "decorator"),
            # Django urlpatterns: path('url', view)
            (r'(?:path|url|re_path)\s*\(\s*["\']([^"\']+)["\']',
             "django_urls"),
        ]

        for py_file in self.project_path.rglob("*.py"):
            rel = str(py_file.relative_to(self.project_path))
            if self._is_excluded(rel):
                continue

            self._total_scanned += 1

            try:
                content = py_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
            except Exception:
                continue

            for i, line in enumerate(lines):
                for pattern, ptype in route_patterns:
                    match = re.search(pattern, line, re.IGNORECASE)
                    if not match:
                        continue

                    path = match.group(1)

                    # 确定 HTTP 方法
                    method = "GET"
                    if ptype == "decorator":
                        method_match = re.search(r'(get|post|put|delete|patch|options|head)', line, re.IGNORECASE)
                        if method_match:
                            method = method_match.group(1).upper()
                        # 检查 methods 参数
                        methods_match = re.search(r'methods\s*=\s*\[([^\]]+)\]', line)
                        if methods_match:
                            methods = re.findall(r'["\'](\w+)["\']', methods_match.group(1))
                            method = "/".join(m.upper() for m in methods) if methods else "GET"

                    # 查找函数定义
                    func_name = "unknown"
                    func_line = i + 1
                    for j in range(i + 1, min(i + 15, len(lines))):
                        func_match = re.search(r'(?:async\s+)?def\s+(\w+)\s*\(', lines[j])
                        if func_match:
                            func_name = func_match.group(1)
                            func_line = j + 1
                            break

                    # 确定模块
                    module = "UNK"
                    parts = rel.replace("\\", "/").lower().split("/")
                    if "admin" in parts:
                        module = "ADM"
                    elif "api" in parts:
                        module = "API"
                    elif "home" in parts or "index" in parts:
                        module = "HOME"
                    elif "user" in parts or "member" in parts:
                        module = "USR"

                    self.entries.append(UriEntry(
                        uri_id=self.next_uri_id(module),
                        method=method,
                        request_uri=path,
                        file_path=str(py_file.relative_to(self.project_path)),
                        line_number=func_line,
                        function_name=func_name,
                        parameters=[],
                        auth_required="需登录" if "login" not in func_name.lower() else "无需认证",
                        module=module
                    ))
                    self._total_matched += 1

    # ============================================================
    # JS/TS 通用扫描
    # ============================================================

    def _scan_js_ts(self):
        """扫描 JavaScript/TypeScript 项目"""
        js_dirs_lower = {d.lower() for d in self.JS_ROUTE_DIRS}

        # 通用路由模式
        route_patterns = [
            # Express / Koa / Hapi 风格: router.METHOD(path, handler)
            (r'(?:router|app|server|api)\.(get|post|put|delete|patch|options|head|all)\s*\(\s*["\'`]([^"\'`]+)["\'`]',
             "express"),
            # NestJS / AdonisJS / 装饰器风格: @Get('/path')
            (r'@(Get|Post|Put|Delete|Patch|Options|Head|All)\s*\(\s*["\'`]([^"\'`]+)["\'`]',
             "decorator"),
            # 控制器装饰器
            (r'@Controller\s*\(\s*["\'`]([^"\'`]+)["\'`]',
             "controller_base"),
            # Next.js 文件路由 (通过文件结构推断)
            # 后续在 Python 扫描中处理
        ]

        for ext in ("*.js", "*.ts", "*.jsx", "*.tsx", "*.mjs", "*.cjs"):
            for js_file in self.project_path.rglob(ext):
                rel = str(js_file.relative_to(self.project_path))
                if self._is_excluded(rel):
                    continue

                self._total_scanned += 1

                try:
                    content = js_file.read_text(encoding='utf-8', errors='ignore')
                    lines = content.split('\n')
                except Exception:
                    continue

                # 收集类级别路径
                class_base_path = ""
                for i, line in enumerate(lines):
                    base_match = re.search(r'@Controller\s*\(\s*["\'`]([^"\'`]+)["\'`]', line)
                    if base_match:
                        class_base_path = base_match.group(1)

                for i, line in enumerate(lines):
                    for pattern, ptype in route_patterns:
                        if ptype == "controller_base":
                            continue  # 已处理

                        match = re.search(pattern, line, re.IGNORECASE)
                        if not match:
                            continue

                        http_method = match.group(1).upper()
                        path = match.group(2)

                        # 组合类级别路径
                        if ptype == "decorator":
                            full_path = class_base_path + path
                        else:
                            full_path = path

                        # 查找处理器
                        handler = "anonymous"
                        # 对于 Express 风格，处理器在逗号后
                        if ptype == "express":
                            handler_part = line.split(',')[-1].strip().rstrip(');')
                            handler_match = re.search(r'(\w+)', handler_part)
                            if handler_match:
                                handler = handler_match.group(1)

                        # 确定模块
                        module = "UNK"
                        parts = rel.replace("\\", "/").lower().split("/")
                        if "admin" in parts:
                            module = "ADM"
                        elif "api" in parts:
                            module = "API"
                        elif "home" in parts or "index" in parts:
                            module = "HOME"
                        elif "user" in parts or "member" in parts:
                            module = "USR"

                        self.entries.append(UriEntry(
                            uri_id=self.next_uri_id(module),
                            method=http_method,
                            request_uri=full_path,
                            file_path=str(js_file.relative_to(self.project_path)),
                            line_number=i + 1,
                            function_name=handler,
                            parameters=[],
                            auth_required="需登录",
                            module=module
                        ))
                        self._total_matched += 1

    # ============================================================
    # Java 通用扫描
    # ============================================================

    def _scan_java(self):
        """扫描 Java 项目"""
        java_dirs_lower = {d.lower() for d in self.JAVA_CONTROLLER_DIRS}

        for java_file in self.project_path.rglob("*.java"):
            rel = str(java_file.relative_to(self.project_path))
            if self._is_excluded(rel):
                continue

            self._total_scanned += 1

            try:
                content = java_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
            except Exception:
                continue

            # 提取类级别路径
            class_base = ""
            for i, line in enumerate(lines):
                rm = re.search(r'@RequestMapping\s*\(\s*(?:value\s*=\s*)?\s*"([^"]+)"', line)
                if rm:
                    class_base = rm.group(1)

            for i, line in enumerate(lines):
                # 方法级别路由注解
                method_match = re.search(
                    r'@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?\s*"([^"]+)"',
                    line
                )
                if not method_match:
                    continue

                http_method = method_match.group(1)
                if http_method == "Request":
                    http_method = "GET/POST"
                elif http_method != "Mapping":
                    http_method = http_method.upper()

                method_path = method_match.group(2)
                full_path = class_base + method_path

                # 查找方法名
                func_name = "unknown"
                for j in range(i + 1, min(i + 15, len(lines))):
                    func_match = re.search(r'public\s+[\w<>\[\],\s]+\s+(\w+)\s*\(', lines[j])
                    if func_match:
                        func_name = func_match.group(1)
                        break

                # 确定模块
                module = "UNK"
                parts = rel.replace("\\", "/").lower().split("/")
                if "admin" in parts:
                    module = "ADM"
                elif "api" in parts:
                    module = "API"
                elif "home" in parts or "index" in parts:
                    module = "HOME"
                elif "user" in parts or "member" in parts:
                    module = "USR"

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(module),
                    method=http_method,
                    request_uri=full_path,
                    file_path=str(java_file.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=func_name,
                    parameters=[],
                    auth_required="需登录",
                    module=module
                ))
                self._total_matched += 1

    # ============================================================
    # Go 通用扫描
    # ============================================================

    def _scan_go(self):
        """扫描 Go 项目"""
        go_dirs_lower = {d.lower() for d in self.GO_ROUTE_DIRS}

        for go_file in self.project_path.rglob("*.go"):
            rel = str(go_file.relative_to(self.project_path))
            if self._is_excluded(rel):
                continue
            if "_test" in go_file.stem:
                continue

            self._total_scanned += 1

            try:
                content = go_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
            except Exception:
                continue

            for i, line in enumerate(lines):
                # 匹配多种 Go 路由风格
                # Gin: router.GET("/path", handler)
                # Echo: e.GET("/path", handler)
                # Chi: r.Get("/path", handler)
                # net/http: mux.HandleFunc("/path", handler)
                # Fiber: app.Get("/path", handler)
                method_match = re.search(
                    r'(?:router|engine|mux|app|e|r|srv|server)\.'
                    r'(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|HandleFunc|Handle)\s*\(\s*"([^"]+)"',
                    line, re.IGNORECASE
                )
                if not method_match:
                    continue

                http_method = method_match.group(1).upper()
                if http_method in ("HANDLEFUNC", "HANDLE"):
                    http_method = "GET/POST"
                path = method_match.group(2)

                # 查找处理器
                handler = "HandlerFunc"
                handler_part = line.split(',')[-1].strip().rstrip(')')
                handler_match = re.search(r'(\w+)', handler_part)
                if handler_match:
                    handler = handler_match.group(1)

                # 确定模块
                module = "UNK"
                parts = rel.replace("\\", "/").lower().split("/")
                if "admin" in parts:
                    module = "ADM"
                elif "api" in parts:
                    module = "API"

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(module),
                    method=http_method,
                    request_uri=path,
                    file_path=str(go_file.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=handler,
                    parameters=[],
                    auth_required="需登录",
                    module=module
                ))
                self._total_matched += 1

    # ============================================================
    # C# 通用扫描
    # ============================================================

    def _scan_csharp(self):
        """扫描 C# 项目"""
        for cs_file in self.project_path.rglob("*.cs"):
            rel = str(cs_file.relative_to(self.project_path))
            if self._is_excluded(rel):
                continue

            self._total_scanned += 1

            try:
                content = cs_file.read_text(encoding='utf-8', errors='ignore')
                lines = content.split('\n')
            except Exception:
                continue

            # 提取类级别路由
            class_base = ""
            for i, line in enumerate(lines):
                rm = re.search(r'\[Route\s*\(\s*"([^"]+)"', line)
                if rm:
                    class_base = rm.group(1)

            for i, line in enumerate(lines):
                method_match = re.search(
                    r'\[(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)\s*\(\s*"([^"]+)"',
                    line
                )
                if not method_match:
                    continue

                http_method = method_match.group(1)
                if http_method == "Route":
                    http_method = "GET/POST"
                else:
                    http_method = http_method.replace("Http", "").upper()

                method_path = method_match.group(2)
                full_path = (class_base + "/" + method_path).replace("//", "/") if method_path else class_base

                # 查找方法名
                func_name = "unknown"
                for j in range(i + 1, min(i + 15, len(lines))):
                    func_match = re.search(r'public\s+(?:async\s+)?\w+\s+(\w+)\s*\(', lines[j])
                    if func_match:
                        func_name = func_match.group(1)
                        break

                # 确定模块
                module = "UNK"
                parts = rel.replace("\\", "/").lower().split("/")
                if "admin" in parts:
                    module = "ADM"
                elif "api" in parts:
                    module = "API"

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id(module),
                    method=http_method,
                    request_uri=full_path,
                    file_path=str(cs_file.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=func_name,
                    parameters=[],
                    auth_required="需登录",
                    module=module
                ))
                self._total_matched += 1

    # ============================================================
    # Ruby 通用扫描
    # ============================================================

    def _scan_ruby(self):
        """扫描 Ruby 项目"""
        routes_file = self.project_path / "config" / "routes.rb"
        if not routes_file.exists():
            # 尝试查找其他位置的 routes.rb
            for rb in self.project_path.rglob("routes.rb"):
                if not self._is_excluded(str(rb.relative_to(self.project_path))):
                    routes_file = rb
                    break

        if not routes_file.exists():
            return

        self._total_scanned += 1

        try:
            content = routes_file.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
        except Exception:
            return

        for i, line in enumerate(lines):
            line_stripped = line.strip()

            # 匹配 HTTP 方法路由: get/post/put/delete/patch 'path', to: 'controller#action'
            method_match = re.search(
                r'(get|post|put|delete|patch|head|options)\s+[\'"]([^\'"]+)[\'"]',
                line_stripped, re.IGNORECASE
            )
            if method_match:
                http_method = method_match.group(1).upper()
                path = method_match.group(2)

                to_match = re.search(r"to:\s*['\"]?([^'\"]+)['\"]?", line_stripped)
                controller_action = to_match.group(1) if to_match else "unknown"

                self.entries.append(UriEntry(
                    uri_id=self.next_uri_id("UNK"),
                    method=http_method,
                    request_uri=path,
                    file_path=str(routes_file.relative_to(self.project_path)),
                    line_number=i + 1,
                    function_name=controller_action,
                    parameters=[],
                    auth_required="需登录",
                    module="UNK"
                ))
                self._total_matched += 1

            # 匹配 resources 路由
            resources_match = re.search(r"resources\s+:(\w+)", line_stripped)
            if resources_match:
                resource_name = resources_match.group(1)
                for http_method, action in [
                    ("GET", "index"), ("GET", "show"), ("POST", "create"),
                    ("GET", "new"), ("GET", "edit"), ("PUT", "update"),
                    ("DELETE", "destroy"),
                ]:
                    path = f"/{resource_name}" if action in ("index", "create", "new") else f"/{resource_name}/:id"
                    self.entries.append(UriEntry(
                        uri_id=self.next_uri_id("UNK"),
                        method=http_method,
                        request_uri=path,
                        file_path=str(routes_file.relative_to(self.project_path)),
                        line_number=i + 1,
                        function_name=f"{resource_name}#{action}",
                        parameters=[],
                        auth_required="需登录",
                        module="UNK"
                    ))
                    self._total_matched += 1


# ============================================================
# 扫描器工厂
# ============================================================

class ScannerFactory:
    """
    扫描器工厂

    注册新的扫描器:
        SCANNERS["框架名"] = ScannerClass

    注意: 框架名必须与 FrameworkDetector.INDICATORS 中的键一致
    """

    # 扫描器注册表: 框架名 -> 扫描器类
    # v3.2: CodeIgniter/Yii2/JAX-RS/Play 原映射到 PhpLaravelScanner/JavaSpringBootScanner，
    # 但目录结构与注解体系完全不同，实际扫描结果恒为 0 条（比误报更隐蔽）。
    # 改为 UniversalScanner 兜底（按语言特征目录扫描，至少能产出条目）。
    SCANNERS: Dict[str, Type[BaseUriScanner]] = {
        # PHP
        "Laravel": PhpLaravelScanner,
        "ThinkPHP": PhpThinkPHPScanner,
        "Symfony": PhpSymfonyScanner,
        "CodeIgniter": UniversalScanner,  # v3.2: application/controllers 与 Laravel 结构不符
        "Yii2": UniversalScanner,         # v3.2: controllers/ 与 Laravel 结构不符
        # Python
        "Django": PythonDjangoScanner,
        "Flask": PythonFlaskScanner,
        "FastAPI": PythonFastAPIScanner,
        "Tornado": PythonTornadoScanner,
        "Sanic": PythonSanicScanner,
        "Bottle": PythonSanicScanner,  # 复用 Sanic 扫描器
        "AioHTTP": PythonSanicScanner,  # 复用 Sanic 扫描器
        # Node.js
        "Express": NodeExpressScanner,
        "NestJS": NodeNestJSScanner,
        "Koa": NodeExpressScanner,  # 复用Express扫描器
        "Fastify": NodeFastifyScanner,
        "Hapi": NodeExpressScanner,  # 复用Express扫描器
        # Java
        "Spring Boot": JavaSpringBootScanner,
        "Spring MVC": JavaSpringBootScanner,
        "JAX-RS": UniversalScanner,   # v3.2: @Path/@GET 注解体系与 Spring 不同
        "Play": UniversalScanner,     # v3.2: Routes 文件格式独特
        # Go
        "Gin": GoGinScanner,
        "Echo": GoGinScanner,
        "Fiber": GoGinScanner,  # Fiber 类似 Express，复用 Gin 扫描器
        "Beego": GoGinScanner,  # 复用 Gin 扫描器
        # C#
        "ASP.NET Core": AspNetCoreScanner,
        # Ruby
        "Sinatra": UniversalScanner,  # 通过 UniversalScanner 覆盖
        # Rust
        "Actix-web": UniversalScanner,  # 通过 UniversalScanner 覆盖
        "Axum": UniversalScanner,       # 通过 UniversalScanner 覆盖
        # Python custom frameworks
        "xnote": XnoteScanner,
        # 通用兜底
        "Unknown": UniversalScanner,
        "PHP": UniversalScanner,   # 通用 PHP（无特定框架）
        "Node.js": UniversalScanner,  # 通用 Node.js
    }

    @classmethod
    def create_scanner(cls, framework: str, project_path: Path) -> BaseUriScanner:
        """
        创建对应框架的扫描器

        Args:
            framework: 框架名称
            project_path: 项目路径

        Returns:
            对应框架的扫描器实例（未注册的框架自动回退到 UniversalScanner）
        """
        scanner_class = cls.SCANNERS.get(framework)

        if scanner_class is None:
            # 尝试回退到 UniversalScanner
            scanner_class = UniversalScanner

        return scanner_class(project_path)

    @classmethod
    def get_supported_frameworks(cls) -> List[str]:
        """获取所有已注册扫描器的框架列表"""
        return list(cls.SCANNERS.keys())


# ============================================================
# 主程序
# ============================================================

# 标准模块前缀（与 generate_audit_checklist.py 的 MODULE_DISPLAY_ORDER 对齐）
STANDARD_PREFIXES = {"ADM", "HOME", "USR", "API", "PLG", "SYS"}


def _normalize_prefixes(entries):
    """将扫描器生成的动态前缀映射到 SKILL.md 定义的标准前缀(ADM/HOME/USR/API/PLG/SYS)。

    v3.2 修复: 原逻辑只归一化长度>3的非标准前缀，导致 LAR/SYM/FAI/TOR/SAN/FST
    等恰好 3 字母的框架前缀被跳过，随后被 generate_audit_checklist.py 静默丢弃，
    造成整批 URI 漏审。新逻辑:
      1. 路径/文件命中语义关键词 → 映射到对应标准前缀
      2. 未命中关键词且非标准前缀 → 归入 SYS（不再按长度判断）
    """
    prefix_map = [
        (re.compile(r'(admin|manage|dashboard|后台|backend)', re.I), "ADM"),
        (re.compile(r'(user|member|account|profile|会员|个人)', re.I), "USR"),
        (re.compile(r'(api|rest|service|endpoint|rpc)', re.I), "API"),
        (re.compile(r'(plugin|module|addon|extension|插件)', re.I), "PLG"),
        (re.compile(r'(home|index|front|main|public|welcome|门户|首页|前台)', re.I), "HOME"),
        (re.compile(r'(system|config|sys|setting|monitor|系统|设置)', re.I), "SYS"),
    ]
    changes = 0
    for e in entries:
        search_text = f"{e.file_path} {e.request_uri} {e.module}"
        matched = False
        for pattern, prefix in prefix_map:
            if pattern.search(search_text):
                if e.module != prefix:
                    e.module = prefix
                    changes += 1
                matched = True
                break
        if not matched and e.module not in STANDARD_PREFIXES:
            e.module = "SYS"
            changes += 1
    return changes


def main():
    parser = argparse.ArgumentParser(
        description="通用URI全量扫描工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python scan_uri.py --project /path/to/project
  python scan_uri.py -p /path/to/project -o uri_checklist.json
  python scan_uri.py -p /path/to/project -f ThinkPHP

支持的框架:
  PHP:   Laravel, ThinkPHP, Symfony, CodeIgniter, Yii2
  Python: Django, Flask, FastAPI
  Node.js: Express, NestJS, Koa
  Java:  Spring Boot, Spring MVC
  Go:    Gin, Echo
  C#:    ASP.NET Core
        """
    )
    parser.add_argument("--project", "-p", help="项目路径 (列出框架时不需要)")
    parser.add_argument("--output", "-o", default="uri_checklist.json", help="输出文件路径 (默认: uri_checklist.json)")
    parser.add_argument("--framework", "-f", default="auto", help="指定框架 (auto/detect/框架名)")
    parser.add_argument("--list", "-l", action="store_true", help="列出所有支持的框架")

    args = parser.parse_args()

    # 列出支持的框架
    if args.list:
        print("支持的框架:")
        for fw in ScannerFactory.get_supported_frameworks():
            print(f"  - {fw}")
        return

    if not args.project:
        parser.error("必须指定 --project/-p")
        sys.exit(1)

    project_path = Path(args.project)

    if not project_path.exists():
        print(f"错误: 项目路径不存在: {project_path}", file=sys.stderr)
        sys.exit(1)

    # 检测框架
    if args.framework == "auto" or args.framework == "detect":
        framework = FrameworkDetector.detect(project_path)
        print(f"[+] 检测到框架: {framework}")
    else:
        framework = args.framework
        print(f"[+] 指定框架: {framework}")

    # 创建扫描器
    scanner = ScannerFactory.create_scanner(framework, project_path)

    # 如果使用 UniversalScanner 兜底，打印提示
    if isinstance(scanner, UniversalScanner):
        print(f"[!] 未找到框架 '{framework}' 的专用扫描器，使用通用扫描器 (UniversalScanner) 兜底")
        print(f"[!] 通用扫描器按语言模式提取路由，覆盖率可能不如专用扫描器")
        print(f"[!] 如需优化，请使用 --framework 参数指定框架或添加专用扫描器")
        if framework in ("Unknown", "auto", "detect"):
            print(f"[!] 提示: 可使用 --framework 参数手动指定框架名称")

    # 执行扫描
    print(f"[+] 开始扫描...")
    entries = scanner.scan()

    # 前缀标准化
    prefix_changes = _normalize_prefixes(entries)
    if prefix_changes > 0:
        print(f"[+] 标准化 {prefix_changes} 个 URI 的模块前缀到 ADM/HOME/USR/API/PLG/SYS")

    # 转换为字典
    entries_data = [e.to_dict() for e in entries]

    # 按模块统计
    module_stats = {}
    for e in entries:
        module_stats[e.module] = module_stats.get(e.module, 0) + 1

    # 生成结果
    result = ScanResult(
        project_name=project_path.name,
        tech_stack=framework,
        total_uris=len(entries),
        modules=module_stats,
        entries=entries_data,
        scan_time=datetime.now().isoformat(),
        framework_detected=framework
    )

    # 写入输出文件
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(result.to_dict(), indent=2, ensure_ascii=False),
        encoding='utf-8'
    )

    print(f"[+] 扫描完成!")
    print(f"    总接口数: {len(entries)}")
    print(f"    模块分布: {module_stats}")
    print(f"    输出文件: {output_path}")


if __name__ == "__main__":
    main()
