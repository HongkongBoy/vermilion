"""
mcp_server.py — minihunt-core MCP server (代码级整合第一步)

把 minihunt 的「微信小程序操控引擎」以 MCP 工具形式暴露给 artex Agent。
设计要点：
  - 复用 src/ 引擎(DebugEngine/navigator/auditors)与 PenetrationAgent 的 ToolRegistry，
    不改动 minihunt 的 56 个工具 handler；
  - 「脑」(LLM/前端/画板/报告)不在本进程，由 artex 接管；
  - streamable-http 模式(引擎是常驻有状态进程，不能用 stdio)。

运行：python mcp_server.py   → 监听 127.0.0.1:8801 (MCP streamable-http)
"""
import asyncio
import json
from contextlib import asynccontextmanager
import sys
from pathlib import Path

# 确保 src / webapp 可导入（脚本放在 minihunt 根目录）
_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from src.cli import CliOptions, CDP_PORT
from src.logger import Logger
from src.engine import DebugEngine
from src.navigator import MiniProgramNavigator
from src.cloud_audit import CloudAuditor
from src.wxapi_audit import WxApiAuditor
from webapp.state import AppState
from webapp.ai.providers import AIProviderManager
from webapp.ai.agent import PenetrationAgent
from webapp.pentest.report import ReportBuilder
from src.proxy_capture import ProxyCapture

from mcp.server.fastmcp import FastMCP

# ── 组装（复刻 webapp/app.py 的引擎装配，去掉 FastAPI/前端/AI 循环） ──
options = CliOptions(cdp_port=CDP_PORT, debug_main=False, debug_frida=False)
logger = Logger(options)
state = AppState()
engine = DebugEngine(options, logger, [])
navigator = MiniProgramNavigator(engine)
cloud_auditor = CloudAuditor(engine)
wxapi_auditor = WxApiAuditor(engine)
ai_manager = AIProviderManager()
report_builder = ReportBuilder()  # noqa: F841  # 与 agent 构造签名对齐，占位
agent = PenetrationAgent(ai_manager, state, engine, navigator, cloud_auditor, wxapi_auditor)
proxy_capture = ProxyCapture(logger)
state.bind(engine, navigator, cloud_auditor, wxapi_auditor, logger, ai_manager, agent, report_builder)
state.proxy_capture = proxy_capture

# artex 流量回传地址（同机）
ARTEX_INGEST_URL = "http://127.0.0.1:8787/api/traffic/ingest"

@asynccontextmanager
async def minihunt_lifespan(_app):
    """幂等启动调试引擎。

    关键：streamable-http 模式下 lifespan 会随每个 MCP transport/session 反复触发，
    若每次 `engine.start()`，hook.js 里的 `Interceptor.replace` 会重复替换同一函数，
    抛 "already replaced this function" 并导致小程序进程崩溃（之前闪退的根因）。
    因此只在引擎尚未注入时启动一次；也不在 lifespan 出口 stop——引擎随进程常驻，
    进程退出时由系统回收。
    """
    try:
        if not engine.status.get("frida"):
            await engine.start()
            logger.info("[auto-start] engine started")
    except Exception as e:
        logger.error(f"[auto-start] engine.start failed: {e}")
    yield


mcp = FastMCP("minihunt-core", lifespan=minihunt_lifespan)


def _dump(result) -> str:
    """把工具返回的字典/列表转成文本，供 MCP 返回。"""
    if isinstance(result, (dict, list)):
        return json.dumps(result, ensure_ascii=False, default=str)
    return str(result)


async def _run_tool(name: str, arguments: dict) -> str:
    result = await agent.registry.execute(name, arguments)
    return _dump(result)


# ── 引擎管理工具（新增，不在 56 个里） ──

@mcp.tool()
async def engine_status() -> str:
    """读取小程序引擎状态（frida 注入 / miniapp 连接 / devtools / WMPF 版本）。"""
    return _dump({
        "status": dict(engine.status),
        "connected": bool(engine.miniapp_clients),
    })


@mcp.tool()
async def engine_start() -> str:
    """启动调试引擎（Frida 注入微信 + CDP 通道）。需微信 PC 已登录并打开小程序。"""
    try:
        await engine.start()
        return _dump({"ok": True, "status": dict(engine.status)})
    except Exception as e:
        return _dump({"ok": False, "error": str(e), "status": dict(engine.status)})


@mcp.tool()
async def engine_reconnect() -> str:
    """断连后重建引擎（stop + start）。小程序操控类工具无响应时优先调用。"""
    return await _run_tool("reconnect_engine", {})


# ── 信息收集 / 源码分析 ──

@mcp.tool()
async def get_app_info(appid: str = "") -> str:
    """获取当前小程序基本信息（appid、名称、入口页）。"""
    return await _run_tool("get_app_info", {"appid": appid})


@mcp.tool()
async def list_miniapps() -> str:
    """列出当前所有已打开(已连接到调试通道)的小程序：appid + 名称 + 序号。用户据此勾选要测试哪一个。"""
    result = []
    original = engine.miniapp_primary
    try:
        for i, ws in enumerate(list(engine.miniapp_clients)):
            engine.miniapp_primary = ws
            info = {}
            err = ""
            try:
                await navigator.fetch_config()
                info = dict(navigator.app_info)
            except Exception as e:
                err = f"fetch_config: {type(e).__name__}: {e}"
            if not info.get("appid"):
                try:
                    r = await engine.evaluate_js(
                        "JSON.stringify((function(){try{"
                        "var f=(window.nav&&window.nav.wxFrame)||window;"
                        "var a=f.wx&&f.wx.getAccountInfoSync&&f.wx.getAccountInfoSync();"
                        "return (a&&a.miniProgram&&a.miniProgram.appId)||''"
                        "}catch(e){return ''}})())",
                        timeout=5.0,
                    )
                    v = r.get("result", {}).get("result", {}).get("value", "")
                    if v:
                        try:
                            appid = json.loads(v)
                        except (json.JSONDecodeError, TypeError):
                            appid = v.strip().strip('"')
                        if appid:
                            info["appid"] = appid
                except Exception:
                    pass
            # 名称兜底：多字段路径读小程序名称（accountInfo.appAccount.nickname / appname 等）
            if info.get("appid") and not info.get("name"):
                try:
                    r = await engine.evaluate_js(
                        "JSON.stringify((function(){try{"
                        "var f=(window.nav&&window.nav.wxFrame)||window;"
                        "var c=f.__wxConfig||{};"
                        "var ai=c.accountInfo||{};"
                        "return {"
                        "name:((ai.appAccount&&ai.appAccount.nickname)||ai.nickname||c.appname||c.appName||c.nickname||''),"
                        "ai_keys:Object.keys(ai).slice(0,20).join(',')"
                        "};"
                        "}catch(e){return {name:'',ai_keys:'ERR:'+e.message}}})())",
                        timeout=6.0,
                    )
                    v = r.get("result", {}).get("result", {}).get("value", "")
                    if v:
                        try:
                            d = json.loads(v)
                            if d.get("name"):
                                info["name"] = d.get("name")
                            else:
                                info["_ai_keys"] = d.get("ai_keys", "")
                        except (json.JSONDecodeError, TypeError):
                            pass
                except Exception:
                    pass
            # 仍为空：附带诊断信息，便于定位
            debug = ""
            if not info.get("appid"):
                try:
                    r = await engine.evaluate_js(
                        "JSON.stringify({"
                        "has_nav:!!window.nav,"
                        "nav_wxframe:!!(window.nav&&window.nav.wxFrame),"
                        "wxconfig_keys:(function(){try{var f=(window.nav&&window.nav.wxFrame)||window;var c=f.__wxConfig;return c?Object.keys(c).slice(0,25).join(','):'NO_WXCONFIG'}catch(e){return 'ERR:'+e.message}})(),"
                        "nframes:(window.frames?window.frames.length:0)"
                        "})",
                        timeout=6.0,
                    )
                    debug = r.get("result", {}).get("result", {}).get("value", "")
                except Exception as e:
                    debug = f"diag_error: {type(e).__name__}: {e}"
            row = {"index": i + 1, "appid": info.get("appid", ""), "name": info.get("name", "")}
            if err:
                row["error"] = err
            if info.get("_ai_keys"):
                row["debug"] = "accountInfo keys: " + info.get("_ai_keys", "")
            if debug and not info.get("appid"):
                row["debug"] = ((row.get("debug", "") or "") + " " + debug).strip()
            result.append(row)
    finally:
        engine.miniapp_primary = original
    return json.dumps({"count": len(result), "miniapps": result}, ensure_ascii=False, default=str)


@mcp.tool()
async def list_routes(offset: int = 0, limit: int = 120, appid: str = "") -> str:
    """列出小程序所有页面路由（含 tabBar，大清单分页）。"""
    return await _run_tool("list_routes", {"offset": offset, "limit": limit, "appid": appid})


@mcp.tool()
async def get_storage(key: str = "", offset: int = 0, limit: int = 40, appid: str = "") -> str:
    """读取小程序本地缓存：无 key=按 key 枚举；传 key=完整读取该项。"""
    args = {"offset": offset, "limit": limit, "appid": appid}
    if key:
        args["key"] = key
    return await _run_tool("get_storage", args)


@mcp.tool()
async def static_scan(appid: str = "") -> str:
    """静态扫描所有 JS 脚本，提取云函数引用/数据库集合/文件操作。"""
    return await _run_tool("static_scan", {"appid": appid})


@mcp.tool()
async def scan_sensitive(scan_dir: str) -> str:
    """扫描已解包目录的敏感信息（密钥/JWT/手机号/身份证等，727+ 规则）。"""
    return await _run_tool("scan_sensitive", {"scan_dir": scan_dir})


@mcp.tool()
async def decompile_wxapkg(appid: str, packages_dir: str = "") -> str:
    """解密解包本地 wxapkg 小程序包。"""
    args = {"appid": appid}
    if packages_dir:
        args["packages_dir"] = packages_dir
    return await _run_tool("decompile_wxapkg", args)


# ── 真实操控 ──

@mcp.tool()
async def ui_snapshot(appid: str = "") -> str:
    """对小程序当前页面拍 UI 快照，枚举全部可见可交互元素（含 aid 编号/CSS）。"""
    return await _run_tool("ui_snapshot", {"appid": appid})


@mcp.tool()
async def tap_element(aid: int | None = None, text: str | None = None, selector: str | None = None, appid: str = "") -> str:
    """在小程序页面真实点击元素：推荐 aid（ui_snapshot 返回），也可 text/selector。"""
    args = {k: v for k, v in {"aid": aid, "text": text, "selector": selector}.items() if v is not None}
    args["appid"] = appid
    return await _run_tool("tap_element", args)


@mcp.tool()
async def fill_input(value: str, aid: int | None = None, text: str | None = None,
                     selector: str | None = None, clear: bool = True, appid: str = "") -> str:
    """向输入框填写数据：value 必填，aid/text/selector 定位输入框。"""
    args = {"value": value, "clear": clear, "appid": appid}
    for k, v in {"aid": aid, "text": text, "selector": selector}.items():
        if v is not None:
            args[k] = v
    return await _run_tool("fill_input", args)


@mcp.tool()
async def navigate_to(route: str, appid: str = "") -> str:
    """跳转到指定页面路由（自动选择 switchTab/navigateTo）。"""
    return await _run_tool("navigate_to", {"route": route, "appid": appid})


@mcp.tool()
async def evaluate_js(expression: str, appid: str = "") -> str:
    """在 webview 渲染层 JS 上下文执行代码并返回结果（只能访问页面 DOM/BOM）。"""
    return await _run_tool("evaluate_js", {"expression": expression, "appid": appid})


# ── 状态读取 / 篡改 ──

@mcp.tool()
async def get_page_state(appid: str = "") -> str:
    """读取当前页面逻辑层状态：路由、URL 参数、页面 data（内部状态字段）。"""
    return await _run_tool("get_page_state", {"appid": appid})


@mcp.tool()
async def set_page_data(key: str, value: str, appid: str = "") -> str:
    """篡改页面 data 字段（setData 语义，支持 a.b.c 路径），绕过前端鉴权。"""
    # value 可能是 JSON 字符串，尝试解析回原始类型
    try:
        parsed = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        parsed = value
    return await _run_tool("set_page_data", {"key": key, "value": parsed, "appid": appid})


@mcp.tool()
async def get_app_data(appid: str = "") -> str:
    """读取 App.globalData（全局共享状态，常含登录态/用户信息）。"""
    return await _run_tool("get_app_data", {"appid": appid})


# ── HTTP / 流量（复用 artex 之前已抓到的流量体系，这里保留 http_request 作为直连补刀） ──

@mcp.tool()
async def http_request(url: str, method: str = "GET", headers: str = "", body: str = "", appid: str = "") -> str:
    """直接发 HTTP 请求测试后端（自动带凭证/微信指纹头）。headers 为 JSON 字符串。"""
    args = {"url": url, "method": method, "appid": appid}
    if headers:
        try:
            args["headers"] = json.loads(headers)
        except json.JSONDecodeError:
            args["headers"] = {}
    if body:
        args["body"] = body
    return await _run_tool("http_request", args)


# ── 源码分析（反编译产物检索） ──

@mcp.tool()
async def read_decompiled_file(file_path: str, offset: int = 0, max_lines: int = 200) -> str:
    """读取解包后的文件内容（源码审计）。file_path 为 decompiled/<appid>/ 下相对路径；目录则返回列表。"""
    return await _run_tool("read_decompiled_file", {"file_path": file_path, "offset": offset, "max_lines": max_lines})


@mcp.tool()
async def search_decompiled(appid: str, pattern: str, file_glob: str = "*.js",
                            is_regex: bool = False, max_results: int = 60, context: int = 0) -> str:
    """在反编译产物里跨文件搜索关键字/正则（带文件名+行号+上下文）。找接口定义/字段名的首选。"""
    return await _run_tool("search_decompiled", {
        "appid": appid, "pattern": pattern, "file_glob": file_glob,
        "is_regex": is_regex, "max_results": max_results, "context": context,
    })


@mcp.tool()
async def extract_identifiers(appid: str, file_glob: str = "*.js", kind: str = "api",
                              keyword: str = "", max_results: int = 80) -> str:
    """从反编译产物提取真实存在的字符串字面量（api/url/field/str），替代盲猜搜索词。"""
    return await _run_tool("extract_identifiers", {
        "appid": appid, "file_glob": file_glob, "kind": kind,
        "keyword": keyword, "max_results": max_results,
    })


@mcp.tool()
async def get_code_context(appid: str, anchor: str, file_path: str = "",
                           before_lines: int = 40, after_lines: int = 60, beautified: bool = True) -> str:
    """按字面量锚点返回包含它的完整函数体（分析自定义签名头/加密参数的核心工具）。"""
    args = {"appid": appid, "anchor": anchor, "before_lines": before_lines,
            "after_lines": after_lines, "beautified": beautified}
    if file_path:
        args["file_path"] = file_path
    return await _run_tool("get_code_context", args)


@mcp.tool()
async def find_references(appid: str, symbol: str, file_glob: str = "*.js", max_results: int = 60) -> str:
    """跨文件引用聚类：符号/字面量出现位置按 定义/赋值/使用 分档，跟调用链与数据流。"""
    return await _run_tool("find_references", {
        "appid": appid, "symbol": symbol, "file_glob": file_glob, "max_results": max_results,
    })


@mcp.tool()
async def beautify_code(appid: str, file_path: str, force: bool = False) -> str:
    """把压缩 bundle 格式化成可读代码（缓存到 .beautified/），签名/加密参数需读代码时先跑。"""
    return await _run_tool("beautify_code", {"appid": appid, "file_path": file_path, "force": force})


# ── 凭据 / 逻辑层重放 / 云函数 ──

@mcp.tool()
async def get_credentials() -> str:
    """自动聚合小程序内认证凭据：扫本地存储/globalData/页面 data 三层，按 token/session/openid/uid/jwt/cookie 等关键词。"""
    return await _run_tool("get_credentials", {})


@mcp.tool()
async def wx_request(url: str, method: str = "GET", data: str = "", header: str = "") -> str:
    """在小程序逻辑层上下文里调 wx.request 发请求（自动带客户端环境与加密链路；data/header 为 JSON 字符串）。"""
    args = {"url": url, "method": method}
    if data:
        try:
            args["data"] = json.loads(data)
        except (json.JSONDecodeError, TypeError):
            args["data"] = data
    if header:
        try:
            args["header"] = json.loads(header)
        except (json.JSONDecodeError, TypeError):
            args["header"] = {}
    return await _run_tool("wx_request", args)


@mcp.tool()
async def replay_api(api_name: str, data: str = "") -> str:
    """重放 wx.* API 调用（修改参数测越权）。data 为 JSON 字符串。"""
    args = {"api_name": api_name}
    if data:
        try:
            args["data"] = json.loads(data)
        except (json.JSONDecodeError, TypeError):
            args["data"] = data
    return await _run_tool("replay_api", args)


@mcp.tool()
async def capture_cloud() -> str:
    """开启云函数调用捕获（自动 Hook wx.cloud.callFunction）。"""
    return await _run_tool("capture_cloud", {})


@mcp.tool()
async def get_cloud_calls() -> str:
    """获取已捕获的云函数调用列表。"""
    return await _run_tool("get_cloud_calls", {})


@mcp.tool()
async def call_cloud(name: str, data: str = "") -> str:
    """手动调用云函数（参数篡改测试）。data 为 JSON 字符串。"""
    args = {"name": name}
    if data:
        try:
            args["data"] = json.loads(data)
        except (json.JSONDecodeError, TypeError):
            args["data"] = data
    return await _run_tool("call_cloud", args)


# ── 竞态 / 并发 ──

@mcp.tool()
async def concurrent_request(url: str, method: str = "GET", headers: str = "",
                             body: str = "", content_type: str = "", count: int = 10,
                             no_credentials: bool = False) -> str:
    """并发发多个相同请求（测竞态条件，如重复领券/超卖）。headers/body 为 JSON 字符串。"""
    args = {"url": url, "method": method, "count": count, "no_credentials": no_credentials}
    if headers:
        try:
            args["headers"] = json.loads(headers)
        except (json.JSONDecodeError, TypeError):
            args["headers"] = {}
    if body:
        try:
            args["body"] = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            args["body"] = body
    if content_type:
        args["content_type"] = content_type
    return await _run_tool("concurrent_request", args)


@mcp.tool()
async def burst_request(url: str, method: str = "GET", headers: str = "",
                        body: str = "", content_type: str = "", count: int = 40,
                        no_credentials: bool = False) -> str:
    """高速并发（一秒内 30~100 个相同包），对同时性要求严格的竞态测试。headers/body 为 JSON 字符串。"""
    args = {"url": url, "method": method, "count": count, "no_credentials": no_credentials}
    if headers:
        try:
            args["headers"] = json.loads(headers)
        except (json.JSONDecodeError, TypeError):
            args["headers"] = {}
    if body:
        try:
            args["body"] = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            args["body"] = body
    if content_type:
        args["content_type"] = content_type
    return await _run_tool("burst_request", args)


# ── 抓包（内嵌 HTTP 捕获代理） ──

@mcp.tool()
async def capture_proxy(action: str, mode: str = "local") -> str:
    """开启/停止内嵌 HTTP 捕获代理。action=start|stop；mode=local(进程级透明捕获，默认)。"""
    return await _run_tool("capture_proxy", {"action": action, "mode": mode})


@mcp.tool()
async def get_http_captures(limit: int = 30, url_filter: str = "") -> str:
    """获取代理捕获的完整 HTTP 数据包（含 Cookie/签名头/请求体/响应体）。"""
    args = {"limit": limit}
    if url_filter:
        args["url_filter"] = url_filter
    return await _run_tool("get_http_captures", args)


@mcp.tool()
async def get_app_traffic() -> str:
    """读取 wx.request 钩子记录的业务请求（每条带 appid，已按小程序精确隔离，不混录其他小程序流量）。"""
    try:
        items = await navigator.drain_traffic()
        return json.dumps({"count": len(items), "traffic": items}, ensure_ascii=False, default=str)
    except Exception as e:
        return json.dumps({"count": 0, "traffic": [], "error": str(e)}, ensure_ascii=False)


@mcp.tool()
async def get_capture_detail(capture_id: int) -> str:
    """按 capture_id 下钻单条捕获的完整数据包（全部请求头全值/请求体/响应体）。"""
    return await _run_tool("get_capture_detail", {"capture_id": capture_id})


@mcp.tool()
async def sync_traffic(limit: int = 50) -> str:
    """把 minihunt 抓到的 HTTP 流量回传 artex「流量」页（POST /api/traffic/ingest）。

    两路流量：
    - 进程级透明代理(mitmdump)的流量：无 appid，覆盖全（含渲染/底层）
    - wx.request 钩子的流量：带 appid，精确按小程序隔离（payload.appid 字段）
    返回回传条数。
    """
    import base64
    import httpx

    ok = 0
    failed = 0
    errors = []
    total = 0

    def _post(payload):
        nonlocal ok, failed
        try:
            r = httpx.post(ARTEX_INGEST_URL, json=payload, timeout=10)
            if r.status_code == 200:
                ok += 1
            else:
                failed += 1
                errors.append(f"http {r.status_code}: {r.text[:120]}")
        except Exception as e:
            failed += 1
            errors.append(str(e))

    # 1. mitmdump 进程级透明代理的流量（网络层，无 appid）
    pc = getattr(state, "proxy_capture", None)
    if pc:
        captures = list(getattr(pc, "captures", []) or [])
        recent = captures[-int(limit):] if int(limit) > 0 else captures
        for c in recent:
            try:
                url_ = c.get("url") or ""
                if not url_:
                    continue
                method = c.get("method") or "GET"
                result = c.get("result") or {}
                status = int(result.get("status") or 0)
                req_headers = c.get("headers") or {}
                resp_headers = result.get("headers") or {}
                req_body = (c.get("postData") or "").encode("utf-8", "ignore")
                resp_body = (result.get("body") or "").encode("utf-8", "ignore")
                content_type = resp_headers.get("content-type") or resp_headers.get("Content-Type") or ""
                req_head = f"{method} {url_}\n" + "\n".join(f"{k}: {v}" for k, v in req_headers.items())
                resp_head = f"HTTP/1.1 {status}\n" + "\n".join(f"{k}: {v}" for k, v in resp_headers.items())
                total += 1
                _post({
                    "url": url_, "method": method, "status": status,
                    "req_head": req_head, "req_body": base64.b64encode(req_body).decode(),
                    "resp_head": resp_head, "resp_body": base64.b64encode(resp_body).decode(),
                    "content_type": content_type, "captured_at": int(c.get("ts") or 0),
                })
            except Exception as e:
                failed += 1
                errors.append(str(e))

    # 2. wx.request 钩子的流量（应用层，带 appid，精确隔离）
    try:
        app_traffic = await navigator.drain_traffic()
        for a in app_traffic:
            try:
                url_ = a.get("url") or ""
                if not url_:
                    continue
                appid = a.get("appid") or ""
                method = a.get("method") or "GET"
                req_headers = a.get("header") or {}
                data = a.get("data")
                req_body = json.dumps(data, ensure_ascii=False).encode("utf-8", "ignore") if data is not None else b""
                req_head = f"{method} {url_}\n" + "\n".join(
                    f"{k}: {v}" for k, v in req_headers.items() if isinstance(k, str) and isinstance(v, str))
                total += 1
                _post({
                    "url": url_, "method": method, "status": 0,
                    "req_head": req_head, "req_body": base64.b64encode(req_body).decode(),
                    "resp_head": "", "resp_body": "",
                    "content_type": "", "captured_at": int(a.get("ts") or 0) // 1000,
                    "appid": appid,
                })
            except Exception as e:
                failed += 1
                errors.append(str(e))
    except Exception as e:
        errors.append(f"drain_traffic: {e}")

    return json.dumps(
        {"ok": True, "ingested": ok, "failed": failed, "total": total, "errors": errors[:5]},
        ensure_ascii=False,
    )


if __name__ == "__main__":
    # streamable-http：artex 的 MCP 客户端通过 http://127.0.0.1:8801 连接
    import uvicorn
    uvicorn.run(mcp.streamable_http_app(), host="127.0.0.1", port=8801)