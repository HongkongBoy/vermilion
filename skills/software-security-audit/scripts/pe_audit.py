#!/usr/bin/env python3
"""pe_audit.py：Windows 可执行程序（PE）静态安全审计。

用 pefile 解析 PE 结构，输出结构化 JSON 供 Agent 研判：
  - 安全特性基线（ASLR / DEP / CFG / GS）
  - 数字签名（Security 目录存在性）
  - 危险/可疑导入 API（进程注入/提权/自启/键盘记录/反调试/远控等）
  - 节区熵（加壳线索）
  - 可疑字符串（URL / IP / 疑似密钥）

用法：python pe_audit.py <pe_path>
只做静态读取，不运行样本。
"""
import json
import re
import sys

# 强制 UTF-8 输出，确保 Go 侧 exec 拿到的中文 JSON 字段不被本机代码页破坏。
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

try:
    import pefile
except ImportError:
    print(json.dumps({"error": "pefile 未安装，请 pip install pefile"}, ensure_ascii=False))
    sys.exit(1)

# 危险/可疑 API 清单（按类别）。命中导入表才报告。
SUSPICIOUS_APIS = {
    "进程注入": ["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread",
                 "WriteProcessMemory", "NtWriteVirtualMemory", "VirtualAllocEx", "VirtualProtectEx",
                 "SetThreadContext", "QueueUserAPC", "NtQueueApcThread", "MapViewOfFile"],
    "提权": ["AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValue", "ImpersonateLoggedOnUser",
             "SetThreadToken", "ImpersonateNamedPipeClient"],
    "注册表自启": ["RegSetValueEx", "RegCreateKeyEx", "RegOpenKeyEx", "RegDeleteValue"],
    "键盘/输入记录": ["SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
                    "GetKeyState", "GetKeyboardState", "GetRawInputData"],
    "反调试/反分析": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                     "OutputDebugString", "SetUnhandledExceptionFilter", "GetTickCount"],
    "远控/网络": ["WSAStartup", "socket", "connect", "InternetOpen", "InternetConnect", "URLDownloadToFile",
                  "WinHttpOpen", "WinHttpConnect", "WSAConnect", "bind", "listen", "recv", "send"],
    "执行/加载": ["WinExec", "ShellExecute", "ShellExecuteEx", "CreateProcess", "CreateProcessA", "CreateProcessW",
                  "LoadLibrary", "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "system"],
    "服务/持久化": ["CreateService", "StartService", "OpenSCManager", "ChangeServiceConfig",
                    "CreateScheduledTask", "RegisterServiceCtrlHandler"],
    "进程枚举/操控": ["CreateToolhelp32Snapshot", "Process32First", "Process32Next", "EnumProcesses",
                     "OpenProcess", "TerminateProcess", "NtOpenProcess"],
    "文件操作": ["CreateFile", "WriteFile", "DeleteFile", "CopyFile", "CreateFileMapping"],
}

# 高度危险（几乎必报）的 API，独立强调。
CRITICAL_APIS = {
    "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx", "SetWindowsHookEx",
    "AdjustTokenPrivileges", "IsDebuggerPresent", "URLDownloadToFile", "WinExec",
}

URL_RE = re.compile(rb'https?://[^\s"\'<>]+', re.IGNORECASE)
IP_RE = re.compile(rb'\b(?:\d{1,3}\.){3}\d{1,3}\b')
SECRET_RE = re.compile(rb'(?i)(api[_-]?key|secret|token|password|passwd|access[_-]?key|private[_-]?key)\s*[:=]\s*[\w\-]{8,}')


def entropy(data):
    if not data:
        return 0.0
    import math
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq if c > 0)


def main(path):
    try:
        pe = pefile.PE(path, fast_load=True)
    except Exception as e:
        print(json.dumps({"file": path, "error": f"PE 解析失败: {e}"}, ensure_ascii=False))
        sys.exit(1)

    # 安全特性
    dll = pe.OPTIONAL_HEADER.DllCharacteristics
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040  # ASLR
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100      # DEP
    IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000       # CFG
    features = {
        "aslr": bool(dll & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
        "dep": bool(dll & IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
        "cfg": bool(dll & IMAGE_DLLCHARACTERISTICS_GUARD_CF),
        "gs": False,  # /GS 需 Load Config SecurityCookie，fast_load 下不深挖，按概览留 false 并在 note 说明
    }

    # 数字签名（Security 目录）
    signed = hasattr(pe, "DIRECTORY_ENTRY_SECURITY") and pe.DIRECTORY_ENTRY_SECURITY is not None

    # 导入表（fast_load 需要 parse）
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception:
        pass
    suspicious = []
    all_imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode(errors="ignore") if entry.dll else ""
            for imp in entry.imports:
                if imp.name:
                    name = imp.name.decode(errors="ignore")
                    all_imports.append(name)
                    cat = None
                    for c, names in SUSPICIOUS_APIS.items():
                        if name in names:
                            cat = c
                            break
                    if cat:
                        suspicious.append({"dll": dll, "api": name, "category": cat, "critical": name in CRITICAL_APIS})
    import_dll_count = len(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))

    # 节区熵
    sections = []
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode(errors="ignore")
        data = s.get_data()
        sections.append({
            "name": nm,
            "entropy": round(entropy(data), 2),
            "size": len(data),
        })
    high_entropy = [s for s in sections if s["entropy"] >= 7.0]
    packed_hint = ""
    if high_entropy and import_dll_count <= 3:
        packed_hint = "可能加壳/加密（高熵节区 + 导入表稀疏）"
    elif high_entropy:
        packed_hint = "存在高熵节区（可能含加密数据或加壳）"

    # 字符串（从可读节区提取前若干，扫描 URL/IP/密钥）
    urls, ips, secrets = set(), set(), set()
    scanned = 0
    for s in pe.sections:
        data = s.get_data()
        if len(data) > 2_000_000 or scanned > 8_000_000:
            continue
        urls.update(m.group().decode(errors="ignore") for m in URL_RE.finditer(data))
        ips.update(m.group().decode(errors="ignore") for m in IP_RE.finditer(data))
        secrets.update(m.group().decode(errors="ignore") for m in SECRET_RE.finditer(data))
        scanned += len(data)

    verdict = {
        "file": path,
        "pe_info": {
            "machine": hex(pe.FILE_HEADER.Machine),
            "subsystem": pe.OPTIONAL_HEADER.Subsystem,
            "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        },
        "security_features": features,
        "signed": signed,
        "packed_hint": packed_hint,
        "import_dll_count": import_dll_count,
        "suspicious_imports": suspicious,
        "critical_count": sum(1 for x in suspicious if x["critical"]),
        "sections": sections,
        "strings_hits": {
            "urls": sorted(urls)[:20],
            "ips": sorted(ips)[:20],
            "secrets": sorted(secrets)[:10],
        },
        "note": "gs(/GS 栈保护)未在此概览中深挖；数字签名仅判断 Security 目录存在，未验证证书链有效性。",
    }
    print(json.dumps(verdict, ensure_ascii=False))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"error": "用法: python pe_audit.py <pe_path>"}, ensure_ascii=False))
        sys.exit(1)
    main(sys.argv[1])