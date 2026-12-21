#!/usr/bin/env python3
r"""
Step 3 统一编排引擎 (v4.0)

v4.0 重大简化:
- 合并 poll_loop + sync_checklist + update_agent_tracker 功能
- agent_tracker.last_artifact_mtime: 由主Agent根据成果物文件mtime自动更新
- 停滞检测单一来源: last_artifact_mtime 超时 10 分钟
- 超时agent: 自动重置无成果物的URI
- 主Agent 流程: auto-pilot → 验收 → 创建新Agent

命令:
  auto-pilot   一站式: 更新tracker + 分析 + 清理 + 预分配 + 进度输出
  track-status 只更新tracker状态(不分析)
  batch-assign 批量分配
  batch-cleanup 批量清理

Usage:
  python step3_ops.py --audit-dir <DIR> auto-pilot
"""

import argparse
import json
import os
import re
import sys
import time
from collections import defaultdict
from datetime import datetime

# ============================================================
# 常量
# ============================================================
STALL_TIMEOUT = 600          # 已有产出的 agent 停滞判定阈值（10分钟）
COLD_START_TIMEOUT = 900     # 尚无任何产出的 agent 停滞判定阈值（15分钟）
                             # v4.2: 冷启动单独阈值——复杂 URI 的 7 阶段审计
                             # （大量 Read/grep）超过 10 分钟属正常，避免假停滞
PENDING_CREATE_TIMEOUT = 300 # 预分配后 Agent 创建失败的回收阈值（5分钟）
                             # v4.2: task_id 停留 "pending" 超过此时间视为创建失败，
                             # 自动回收 agent 并重置其 URI（修复创建失败导致 URI 永久卡死）
TARGET_ACTIVE = 5
URIS_PER_AUDITOR = 5

# ============================================================
# 状态映射
# ============================================================
ASSIGN_MAP = {"未分配": "📋未分配", "已分配": "📌已分配"}
AUDIT_MAP = {"待审计": "⏳待审计", "审计中": "🔄审计中", "审计完成": "✅审计完成",
             "存疑待验证": "⚠️存疑待验证", "无法审计": "❌无法审计"}
QUALITY_MAP = {"待验收": "⏳待验收", "已通过": "✅已通过", "已打回": "❌已打回"}

# ============================================================
# 工具函数
# ============================================================
def ts():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def _atomic_write_text(path, text):
    """原子写: 先写 .tmp 再 os.replace，避免主Agent与auditor并发写时产生半截文件"""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)

def read_json(path):
    if not os.path.exists(path): return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def write_json(path, data):
    _atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2))

def read_checklist(audit_dir):
    path = os.path.join(audit_dir, "audit_checklist.md")
    if not os.path.exists(path): return None, {}
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    lines = content.split("\n")
    uri_map = {}
    for i, line in enumerate(lines):
        m = re.match(r'\|\s*\d+\s*\|\s*([A-Z]{3,4}-\d{3})\s*\|', line)
        if m:
            uri_map[m.group(1)] = i
    return lines, uri_map

def write_checklist(audit_dir, lines):
    path = os.path.join(audit_dir, "audit_checklist.md")
    _atomic_write_text(path, "\n".join(lines))

def update_cl(line, assign=None, audit=None, quality=None):
    m = re.match(r'^(\|\s*\d+\s*\|\s*[A-Z]{3,4}-\d{3}\s*\|.*?\|.*?\|.*?\|.*?\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|.*)$', line)
    if not m: return line
    p = list(m.groups())
    if assign is not None: p[1] = ASSIGN_MAP.get(assign, p[1])
    if audit is not None: p[3] = AUDIT_MAP.get(audit, p[3])
    if quality is not None: p[5] = QUALITY_MAP.get(quality, p[5])
    return f"{p[0]}{p[1]}{p[2]}{p[3]}{p[4]}{p[5]}{p[6]}"

def parse_checklist(audit_dir):
    """解析 checklists 为 dict 列表"""
    path = os.path.join(audit_dir, "audit_checklist.md")
    if not os.path.exists(path): return []
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    results = []
    for m in re.finditer(r'\|\s*(\d+)\s*\|\s*([A-Z]{3,4}-\d{3})\s*\|\s*([^|]+)\s*\|\s*([^|]+)\s*\|\s*([A-Z]{3,4})\s*\|\s*([^|]*)\s*\|\s*(\S.*?)\s*\|\s*(\S.*?)\s*\|\s*(\S.*?)\s*\|', content):
        results.append({"index": m.group(1), "uri_id": m.group(2), "method": m.group(3).strip(),
                        "path": m.group(4).strip(), "module": m.group(5).strip(), "auth": m.group(6).strip(),
                        "assign": m.group(7).strip(), "audit": m.group(8).strip(), "quality": m.group(9).strip()})
    return results

def scan_artifacts(audit_dir):
    """扫描 per_uri_audit/ 下的 _audit.md 和 _audit_rejected.md 文件 → {uri_id: mtime}
    
    v1.1: 同时统计 _audit_rejected.md 文件，确保验收打回后 agent 仍能根据
    实际产出文件数量被正确判定为"完成"。_audit.md 优先于 _rejected.md。
    """
    d = os.path.join(audit_dir, "per_uri_audit")
    if not os.path.exists(d): return {}
    files = {}
    for fn in os.listdir(d):
        if fn.endswith("_audit.md") and not fn.startswith("."):
            uid = fn.replace("_audit.md", "")
            files[uid] = os.path.getmtime(os.path.join(d, fn))
        elif fn.endswith("_audit_rejected.md") and not fn.startswith("."):
            uid = fn.replace("_audit_rejected.md", "")
            # 只有 _audit.md 不存在时才计入 _rejected.md（作为 agent 产出证据）
            if uid not in files:
                files[uid] = os.path.getmtime(os.path.join(d, fn))
    return files

# ============================================================
# 核心: tracker 更新 + 分析
# ============================================================

def sync_tracker(audit_dir):
    """
    更新 agent_tracker.json:
    1. 根据成果物文件 mtime 更新每个 agent 的 last_artifact_mtime
    2. 根据成果物数量更新 uris_completed
    3. 返回更新后的 tracker
    """
    tracker = read_json(os.path.join(audit_dir, "agent_tracker.json"))
    artifacts = scan_artifacts(audit_dir)
    tracker["last_updated"] = ts()
    modified = False

    for agent in tracker.get("agents", []):
        uris = agent.get("uris", [])
        # 计算该 agent 的成果物最新 mtime
        latest_mtime = 0
        completed = 0
        for uid in uris:
            if uid in artifacts:
                completed += 1
                if artifacts[uid] > latest_mtime:
                    latest_mtime = artifacts[uid]

        # 更新 uris_completed
        old_completed = agent.get("uris_completed", 0)
        if completed != old_completed:
            agent["uris_completed"] = completed
            modified = True

        # 更新 last_artifact_mtime
        if latest_mtime > 0:
            old_mtime = agent.get("last_artifact_mtime", "")
            new_mtime = datetime.fromtimestamp(latest_mtime).strftime("%Y-%m-%d %H:%M:%S")
            if new_mtime != old_mtime:
                agent["last_artifact_mtime"] = new_mtime
                modified = True
        elif not agent.get("last_artifact_mtime"):
            agent["last_artifact_mtime"] = agent.get("started_at", ts())

    if modified:
        write_json(os.path.join(audit_dir, "agent_tracker.json"), tracker)
    return tracker


def analyze_agents(audit_dir, tracker):
    """
    分析 agent 状态:
    - completed: 所有 URI 都有成果物
    - abandoned: task_id 停留 "pending" 超过 PENDING_CREATE_TIMEOUT（Agent 创建失败，v4.2）
    - stalled: 最后产出超时 && 有 URI 无成果物（分级阈值: 冷启动 15min / 已产出 10min）
    - running: 活跃中

    v4.2: stalled/abandoned agent 的详情（含 task_id）保留在 agents_status 中，
    供主Agent 在清理前执行 TaskStop 释放并发槽位。
    """
    artifacts = scan_artifacts(audit_dir)
    checklist = parse_checklist(audit_dir)
    uri_map = {u["uri_id"]: u for u in checklist}

    agents_status = []
    to_remove = []
    uris_to_reset = []
    active_count = 0
    completed_count = 0
    stalled_details = []   # 供 TaskStop 使用（含 task_id）

    for agent in tracker.get("agents", []):
        name = agent["name"]
        uris = agent.get("uris", [])
        task_id = agent.get("task_id", "")
        last_artifact = agent.get("last_artifact_mtime", agent.get("started_at", ""))

        def _age(ref_time):
            if not ref_time:
                return 0
            try:
                dt = datetime.strptime(ref_time, "%Y-%m-%d %H:%M:%S")
                return (datetime.now() - dt).total_seconds()
            except Exception:
                return 0

        # 成果物计数
        file_done = sum(1 for uid in uris if uid in artifacts)
        file_missing = [uid for uid in uris if uid not in artifacts]

        # 判断状态
        if file_done >= len(uris) and len(uris) > 0:
            effective = "completed"
            action = "remove"
            completed_count += 1
            to_remove.append(name)
        elif task_id == "pending":
            # v4.2: 预分配后一直未创建（task_id 未回填）→ 超时回收
            pending_age = _age(agent.get("started_at", ""))
            if pending_age > PENDING_CREATE_TIMEOUT:
                effective = "abandoned"
                action = f"abandoned(创建失败{pending_age:.0f}s)"
                to_remove.append(name)
                uris_to_reset.extend(file_missing)
                stalled_details.append({
                    "name": name, "task_id": task_id, "uris": uris,
                    "reason": "agent 创建失败（task_id 未回填）", "at": ts(),
                })
            else:
                effective = "running"
                action = f"pending_create({_age(agent.get('started_at', '')):.0f}s)"
                active_count += 1
        elif file_missing:
            # v4.2 分级超时: 冷启动(无任何产出) 15min，已产出 10min
            timeout = COLD_START_TIMEOUT if file_done == 0 else STALL_TIMEOUT
            age = _age(last_artifact)
            if age > timeout:
                effective = "stalled"
                action = f"stalled({age:.0f}s, 阈值{timeout}s)"
                to_remove.append(name)
                uris_to_reset.extend(file_missing)
                stalled_details.append({
                    "name": name, "task_id": task_id, "uris": uris,
                    "reason": f"最后产出距今 {age:.0f}s 超过阈值 {timeout}s", "at": ts(),
                })
            else:
                effective = "running"
                action = f"working({file_done}/{len(uris)})" if file_done > 0 else "monitor"
                active_count += 1
        else:
            effective = "running"
            action = "monitor" if file_done == 0 else f"working({file_done}/{len(uris)})"
            active_count += 1

        agents_status.append({
            "name": name, "status": agent.get("status", "running"), "task_id": task_id,
            "effective": effective, "uris": uris,
            "file_done": file_done, "action": action,
            "last_artifact": last_artifact,
        })

    # 收集未分配和待验收 URI
    unassigned = [u for u in checklist
                  if u["assign"] in ("📋未分配",)
                  and u["audit"] not in ("✅审计完成", "⚠️存疑待验证", "❌无法审计")
                  and u["quality"] not in ("✅已通过",)]

    # 重置的 URI 加入优先队列
    if uris_to_reset:
        reset_ids = set(uris_to_reset)
        for u in checklist:
            if u["uri_id"] in reset_ids and u not in unassigned:
                unassigned.append(u)

    rejected = [u for u in checklist if u["quality"] == "❌已打回"]

    # 优先队列: rejected + unassigned
    seen = set()
    priority = []
    for u in rejected + unassigned:
        if u["uri_id"] not in seen:
            seen.add(u["uri_id"])
            priority.append(u)

    to_replenish = max(0, TARGET_ACTIVE - active_count)
    next_batch = []
    for u in priority:
        if len(next_batch) >= to_replenish * URIS_PER_AUDITOR:
            break
        next_batch.append(u["uri_id"])

    pending_val = [u for u in checklist
                   if u["audit"] == "✅审计完成" and u["quality"] == "⏳待验收"]

    return {
        "agents_status": agents_status,
        "to_remove": to_remove,
        "uris_to_reset": uris_to_reset,
        "to_replenish": to_replenish,
        "next_batch": next_batch,
        "pending_val": [u["uri_id"] for u in pending_val],
        "active_count": active_count,
        "completed_count": completed_count,
        "stalled_details": stalled_details,
        "next_auditor_id": tracker.get("next_auditor_id", 1),
        "unassigned_count": len(unassigned),
        "total_uris": len(checklist),
    }

# ============================================================
# 进度和统计
# ============================================================

# 终态豁免的审计状态（v4.2: 与 validate_audit_quality.py / SKILL.md 对齐）
WAIVED_AUDIT_STATES = ("⚠️存疑待验证", "❌无法审计")

def compute_stats(checklist):
    stats = {"total": len(checklist), "audit": {"pending": 0, "in_progress": 0, "completed": 0, "uncertain": 0, "unavailable": 0},
             "quality": {"pending": 0, "passed": 0, "rejected": 0, "waived": 0},
             "by_module": defaultdict(lambda: {"total": 0, "completed": 0, "in_progress": 0, "pending": 0, "passed": 0, "waived": 0})}
    for u in checklist:
        m = stats["by_module"][u["module"]]
        m["total"] += 1
        ak = {"⏳待审计": "pending", "🔄审计中": "in_progress", "✅审计完成": "completed",
              "⚠️存疑待验证": "uncertain", "❌无法审计": "unavailable"}.get(u["audit"], "pending")
        qk = {"⏳待验收": "pending", "✅已通过": "passed", "❌已打回": "rejected"}.get(u["quality"], "pending")
        stats["audit"][ak] += 1
        # v4.2: 终态豁免 URI 的质量状态不计入 pending/rejected（否则完成条件永假）
        if ak in ("uncertain", "unavailable"):
            stats["quality"]["waived"] += 1
            m["waived"] += 1
        else:
            stats["quality"][qk] += 1
        if ak == "completed": m["completed"] += 1
        elif ak == "in_progress": m["in_progress"] += 1
        elif ak == "pending": m["pending"] += 1
        if qk == "passed" and ak not in ("uncertain", "unavailable"): m["passed"] += 1
    stats["by_module"] = dict(stats["by_module"])
    return stats

def progress_bar(pct, w=30):
    f = int(w * pct / 100)
    return f"[{'█'*f}{'░'*(w-f)}]"

# ============================================================
# 内部操作函数
# ============================================================

def _do_cleanup(audit_dir, remove_agents, reset_uris):
    tracker = read_json(os.path.join(audit_dir, "agent_tracker.json"))
    if remove_agents:
        old = len(tracker.get("agents", []))
        tracker["agents"] = [a for a in tracker["agents"] if a["name"] not in remove_agents]
        print(f"  [tracker] 移除 {old - len(tracker['agents'])} 个 agent: {', '.join(remove_agents)}")
        tracker["last_updated"] = ts()
        write_json(os.path.join(audit_dir, "agent_tracker.json"), tracker)
    if reset_uris:
        lines, uri_map = read_checklist(audit_dir)
        if lines:
            for uid in reset_uris:
                if uid in uri_map:
                    lines[uri_map[uid]] = update_cl(lines[uri_map[uid]], assign="未分配", audit="待审计", quality="待验收")
                    print(f"  [checklist] {uid}: 重置为 📋未分配")
            write_checklist(audit_dir, lines)

def _do_assign(audit_dir, agent_name, task_id, uris):
    lines, uri_map = read_checklist(audit_dir)
    if lines:
        for uid in uris:
            if uid in uri_map:
                lines[uri_map[uid]] = update_cl(lines[uri_map[uid]], assign="已分配", audit="待审计", quality="待验收")
                print(f"  [checklist] {uid}: → 📌已分配")
        write_checklist(audit_dir, lines)
    tracker = read_json(os.path.join(audit_dir, "agent_tracker.json"))
    now = ts()
    new_agent = {"name": agent_name, "task_id": task_id, "uris": uris, "status": "running",
                 "uris_completed": 0, "started_at": now, "last_artifact_mtime": now}
    existing = [a for a in tracker["agents"] if a["name"] == agent_name]
    if existing:
        tracker["agents"][tracker["agents"].index(existing[0])] = new_agent
    else:
        tracker["agents"].append(new_agent)
    old_id = tracker.get("next_auditor_id", 1)
    tracker["next_auditor_id"] = old_id + 1
    tracker["last_updated"] = now
    write_json(os.path.join(audit_dir, "agent_tracker.json"), tracker)
    print(f"  [tracker] {agent_name}: 已添加, next_id: {old_id}→{old_id+1}")

# ============================================================
# 命令: track-status (仅更新tracker)
# ============================================================
def cmd_track_status(args):
    tracker = sync_tracker(args.audit_dir)
    print(f"[OK] tracker 已同步, {len(tracker.get('agents',[]))} agents")
    return 0

# ============================================================
# 命令: auto-pilot (一站式)
# ============================================================

def cmd_auto_pilot(args):
    audit_dir = args.audit_dir
    print("=" * 60)
    print("🚀 auto-pilot v4.2")
    print("=" * 60)

    # 1. 同步 tracker（根据成果物更新 last_artifact_mtime）
    tracker = sync_tracker(audit_dir)

    # 2. 分析 agent 状态
    analysis = analyze_agents(audit_dir, tracker)
    checklist = parse_checklist(audit_dir)
    stats = compute_stats(checklist)

    # 3. 输出进度并写入 poll_progress.md
    total = stats["total"]
    audit = stats["audit"]
    quality = stats["quality"]
    # v4.2: 综合进度把终态豁免计入已完成（豁免≠通过，单独展示）
    done_count = quality["passed"] + quality["waived"]
    overall_pct = round(done_count / total * 100, 1) if total > 0 else 0

    # v4.2: 完成判定提前（供进度行展示，避免已完成时仍显示"需补充"）
    all_done = (audit["pending"] == 0 and audit["in_progress"] == 0
                and quality["pending"] == 0 and quality["rejected"] == 0)

    # 构建进度行
    uv_lines = []
    uv_lines.append("---USER_VISIBLE---")
    uv_lines.append("## 📊 Step 3 审计进度")
    uv_lines.append("")
    uv_lines.append(f"| 综合进度 | {progress_bar(overall_pct)} {overall_pct:5.1f}% |")
    uv_lines.append(f"| 已验收 | {quality['passed']}/{total} |")
    if quality["waived"]:
        uv_lines.append(f"| 终态豁免(需人工复核) | {quality['waived']} |")
    uv_lines.append(f"| 审计完成 | {audit['completed']} |")
    uv_lines.append(f"| 审计中 | {audit['in_progress']} |")
    uv_lines.append(f"| 待审计 | {audit['pending']} |")
    uv_lines.append("")
    uv_lines.append("| 模块 | 总数 | 已验收 | 豁免 | 审计中 | 待审计 | 进度 |")
    uv_lines.append("|------|------|--------|------|--------|--------|------|")
    for mod, mst in sorted(stats["by_module"].items()):
        pct = (mst["passed"] + mst.get("waived", 0)) / mst["total"] * 100 if mst["total"] > 0 else 0
        uv_lines.append(f"| {mod} | {mst['total']} | {mst['passed']} | {mst.get('waived', 0)} | {mst['in_progress']} | {mst['pending']} | {progress_bar(pct, 10)} |")
    uv_lines.append("")
    if all_done:
        parts = ["🎉 全部完成，进入 Step 3.5"]
    else:
        parts = [f"活跃 Agent: {analysis['active_count']}/5"]
        if analysis["uris_to_reset"]: parts.append(f"🔄 重置: {len(analysis['uris_to_reset'])}")
        if analysis["to_replenish"] > 0: parts.append(f"需补充: {analysis['to_replenish']}")
        if analysis["pending_val"]: parts.append(f"🔍 待验收: {len(analysis['pending_val'])}")
    uv_lines.append(f"🤖 {' | '.join(parts)}")
    uv_lines.append("---USER_VISIBLE_END---")

    # 写入 poll_progress.md（完整内容，供主Agent Read 后原样展示）
    pp = os.path.join(audit_dir, "poll_progress.md")
    _atomic_write_text(pp, "\n".join(uv_lines))

    # 同时输出到 stdout（供 auto-pilot 直接可见）
    for line in uv_lines:
        print(line)
    print()

    # 4. Agent 诊断
    print("---AGENT_DIAGNOSTICS---")
    print(f"{'Name':<15} {'状态':<8} {'成果物':>8} {'最后产出':>20} {'诊断'}")
    print(f"{'-'*14} {'-'*7} {'-'*8} {'-'*20} {'-'*20}")
    for a in analysis["agents_status"]:
        print(f"{a['name']:<15} {a['status']:<8} {a['file_done']:>5}/{len(a['uris']):>2} {a['last_artifact']:>20}  {a['action']}")
    print("---AGENT_DIAGNOSTICS_END---")
    print()

    # 5. 检查全部完成
    # v4.2 修复: 原条件漏检 quality.rejected（已打回的 URI 会提前宣告完成），
    # 且不认终态豁免（存疑/无法审计的 URI 永远停在 quality.pending → 死锁）。
    if all_done:
        if quality["waived"] > 0:
            print(f"ℹ️ {quality['waived']} 个 URI 为终态豁免(存疑/无法审计)，不阻塞 Gate，需人工复核（见 checklist）")
        print("✅ 所有 URI 审计完成且验收通过 → 进入 Step 3.5")
        return 0

    # 6. 执行清理（含停滞 agent 处理）
    to_remove = analysis["to_remove"]
    uris_to_reset = analysis["uris_to_reset"]
    stalled_details = analysis.get("stalled_details", [])

    # v4.2: 停滞 agent 先记录 stalled_agents.json 并输出 TaskStop 指令，
    # 再从 tracker 清理（原逻辑先删 task_id，主Agent 想停时已无据可依）
    if stalled_details:
        print("⚠️ 停滞/废弃 Agent（需主Agent 处理）:")
        stalled_log = os.path.join(audit_dir, "stalled_agents.json")
        history = read_json(stalled_log)
        if not isinstance(history.get("records"), list):
            history = {"records": []}
        for s in stalled_details:
            history["records"].append(s)
            if s["task_id"] and s["task_id"] != "pending":
                print(f'   TaskStop(task_id="{s["task_id"]}")  # {s["name"]}: {",".join(s["uris"])} — {s["reason"]}')
            else:
                print(f'   {s["name"]}: {s["reason"]}（无 task_id，无需 TaskStop，直接回收）')
        history["last_updated"] = ts()
        write_json(stalled_log, history)
        print(f'   停滞记录已保存: {stalled_log}')
        print()

    if to_remove or uris_to_reset:
        print("🧹 执行清理...")
        _do_cleanup(audit_dir, to_remove, uris_to_reset)
        print()

    # 7. 预分配新 auditor
    to_replenish = analysis["to_replenish"]
    next_batch = analysis["next_batch"]
    next_id = analysis["next_auditor_id"]

    if to_replenish > 0 and next_batch:
        created = 0
        for i in range(to_replenish):
            start = i * URIS_PER_AUDITOR
            end = start + URIS_PER_AUDITOR
            batch = next_batch[start:end]
            if not batch: break
            auditor_name = f"auditor-{next_id + i}"
            print(f"📝 预分配 {auditor_name}: {','.join(batch)}")
            _do_assign(audit_dir, auditor_name, "pending", batch)
            created += 1
        print(f"\n📋 已预分配 {created} 个 auditor，需要手动创建 Agent:\n")
        for i in range(to_replenish):
            start = i * URIS_PER_AUDITOR
            end = start + URIS_PER_AUDITOR
            batch = next_batch[start:end]
            if not batch: break
            auditor_name = f"auditor-{next_id + i}"
            print(f"  Agent(name=\"{auditor_name}\", uris=\"{','.join(batch)}\", team_name=\"...\")")
        print()

    # 8. 验收提示
    if analysis["pending_val"]:
        pv = analysis["pending_val"]
        print(f"🔍 待验收: {len(pv)} 个 URI")
        if len(pv) <= 15:
            print(f"   {', '.join(pv)}")
        else:
            print(f"   {', '.join(pv[:15])}... (共 {len(pv)})")
        print(f"   → 运行: python validate_audit_quality.py --audit-dir {{DIR}} --incremental --update-checklist")
        print()

    print("─" * 60)
    print(f"  活跃:{analysis['active_count']} | 完成:{analysis['completed_count']} | 需补充:{to_replenish} | 未分配:{analysis['unassigned_count']} | 待验收:{len(analysis['pending_val'])}")
    print("=" * 60)
    return 0

# ============================================================
# 命令: batch-assign / batch-cleanup
# ============================================================

def cmd_batch_assign(args):
    uris = [u.strip() for u in args.uris.split(",")]
    _do_assign(args.audit_dir, args.agent_name, args.task_id, uris)
    print(f"[OK] batch-assign: {args.agent_name} ← {','.join(uris)}")
    return 0

def cmd_batch_cleanup(args):
    ra = [a.strip() for a in args.remove_agents.split(",")] if args.remove_agents else []
    ru = [u.strip() for u in args.reset_uris.split(",")] if args.reset_uris else []
    _do_cleanup(args.audit_dir, ra, ru)
    print(f"[OK] batch-cleanup: agents={len(ra)}, uris={len(ru)}")
    return 0

# ============================================================
# 主入口
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="Step 3 统一编排引擎 (v4.0)")
    parser.add_argument("--audit-dir", required=True)
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("auto-pilot")
    sub.add_parser("track-status")

    pa = sub.add_parser("batch-assign")
    pa.add_argument("--agent-name", required=True)
    pa.add_argument("--task-id", required=True)
    pa.add_argument("--uris", required=True)

    pc = sub.add_parser("batch-cleanup")
    pc.add_argument("--remove-agents", default="")
    pc.add_argument("--reset-uris", default="")

    args = parser.parse_args()
    handlers = {"auto-pilot": cmd_auto_pilot, "track-status": cmd_track_status,
                "batch-assign": cmd_batch_assign, "batch-cleanup": cmd_batch_cleanup}
    if args.cmd in handlers:
        return handlers[args.cmd](args)
    parser.print_help()
    return 1

if __name__ == "__main__":
    sys.exit(main())