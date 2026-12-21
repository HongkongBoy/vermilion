#!/usr/bin/env python3
r"""
更新 agent_tracker.json 中的子Agent 状态 (v1.2)

用途：子Agent 完成审计后更新自身状态，主Agent 也可以用于清理/标记。

使用场景：
- 子Agent 完成全部 5 个 URI 审计后 → 标记 status 为 "completed"
- 子Agent 写入审计文件后 → 更新 uris_completed 计数
- 主Agent 清理已完成的 Agent → 从数组中移除
- 主Agent 标记失败 Agent → 标记 status 为 "failed"
- 主Agent 获取/递增全局 auditor 序号 → --get-next-id / --bump-next-id
- 主Agent 单独更新某个字段 → --set-field task_id=agent-xxx (v1.2 新增)

Usage:
  # 子Agent完成任务，标记为 completed
  python update_agent_tracker.py --audit-dir <审计输出目录> --agent-name auditor-1 --status completed

  # 子Agent更新进度 (uris_completed)
  python update_agent_tracker.py --audit-dir <审计输出目录> --agent-name auditor-1 --uris-completed 3

  # 主Agent移除已完成的 Agent
  python update_agent_tracker.py --audit-dir <审计输出目录> --agent-name auditor-1 --remove

  # 主Agent添加新 Agent
  python update_agent_tracker.py --audit-dir <审计输出目录> --agent-name auditor-6 --add --task-id agent-xxx --uris "SYS-001,SYS-002,SYS-003,SYS-004,SYS-005"

  # 主Agent获取下一个可用的 auditor 序号（不会递增）
  python update_agent_tracker.py --audit-dir <审计输出目录> --get-next-id

  # 主Agent递增 next_auditor_id（创建新 agent 后调用）
  python update_agent_tracker.py --audit-dir <审计输出目录> --bump-next-id

  # v1.2 新增：单独更新某个字段（如创建 Agent 后回填 task_id）
  python update_agent_tracker.py --audit-dir <审计输出目录> --agent-name auditor-1 --set-field task_id=agent-34f09406
  python update_agent_tracker.py --audit-dir <审计输出目录> --agent-name auditor-1 --set-field started_at="2026-07-15 16:45:30"
  # 支持同时更新多个字段
  python update_agent_tracker.py --audit-dir <审计输出目录> --agent-name auditor-1 --set-field task_id=agent-xxx --set-field started_at="2026-07-15 16:45:30"
"""

import argparse
import json
import os
import sys
from datetime import datetime


def get_timestamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def read_tracker(tracker_path: str) -> dict:
    if not os.path.exists(tracker_path):
        return {"last_updated": get_timestamp(), "next_auditor_id": 1, "agents": []}
    with open(tracker_path, 'r', encoding='utf-8') as f:
        return json.load(f)


def write_tracker(tracker_path: str, data: dict):
    data["last_updated"] = get_timestamp()
    with open(tracker_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"[OK] agent_tracker.json 已更新")


def update_status(args):
    """更新指定 Agent 的 status"""
    tracker_path = os.path.join(args.audit_dir, "agent_tracker.json")
    data = read_tracker(tracker_path)

    found = False
    for agent in data["agents"]:
        if agent["name"] == args.agent_name:
            old_status = agent.get("status", "unknown")
            agent["status"] = args.status
            if args.status == "completed":
                agent["finished_at"] = get_timestamp()
            elif args.status == "failed":
                agent["finished_at"] = get_timestamp()
                if args.failure_reason:
                    agent["failure_reason"] = args.failure_reason
            found = True
            print(f"[OK] {args.agent_name}: status {old_status} → {args.status}")
            break

    if not found:
        print(f"[ERROR] 未找到 Agent: {args.agent_name}")
        sys.exit(1)

    write_tracker(tracker_path, data)


def update_uris_completed(args):
    """更新指定 Agent 的 uris_completed 计数"""
    tracker_path = os.path.join(args.audit_dir, "agent_tracker.json")
    data = read_tracker(tracker_path)

    found = False
    for agent in data["agents"]:
        if agent["name"] == args.agent_name:
            old_count = agent.get("uris_completed", 0)
            agent["uris_completed"] = args.uris_completed
            agent["last_artifact_mtime"] = get_timestamp()  # 关键修复：更新进度时间戳
            found = True
            print(f"[OK] {args.agent_name}: uris_completed {old_count} → {args.uris_completed}")
            break

    if not found:
        print(f"[ERROR] 未找到 Agent: {args.agent_name}")
        sys.exit(1)

    write_tracker(tracker_path, data)


def remove_agent(args):
    """从 tracker 中移除指定 Agent"""
    tracker_path = os.path.join(args.audit_dir, "agent_tracker.json")
    data = read_tracker(tracker_path)

    original_count = len(data["agents"])
    data["agents"] = [a for a in data["agents"] if a["name"] != args.agent_name]
    new_count = len(data["agents"])

    if new_count == original_count:
        print(f"[INFO] {args.agent_name} 不在 tracker 中，无需移除")
    else:
        print(f"[OK] {args.agent_name}: 已从 tracker 中移除 ({original_count} → {new_count})")

    write_tracker(tracker_path, data)


def add_agent(args):
    """向 tracker 中添加新 Agent"""
    tracker_path = os.path.join(args.audit_dir, "agent_tracker.json")
    data = read_tracker(tracker_path)

    uris = [u.strip() for u in args.uris.split(",")]

    new_agent = {
        "name": args.agent_name,
        "task_id": args.task_id,
        "uris": uris,
        "status": "running",
        "uris_completed": 0,
        "started_at": get_timestamp(),
        "last_artifact_mtime": get_timestamp()
    }

    # 检查是否已存在同名 Agent
    existing = [a for a in data["agents"] if a["name"] == args.agent_name]
    if existing:
        print(f"[WARN] {args.agent_name} 已存在，将更新信息")
        idx = data["agents"].index(existing[0])
        data["agents"][idx] = new_agent
    else:
        data["agents"].append(new_agent)

    print(f"[OK] {args.agent_name}: 已添加到 tracker，URIs: {uris}")
    write_tracker(tracker_path, data)


def get_next_id(args):
    """获取下一个可用的 auditor 序号（不递增）"""
    tracker_path = os.path.join(args.audit_dir, "agent_tracker.json")
    data = read_tracker(tracker_path)
    next_id = data.get("next_auditor_id", 1)
    print(f"[OK] next_auditor_id = {next_id}")


def bump_next_id(args):
    """递增 next_auditor_id"""
    tracker_path = os.path.join(args.audit_dir, "agent_tracker.json")
    data = read_tracker(tracker_path)
    old_id = data.get("next_auditor_id", 1)
    data["next_auditor_id"] = old_id + 1
    print(f"[OK] next_auditor_id: {old_id} → {old_id + 1}")
    write_tracker(tracker_path, data)


def set_field(args):
    """单独更新指定 Agent 的某个字段（v1.2 新增）

    支持更新任意字段，如 task_id、started_at、last_artifact_mtime 等。
    格式: --set-field key=value
    可同时指定多个 --set-field。
    """
    tracker_path = os.path.join(args.audit_dir, "agent_tracker.json")
    data = read_tracker(tracker_path)

    found = False
    for agent in data["agents"]:
        if agent["name"] == args.agent_name:
            found = True
            for field_spec in args.set_field:
                if "=" not in field_spec:
                    print(f"[WARN] 跳过长格式字段: {field_spec}")
                    continue
                key, value = field_spec.split("=", 1)
                key = key.strip()
                value = value.strip()

                # 类型转换：int 字段
                if key in ("uris_completed",):
                    try:
                        value = int(value)
                    except ValueError:
                        print(f"[ERROR] {key} 必须是整数: {value}")
                        sys.exit(1)

                old_value = agent.get(key, "(不存在)")
                agent[key] = value
                print(f"[OK] {args.agent_name}: {key} {old_value} → {value}")

            # 更新 last_artifact_mtime
            agent["last_artifact_mtime"] = get_timestamp()
            break

    if not found:
        print(f"[ERROR] 未找到 Agent: {args.agent_name}")
        sys.exit(1)

    write_tracker(tracker_path, data)


def main():
    parser = argparse.ArgumentParser(description="更新 agent_tracker.json (v1.2)")
    parser.add_argument('--audit-dir', required=True, help='审计输出目录')
    parser.add_argument('--agent-name', help='Agent 名称（如 auditor-1）。--get-next-id / --bump-next-id 时不需要')

    # 操作模式（互斥，但必须指定一个）
    parser.add_argument('--status', choices=['running', 'completed', 'failed'],
                        help='更新 Agent 状态')
    parser.add_argument('--uris-completed', type=int, help='更新已完成 URI 数量')
    parser.add_argument('--remove', action='store_true', help='从 tracker 中移除该 Agent')
    parser.add_argument('--add', action='store_true', help='添加新 Agent 到 tracker')
    parser.add_argument('--get-next-id', action='store_true', help='获取下一个可用的 auditor 序号')
    parser.add_argument('--bump-next-id', action='store_true', help='递增 next_auditor_id')
    parser.add_argument('--set-field', action='append', default=None,
                        help='单独更新某个字段，格式 key=value。可多次指定。如 --set-field task_id=agent-xxx')

    # 添加 Agent 时的额外参数
    parser.add_argument('--task-id', help='Agent task_id（--add 时必需）')
    parser.add_argument('--uris', help='URI 列表，逗号分隔（--add 时必需）')
    parser.add_argument('--failure-reason', help='失败原因（--status failed 时可选）')

    args = parser.parse_args()

    # 检查操作模式
    operations = [args.status, args.uris_completed is not None, args.remove, args.add,
                  args.get_next_id, args.bump_next_id, args.set_field is not None]
    if sum(1 for op in operations if op) != 1:
        print("[ERROR] 必须且只能指定 --status、--uris-completed、--remove、--add、--get-next-id、--bump-next-id、--set-field 之一")
        sys.exit(1)

    if args.set_field is not None:
        if not args.agent_name:
            print("[ERROR] --set-field 需要 --agent-name")
            sys.exit(1)
        set_field(args)
    elif args.add:
        if not args.task_id or not args.uris:
            print("[ERROR] --add 模式必须同时指定 --task-id 和 --uris")
            sys.exit(1)
        add_agent(args)
    elif args.remove:
        remove_agent(args)
    elif args.status:
        update_status(args)
    elif args.uris_completed is not None:
        update_uris_completed(args)
    elif args.get_next_id:
        get_next_id(args)
    elif args.bump_next_id:
        bump_next_id(args)


if __name__ == '__main__':
    main()