#!/usr/bin/env python3
r"""
更新 audit_checklist.md 中的 URI 审计状态和质量验收状态 (v1.0)

用途：子Agent完成审计后更新审计状态，主Agent质量验收后更新质量验收状态。

使用场景：
- 主Agent 分配 URI 给子Agent → 调用此脚本更新分配状态为 "已分配"
- 主Agent 回退分配 → 调用此脚本更新分配状态为 "未分配"
- 子Agent完成审计后 → 调用此脚本更新审计状态为 "审计完成"
- 主Agent质量验收通过 → 更新质量验收为 "已通过"
- 主Agent打回重做 → 更新审计状态为 "待审计"，质量验收为 "已打回"

支持的审计状态值：
- 待审计 → 显示为 ⏳待审计
- 审计中 → 显示为 🔄审计中
- 审计完成 → 显示为 ✅审计完成
- 存疑待验证 → 显示为 ⚠️存疑待验证
- 无法审计 → 显示为 ❌无法审计

支持的分配状态值：
- 未分配 → 显示为 📋未分配
- 已分配 → 显示为 📌已分配

支持的质量验收状态值：
- 待验收 → 显示为 ⏳待验收
- 已通过 → 显示为 ✅已通过
- 已打回 → 显示为 ❌已打回

Usage:
  # 使用 --checklist 指定完整路径
  # 子Agent开始审计（标记为审计中）
  python update_audit_checklist.py --checklist audit_checklist.md --uri-id ADM-001 --audit-status 审计中

  # 子Agent完成审计
  python update_audit_checklist.py --checklist audit_checklist.md --uri-id ADM-001 --audit-status 审计完成

  # 主Agent质量验收通过
  python update_audit_checklist.py --checklist audit_checklist.md --uri-id ADM-001 --quality-status 已通过

  # 主Agent打回重做（同时更新两个状态）
  python update_audit_checklist.py --checklist audit_checklist.md --uri-id ADM-001 --audit-status 待审计 --quality-status 已打回

  # 子Agent标记为存疑
  python update_audit_checklist.py --checklist audit_checklist.md --uri-id ADM-001 --audit-status 存疑待验证

  # 使用 --audit-dir 自动定位 checklist（推荐）
  python update_audit_checklist.py --audit-dir <审计输出目录> --uri-id ADM-001 --audit-status 审计完成
"""

import argparse
import os
import re
import sys

# 审计状态映射：命令行参数 -> checklist 显示值
AUDIT_STATUS_MAP = {
    "待审计": "⏳待审计",
    "审计中": "🔄审计中",
    "审计完成": "✅审计完成",
    "存疑待验证": "⚠️存疑待验证",
    "无法审计": "❌无法审计",
}

# 质量验收状态映射：命令行参数 -> checklist 显示值
QUALITY_STATUS_MAP = {
    "待验收": "⏳待验收",
    "已通过": "✅已通过",
    "已打回": "❌已打回",
}

# 分配状态映射：命令行参数 -> checklist 显示值
ASSIGN_STATUS_MAP = {
    "未分配": "📋未分配",
    "已分配": "📌已分配",
}


def update_audit_status(checklist_path: str, uri_id: str, status: str) -> bool:
    """
    更新单个 URI 的审计状态

    Args:
        checklist_path: checklist 文件路径
        uri_id: URI ID（如 ADM-001）
        status: 审计状态值（如 "审计完成"）

    Returns:
        True 如果更新成功，False 如果失败
    """
    if status not in AUDIT_STATUS_MAP:
        print(f"[ERROR] 未知审计状态: {status}")
        print(f"支持的状态: {', '.join(AUDIT_STATUS_MAP.keys())}")
        return False

    display_status = AUDIT_STATUS_MAP[status]

    if not os.path.exists(checklist_path):
        print(f"[ERROR] Checklist not found: {checklist_path}")
        return False

    try:
        with open(checklist_path, 'r', encoding='utf-8') as f:
            content = f.read()
    except Exception as e:
        print(f"[ERROR] Failed to read checklist: {e}")
        return False

    # 匹配该 URI 的行
    # 格式: | 序号 | URI-ID | 方法 | URI路径 | 模块 | 鉴权 | 分配状态 | 审计状态 | 质量验收 |
    # 例如: | 1 | ADM-001 | GET | admin/login | ADM | 无需认证 | 📋未分配 | ⏳待审计 | ⏳待验收 |
    #
    # 匹配: | 序号 | URI-ID | ... | ... | ... | ... | 分配状态 | 当前审计状态 | 当前质量验收 |
    pattern = rf'^(\|\s*\d+\s*\|\s*{re.escape(uri_id)}\s*\|.*?\|.*?\|.*?\|.*?\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|.*)$'

    lines = content.split('\n')
    found = False

    for i, line in enumerate(lines):
        match = re.match(pattern, line, re.MULTILINE)
        if match:
            old_assign_status = match.group(2)
            old_audit_status = match.group(4)
            old_quality_status = match.group(6)

            if old_audit_status == display_status:
                print(f"[INFO] {uri_id} 审计状态已是 {display_status}，无需更新")
                return True

            new_line = f"{match.group(1)}{old_assign_status}{match.group(3)}{display_status}{match.group(5)}{old_quality_status}{match.group(7)}"
            lines[i] = new_line
            found = True
            print(f"[OK] {uri_id}: 审计状态 {old_audit_status} → {display_status}")
            break

    if not found:
        print(f"[ERROR] 未找到 URI {uri_id} 在 checklist 中")
        return False

    try:
        with open(checklist_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        return True
    except Exception as e:
        print(f"[ERROR] Failed to write checklist: {e}")
        return False


def update_quality_status(checklist_path: str, uri_id: str, status: str) -> bool:
    """
    更新单个 URI 的质量验收状态

    Args:
        checklist_path: checklist 文件路径
        uri_id: URI ID（如 ADM-001）
        status: 质量验收状态值（如 "已通过"）

    Returns:
        True 如果更新成功，False 如果失败
    """
    if status not in QUALITY_STATUS_MAP:
        print(f"[ERROR] 未知质量验收状态: {status}")
        print(f"支持的状态: {', '.join(QUALITY_STATUS_MAP.keys())}")
        return False

    display_status = QUALITY_STATUS_MAP[status]

    if not os.path.exists(checklist_path):
        print(f"[ERROR] Checklist not found: {checklist_path}")
        return False

    try:
        with open(checklist_path, 'r', encoding='utf-8') as f:
            content = f.read()
    except Exception as e:
        print(f"[ERROR] Failed to read checklist: {e}")
        return False

    # 匹配该 URI 的行
    # 格式: | 序号 | URI-ID | 方法 | URI路径 | 模块 | 鉴权 | 分配状态 | 审计状态 | 质量验收 |
    pattern = rf'^(\|\s*\d+\s*\|\s*{re.escape(uri_id)}\s*\|.*?\|.*?\|.*?\|.*?\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|.*)$'

    lines = content.split('\n')
    found = False

    for i, line in enumerate(lines):
        match = re.match(pattern, line, re.MULTILINE)
        if match:
            old_assign_status = match.group(2)
            old_audit_status = match.group(4)
            old_quality_status = match.group(6)

            if old_quality_status == display_status:
                print(f"[INFO] {uri_id} 质量验收已是 {display_status}，无需更新")
                return True

            new_line = f"{match.group(1)}{old_assign_status}{match.group(3)}{old_audit_status}{match.group(5)}{display_status}{match.group(7)}"
            lines[i] = new_line
            found = True
            print(f"[OK] {uri_id}: 质量验收 {old_quality_status} → {display_status}")
            break

    if not found:
        print(f"[ERROR] 未找到 URI {uri_id} 在 checklist 中")
        return False

    try:
        with open(checklist_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        return True
    except Exception as e:
        print(f"[ERROR] Failed to write checklist: {e}")
        return False


def update_assign_status(checklist_path: str, uri_id: str, status: str) -> bool:
    """
    更新单个 URI 的分配状态

    Args:
        checklist_path: checklist 文件路径
        uri_id: URI ID（如 ADM-001）
        status: 分配状态值（如 "已分配"）

    Returns:
        True 如果更新成功，False 如果失败
    """
    if status not in ASSIGN_STATUS_MAP:
        print(f"[ERROR] 未知分配状态: {status}")
        print(f"支持的状态: {', '.join(ASSIGN_STATUS_MAP.keys())}")
        return False

    display_status = ASSIGN_STATUS_MAP[status]

    if not os.path.exists(checklist_path):
        print(f"[ERROR] Checklist not found: {checklist_path}")
        return False

    try:
        with open(checklist_path, 'r', encoding='utf-8') as f:
            content = f.read()
    except Exception as e:
        print(f"[ERROR] Failed to read checklist: {e}")
        return False

    # 格式: | 序号 | URI-ID | 方法 | URI路径 | 模块 | 鉴权 | 分配状态 | 审计状态 | 质量验收 |
    pattern = rf'^(\|\s*\d+\s*\|\s*{re.escape(uri_id)}\s*\|.*?\|.*?\|.*?\|.*?\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|\s*)(\S.*?)(\s*\|.*)$'

    lines = content.split('\n')
    found = False

    for i, line in enumerate(lines):
        match = re.match(pattern, line, re.MULTILINE)
        if match:
            old_assign_status = match.group(2)
            old_audit_status = match.group(4)
            old_quality_status = match.group(6)

            if old_assign_status == display_status:
                print(f"[INFO] {uri_id} 分配状态已是 {display_status}，无需更新")
                return True

            new_line = f"{match.group(1)}{display_status}{match.group(3)}{old_audit_status}{match.group(5)}{old_quality_status}{match.group(7)}"
            lines[i] = new_line
            found = True
            print(f"[OK] {uri_id}: 分配状态 {old_assign_status} → {display_status}")
            break

    if not found:
        print(f"[ERROR] 未找到 URI {uri_id} 在 checklist 中")
        return False

    try:
        with open(checklist_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        return True
    except Exception as e:
        print(f"[ERROR] Failed to write checklist: {e}")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="更新 audit_checklist.md 中的 URI 审计状态和质量验收状态 (v1.0)"
    )
    parser.add_argument(
        '--checklist',
        required=False,
        help='audit_checklist.md 文件路径（与 --audit-dir 二选一）'
    )
    parser.add_argument(
        '--audit-dir',
        required=False,
        help='审计输出目录（自动定位 audit_checklist.md，与 --checklist 二选一）'
    )
    parser.add_argument(
        '--uri-id',
        required=True,
        help='URI ID（如 ADM-001）'
    )
    parser.add_argument(
        '--assign-status',
        choices=list(ASSIGN_STATUS_MAP.keys()),
        help=f'分配状态，支持的值：{", ".join(ASSIGN_STATUS_MAP.keys())}'
    )
    parser.add_argument(
        '--audit-status',
        choices=list(AUDIT_STATUS_MAP.keys()),
        help=f'审计状态，支持的值：{", ".join(AUDIT_STATUS_MAP.keys())}'
    )
    parser.add_argument(
        '--quality-status',
        choices=list(QUALITY_STATUS_MAP.keys()),
        help=f'质量验收状态，支持的值：{", ".join(QUALITY_STATUS_MAP.keys())}'
    )

    args = parser.parse_args()

    if not args.audit_status and not args.quality_status and not args.assign_status:
        print("[ERROR] 必须至少指定 --audit-status、--quality-status 或 --assign-status 之一")
        sys.exit(1)

    # 解析 checklist 路径
    if args.audit_dir:
        checklist_path = os.path.join(args.audit_dir, "audit_checklist.md")
    elif args.checklist:
        checklist_path = args.checklist
    else:
        print("[ERROR] 必须指定 --checklist 或 --audit-dir")
        sys.exit(1)

    success = True

    if args.assign_status:
        if not update_assign_status(checklist_path, args.uri_id, args.assign_status):
            success = False

    if args.audit_status:
        if not update_audit_status(checklist_path, args.uri_id, args.audit_status):
            success = False

    if args.quality_status:
        if not update_quality_status(checklist_path, args.uri_id, args.quality_status):
            success = False

    if success:
        print(f"[OK] Checklist 已更新")
        sys.exit(0)
    else:
        print(f"[ERROR] Checklist 更新失败")
        sys.exit(1)


if __name__ == '__main__':
    main()