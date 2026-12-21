#!/usr/bin/env python3
r"""
Step 4 统一报告生成器 (v1.1)

合并 generate_audit_data.py + generate_report.py + generate_vulnlist.py 为单一入口。

Usage:
  python step4_report.py --audit-dir <审计输出目录> [--project <项目源码目录>]

--project (v1.1, 推荐始终提供): 用于
  ① 漏洞文件路径解析为项目根相对路径（否则报告中只有文件名）
  ② 代码统计（开发语言/文件数/行数 → 源代码信息表）

等效于:
  python generate_audit_data.py --audit-dir <DIR> --project <PROJECT>
  python generate_report.py --input <DIR>/audit_data.json
  python generate_vulnlist.py --input <DIR>/audit_data.json
"""

import argparse
import os
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def main():
    parser = argparse.ArgumentParser(description="Step 4 统一报告生成器 (v1.1)")
    parser.add_argument("--audit-dir", required=True, help="审计输出目录")
    parser.add_argument("--project", "-p", default=None,
                        help="项目源码根目录（推荐）：用于文件路径解析为项目根相对路径 + 代码统计")
    args = parser.parse_args()

    audit_dir = args.audit_dir
    data_path = os.path.join(audit_dir, "audit_data.json")

    print("=" * 60)
    print("📊 Step 4: 生成审计报告")
    print("=" * 60)

    if not args.project:
        print("[WARN] 未提供 --project：报告将缺少代码统计，且漏洞文件路径可能只有文件名")
        print("[WARN] 推荐用法: python step4_report.py --audit-dir <DIR> --project <项目源码目录>")

    # 1. 生成聚合数据
    print("\n[1/3] 聚合审计数据...")
    cmd = [sys.executable, os.path.join(SCRIPT_DIR, "generate_audit_data.py"),
           "--audit-dir", audit_dir]
    if args.project:
        cmd += ["--project", args.project]
    r1 = subprocess.run(cmd, capture_output=False, check=False)
    if r1.returncode != 0:
        print("[ERROR] 聚合数据失败")
        return 1
    if not os.path.exists(data_path):
        print("[ERROR] audit_data.json 未生成")
        return 1

    # 2. 生成 Word 报告
    print("\n[2/3] 生成 Word 报告...")
    r2 = subprocess.run([
        sys.executable, os.path.join(SCRIPT_DIR, "generate_report.py"),
        "--input", data_path
    ], capture_output=False, check=False)
    if r2.returncode != 0:
        print("[WARN] Word 报告生成可能有问题")

    # 3. 生成 Excel 漏洞清单
    print("\n[3/3] 生成 Excel 漏洞清单...")
    r3 = subprocess.run([
        sys.executable, os.path.join(SCRIPT_DIR, "generate_vulnlist.py"),
        "--input", data_path
    ], capture_output=False, check=False)
    if r3.returncode != 0:
        print("[WARN] Excel 清单生成可能有问题")

    print("\n" + "=" * 60)
    print("✅ Step 4 完成")
    print(f"   输出目录: {audit_dir}")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    sys.exit(main())