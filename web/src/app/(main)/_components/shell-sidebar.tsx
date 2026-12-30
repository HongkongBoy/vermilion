/**
 * shell-sidebar.tsx：VERMILION 左侧 64px 图标 Dock（布局改版·阶段1）。
 * 图标 + 名称上下排列（常显，不依赖 hover）；资产 / 工具 / 系统三个大区点进去是「分区入口页」宫格。
 */
"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import {
  Activity,
  Bug,
  FileText,
  LayoutDashboard,
  MessageSquare,
  Network,
  SendIcon,
  Settings2,
  Target,
  Wrench,
} from "lucide-react";

import { cn } from "@/lib/utils";

type DockEntry = {
  href: string;
  label: string;
  icon: typeof LayoutDashboard;
  /** 路径前缀（用于当前项高亮） */
  match: string[];
};

const DOCK: DockEntry[] = [
  { href: "/dashboard", label: "仪表盘", icon: LayoutDashboard, match: ["/dashboard"] },
  { href: "/chat", label: "对话", icon: MessageSquare, match: ["/chat"] },
  { href: "/function/tasks", label: "任务", icon: Target, match: ["/function/tasks"] },
  { href: "/function/findings", label: "发现", icon: Bug, match: ["/function/findings"] },
  { href: "/function/reports", label: "报告", icon: FileText, match: ["/function/reports"] },
  { href: "/function/traffic", label: "流量", icon: Activity, match: ["/function/traffic"] },
  { href: "/function/webfuzz", label: "WebFuzz", icon: SendIcon, match: ["/function/webfuzz"] },
  {
    href: "/hub/assets",
    label: "资产",
    icon: Network,
    match: ["/hub/assets", "/function/assets", "/function/sync", "/function/workspace", "/system/cyberspace-search"],
  },
  {
    href: "/hub/tools",
    label: "工具",
    icon: Wrench,
    match: ["/hub/tools", "/function/commands", "/function/llm-records", "/system/tools", "/system/skills", "/system/mcp"],
  },
  {
    href: "/hub/system",
    label: "系统",
    icon: Settings2,
    match: [
      "/hub/system",
      "/system/llm",
      "/system/agents",
      "/system/notify",
      "/system/intercept",
      "/system/logs",
      "/system/settings",
    ],
  },
];

export function ShellSidebar() {
  const raw = usePathname();
  const path = (() => {
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  })();
  const norm = path.replace(/\/+$/, "");

  return (
    <aside className="border-border bg-[#fff8e8] sticky top-0 hidden h-svh w-[76px] shrink-0 flex-col items-center border-r lg:flex">
      <Link
        prefetch={false}
        href="/dashboard"
        title="VERMILION · 重明战队"
        className="border-border flex h-16 w-full shrink-0 items-center justify-center border-b"
      >
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/logo.png" alt="vermilion" width={36} height={36} className="size-9 shrink-0" />
      </Link>

      <nav className="flex min-h-0 w-full flex-1 flex-col items-center gap-1.5 overflow-y-auto px-1.5 py-3">
        {DOCK.map((item) => {
          const Icon = item.icon;
          const active = item.match.some((m) => norm === m || norm.startsWith(m + "/") || norm === m.replace(/\/+$/, ""));
          return (
            <Link
              key={item.href}
              prefetch={false}
              href={item.href}
              title={item.label}
              aria-label={item.label}
              aria-current={active ? "page" : undefined}
              className={cn(
                "flex w-full shrink-0 flex-col items-center justify-center gap-1 border px-1 py-1.5 transition-all",
                active
                  ? "border-border bg-primary text-white shadow-sm"
                  : "text-foreground hover:border-border hover:bg-[#ffe9b8]",
              )}
            >
              <Icon className="size-5" />
              <span className="text-[11px] leading-none font-medium">{item.label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="text-muted-foreground shrink-0 pb-3 font-mono text-[9px] tracking-[0.2em]">V</div>
    </aside>
  );
}
