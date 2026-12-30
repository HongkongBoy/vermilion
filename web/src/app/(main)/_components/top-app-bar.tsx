/**
 * top-app-bar.tsx：设计稿 A「三栏工作台」的全局顶栏（替换原左侧 64px 图标 Dock）。
 * 深色横条：品牌 + 主导航（仪表盘/对话/任务/发现/流量/资产/工具/系统）+ 右侧操作区。
 */
"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import {
  Activity,
  Bug,
  FileText,
  LayoutDashboard,
  MessageSquare,
  Network,
  PlusIcon,
  SendIcon,
  Settings2,
  Target,
  Wrench,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";
import { UpdateBadge } from "./update-badge";

type NavItem = {
  href: string;
  label: string;
  icon: typeof LayoutDashboard;
  match: string[];
};

const TOP_NAV: NavItem[] = [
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

export function TopAppBar() {
  const currentUser = useCurrentUser();
  const raw = usePathname();
  const [version, setVersion] = React.useState("");
  const path = (() => {
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  })();
  const norm = path.replace(/\/+$/, "");

  React.useEffect(() => {
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  return (
    <header className="sticky top-0 z-50 flex h-[52px] w-full shrink-0 items-center gap-4 bg-[#101418] px-4 text-[#dfe6ee] lg:px-5">
      <Link prefetch={false} href="/dashboard" className="flex shrink-0 items-center gap-2 font-bold tracking-tight text-white">
        <span className="inline-block size-2.5 rounded-[2px] bg-[#ff5a2e]" />
        vermilion
      </Link>

      <nav className="no-scrollbar flex min-w-0 flex-1 items-center gap-0.5 overflow-x-auto">
        {TOP_NAV.map((item) => {
          const Icon = item.icon;
          const active = item.match.some((m) => norm === m || norm.startsWith(m + "/"));
          return (
            <Link
              key={item.href}
              prefetch={false}
              href={item.href}
              aria-current={active ? "page" : undefined}
              className={cn(
                "flex shrink-0 items-center gap-1.5 border-b px-3 py-3 text-[13px] transition-colors",
                active
                  ? "border-[#ff5a2e] text-white"
                  : "border-transparent text-[#8b98a6] hover:text-[#dfe6ee]",
              )}
            >
              <Icon className="size-3.5" />
              <span className="whitespace-nowrap">{item.label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="flex shrink-0 items-center gap-2">
        <Button asChild size="sm" className="hidden bg-[#ff5a2e] text-white hover:bg-[#ff6b45] sm:inline-flex">
          <Link
            prefetch={false}
            href="/function/tasks?new=1"
            onClick={(event) => {
              try {
                const current = decodeURIComponent(path).replace(/\/+$/, "");
                if (current === "/function/tasks") {
                  event.preventDefault();
                  window.dispatchEvent(new CustomEvent("vermilion:open-new-task"));
                }
              } catch {
                // ignore
              }
            }}
          >
            <PlusIcon className="size-4" /> 新建任务
          </Link>
        </Button>
        <SearchDialog />
        {version ? (
          <span className="hidden text-[11px] text-[#7d8da0] tabular-nums xl:inline">v{version}</span>
        ) : null}
        <UpdateBadge />
        <LayoutControls />
        <ThemeSwitcher />
        <AccountSwitcher user={currentUser} />
      </div>
    </header>
  );
}
