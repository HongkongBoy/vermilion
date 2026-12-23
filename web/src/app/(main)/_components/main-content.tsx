/**
 * main-content.tsx：VERMILION 新版应用外壳 —— 左侧指挥栏 + 顶部状态栏（整体布局改版）。
 * 主要函数/类型：
 *   - MainContent：渲染左侧 Sidebar、状态栏与页面内容。
 *   - isFullBleed：判断是否为任务详情页，详情页保留 Sidebar、跳过全局头部直接渲染 children。
 */
"use client";

import { type ReactNode, useEffect, useState } from "react";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";

import { ArrowLeftIcon, PlusIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";

import { ShellSidebar } from "./shell-sidebar";
import { SystemSubNav } from "./system-subnav";
import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";
import { TopNav } from "./top-nav";
import { UpdateBadge } from "./update-badge";

// 任务详情页保持原样：它自带头部/Tabs 与内边距，这里不再叠加全局头部和 padding。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // 静态导出开了 trailingSlash，列表页自身的 pathname 是 "/function/tasks/"，先去掉尾斜杠再判前缀。
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const router = useRouter();
  const [version, setVersion] = useState("");
  const isSystemPage = (() => {
    try {
      const p = decodeURIComponent(pathname).replace(/\/+$/, "");
      return p.startsWith("/system") && p !== "/system/cyberspace-search";
    } catch {
      return false;
    }
  })();

  useEffect(() => {
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  // 任务详情页：保留左侧指挥栏，但不叠加全局顶栏（详情页自带 sticky 头部）
  if (isFullBleed(pathname)) {
    return (
      <div className="flex min-h-svh w-full">
        <ShellSidebar />
        <div className="flex min-h-svh min-w-0 flex-1 flex-col">{children}</div>
      </div>
    );
  }

  return (
    <div className="flex min-h-svh w-full">
      <ShellSidebar />
      <div className="flex min-h-svh min-w-0 flex-1 flex-col">
        <header className="vm-topbar sticky top-0 z-50 flex h-14 shrink-0 items-center gap-2 border-b px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => router.back()}
              title="返回上一页"
              aria-label="返回上一页"
            >
              <ArrowLeftIcon className="size-4" /> 返回
            </Button>
            <span className="font-mono text-[11px] text-primary">{"//"}</span>
            <span className="truncate font-mono text-[11px] uppercase tracking-[0.24em] text-muted-foreground">
              Command Console
            </span>
          </div>
          <div className="ml-auto flex shrink-0 items-center gap-2">
            <Button asChild size="sm" className="hidden sm:inline-flex">
              <Link
                prefetch={false}
                href="/function/tasks?new=1"
                onClick={(event) => {
                  // 已经在任务列表页时不再做一次无意义的路由跳转，直接通知抽屉打开。
                  // 其他页面则正常导航到 ?new=1，由任务页挂载时自动展开新建抽屉。
                  try {
                    const current = decodeURIComponent(pathname).replace(/\/+$/, "");
                    if (current === "/function/tasks") {
                      event.preventDefault();
                      window.dispatchEvent(new CustomEvent("vermilion:open-new-task"));
                    }
                  } catch {
                    // 解析失败就让 Link 正常导航。
                  }
                }}
              >
                <PlusIcon className="size-4" /> 新建任务
              </Link>
            </Button>
            <SearchDialog />
            {version && (
              <span className="hidden font-medium text-muted-foreground text-xs tabular-nums xl:inline">
                版本 · {version}
              </span>
            )}
            <UpdateBadge />
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher user={currentUser} />
          </div>
        </header>
        {/* 小屏（<lg）沿用横向导航，保证窄屏可用 */}
        <div className="flex items-center gap-1 overflow-x-auto border-b bg-background px-3 py-1 lg:hidden">
          <TopNav />
        </div>
        <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
          {isSystemPage ? (
            <div className="flex flex-col gap-4 lg:flex-row lg:items-start">
              <SystemSubNav />
              <div className="min-w-0 flex-1">{children}</div>
            </div>
          ) : (
            children
          )}
        </div>
      </div>
    </div>
  );
}
