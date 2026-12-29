/**
 * main-content.tsx：VERMILION 应用外壳 —— 设计稿 A「三栏工作台」：
 * 顶部深色导航条（TopAppBar）+ 页面内容；不再使用左侧 64px 图标 Dock。
 * 任务详情页（isFullBleed）保留顶栏，但跳过全局 padding（详情页自带内边距/头部）。
 */
"use client";

import { type ReactNode } from "react";

import { usePathname } from "next/navigation";

import { SystemSubNav } from "./system-subnav";
import { TopAppBar } from "./top-app-bar";

// 任务详情页保持原样：它自带头部/Tabs 与内边距，这里不再叠加全局 padding。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const isSystemPage = (() => {
    try {
      const p = decodeURIComponent(pathname).replace(/\/+$/, "");
      return p.startsWith("/system") && p !== "/system/cyberspace-search";
    } catch {
      return false;
    }
  })();

  if (isFullBleed(pathname)) {
    return (
      <div className="flex min-h-svh w-full flex-col">
        <TopAppBar />
        <div className="flex min-h-svh min-w-0 flex-1 flex-col">{children}</div>
      </div>
    );
  }

  return (
    <div className="flex min-h-svh w-full flex-col">
      <TopAppBar />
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
  );
}
