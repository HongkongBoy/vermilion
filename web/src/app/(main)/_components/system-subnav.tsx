/**
 * system-subnav.tsx：系统各页面的左侧设置分组导航（布局改版·阶段5）。
 * 只在 /system/* 页面显示（cyberspace-search 除外）。
 */
"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import type { ComponentType } from "react";

import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { cn } from "@/lib/utils";

function urlOf(item: { url?: string; subItems?: { url: string }[] }): string {
  return item.url ?? item.subItems?.[0]?.url ?? "#";
}

export function SystemSubNav() {
  const raw = usePathname();
  const path = (() => {
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  })();
  const norm = path.replace(/\/+$/, "");

  const items = sidebarItems.find((g) => g.label === "系统")?.items ?? [];
  const urls = items.map((it) => urlOf(it as { url?: string; subItems?: { url: string }[] }));
  const active = urls
    .filter((u) => norm === u || norm.startsWith(u + "/"))
    .sort((a, b) => b.length - a.length)[0];

  return (
    <aside className="border-foreground bg-card w-full shrink-0 border-2 p-2 shadow-[4px_4px_0_0_var(--foreground)] lg:w-[210px]">
      <div className="text-primary px-2 pb-1 font-mono text-[10px] uppercase tracking-[0.24em]">System</div>
      <nav className="flex flex-col gap-0.5">
        {items.map((it) => {
          const url = urlOf(it as { url?: string; subItems?: { url: string }[] });
          const Icon = (it as { icon?: ComponentType<{ className?: string }> }).icon;
          const isActive = url === active;
          return (
            <Link
              key={it.id}
              prefetch={false}
              href={url}
              aria-current={isActive ? "page" : undefined}
              className={cn(
                "flex items-center gap-2 px-2 py-1.5 text-sm transition-colors",
                isActive
                  ? "bg-primary font-bold text-white shadow-[2px_2px_0_0_var(--foreground)]"
                  : "hover:bg-accent",
              )}
            >
              {Icon ? <Icon className="size-4 shrink-0" /> : null}
              <span className="truncate">{it.title}</span>
            </Link>
          );
        })}
      </nav>
    </aside>
  );
}
