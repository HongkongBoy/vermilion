/**
 * top-nav.tsx：顶部导航条，将「功能」组的条目横向平铺排开，「系统」组保持下拉菜单。
 * 主要函数/类型：
 *   - TopNav：渲染「功能」平铺 + 其余分组下拉的导航。
 *   - itemHref：取导航项链接地址。
 */
"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronDown } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";
import {
  sidebarItems,
  type NavMainItem,
  type NavMainLinkItem,
} from "@/navigation/sidebar/sidebar-items";

function itemHref(item: NavMainItem): string {
  if (item.subItems && item.subItems.length > 0) {
    return item.subItems[0].url;
  }
  return (item as NavMainLinkItem).url;
}

export function TopNav() {
  const rawPath = usePathname();
  const path = (() => {
    try {
      return decodeURIComponent(rawPath);
    } catch {
      return rawPath;
    }
  })();
  // 静态导出开着 trailingSlash，统一去掉尾斜杠再比较，保证高亮命中。
  const normalized = path.replace(/\/+$/, "");

  const isActive = (item: NavMainItem) => {
    if (item.subItems?.length) {
      return item.subItems.some((sub) => normalized === sub.url.replace(/\/+$/, ""));
    }
    return normalized === itemHref(item).replace(/\/+$/, "");
  };

  return (
    <>
      {sidebarItems.map((group) => {
        if (group.label === "功能") {
          return (
            <nav key={group.id} className="no-scrollbar flex min-w-0 flex-1 items-center gap-0.5 overflow-x-auto">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <Link
                    key={item.id}
                    prefetch={false}
                    href={itemHref(item)}
                    target={item.newTab ? "_blank" : undefined}
                    rel={item.newTab ? "noreferrer" : undefined}
                    aria-current={isActive(item) ? "page" : undefined}
                    className={cn(
                      "flex shrink-0 items-center gap-1.5 rounded-none px-2.5 py-1.5 text-[13px] font-medium tracking-wide text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                      isActive(item) && "bg-primary/15 text-foreground shadow-[inset_0_-2px_0_var(--primary)]",
                    )}
                  >
                    {Icon && <Icon className="size-4 shrink-0" />}
                    <span className="whitespace-nowrap">{item.title}</span>
                  </Link>
                );
              })}
            </nav>
          );
        }

        return (
          <div key={group.id} className="flex shrink-0 items-center">
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="ghost" size="sm" className="gap-1 rounded-none text-[13px] font-medium tracking-wide">
                  {group.label}
                  <ChevronDown className="size-3.5 text-muted-foreground" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="start" className="max-h-[70vh] min-w-52 overflow-y-auto">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <DropdownMenuItem key={item.id} asChild disabled={item.disabled}>
                      <Link
                        prefetch={false}
                        href={itemHref(item)}
                        target={item.newTab ? "_blank" : undefined}
                        rel={item.newTab ? "noreferrer" : undefined}
                        className={cn(
                          "flex items-center gap-2",
                          isActive(item) && "bg-accent text-accent-foreground",
                        )}
                      >
                        {Icon && <Icon className="size-4 shrink-0" />}
                        <span className="truncate">{item.title}</span>
                      </Link>
                    </DropdownMenuItem>
                  );
                })}
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        );
      })}
    </>
  );
}
