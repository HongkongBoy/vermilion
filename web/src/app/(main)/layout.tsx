/**
 * layout.tsx：(main) 路由组布局，客户端鉴权守卫（未登录跳 /login）并渲染顶部导航与主内容区。
 * 主要函数/类型：
 *   - Layout：鉴权后渲染 MainContent（内含顶部导航栏与页面内容）。
 */
"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { auth } from "@/lib/auth";

import { MainContent } from "./_components/main-content";

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  // Client-side auth gate — replaces the Next proxy/middleware that static export
  // disables. No token → bounce to /login; render nothing until confirmed so no
  // protected UI (or its API calls) flashes for a logged-out visitor.
  const [authed, setAuthed] = React.useState(false);
  React.useEffect(() => {
    if (auth.getToken()) {
      setAuthed(true);
    } else {
      // 客户端守卫认为未登录时，必须同时清掉 cookie：否则 proxy.ts 仅凭
      // “cookie 存在”就把我们从 /login 又重定向回主界面，与本守卫来回弹跳
      // 形成无限重定向 → 白屏（cookie 与 localStorage 不一致时触发）。
      auth.clearToken();
      window.location.href = "/login";
    }
  }, []);

  if (!authed) return null;

  return (
    <div className="flex min-h-svh w-full flex-col">
      <MainContent>{children}</MainContent>
    </div>
  );
}