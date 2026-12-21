/**
 * antd-provider.tsx：Ant Design 全局主题（ConfigProvider）。
 * 换 UI 框架：外壳与首页指标区改用 antd 组件，这里统一 antd 的主题 token。
 */
"use client";

import { ConfigProvider } from "antd";
import type { ReactNode } from "react";

export function AntdProvider({ children }: { children: ReactNode }) {
  return (
    <ConfigProvider
      theme={{
        token: {
          colorPrimary: "#d0382c",
          borderRadius: 6,
          fontFamily: "var(--font-sans), system-ui, sans-serif",
        },
      }}
    >
      {children}
    </ConfigProvider>
  );
}
