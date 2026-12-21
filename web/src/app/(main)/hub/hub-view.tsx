/**
 * hub-view.tsx：分区入口页（布局改版·阶段1）。
 * 点左侧 Dock 的 资产 / 工具 / 系统 图标进来的「宫格卡片」导航页。
 */
"use client";

import Link from "next/link";

import { ArrowUpRight } from "lucide-react";

import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

const SECTION_IDS: Record<string, string[]> = {
  assets: ["assets", "sync", "workspace", "cyberspace-search"],
  tools: ["commands", "llm-records", "tools", "skills", "mcp"],
  system: ["llm", "agents", "notify", "intercept", "asset-intercept", "approvals", "logs", "settings"],
};

const SECTION_TITLE: Record<string, { kicker: string; title: string; desc: string }> = {
  assets: { kicker: "Assets", title: "资产", desc: "域名 / IP / 服务 / 同步 / 工作空间 / 网络空间搜索" },
  tools: { kicker: "Toolbox", title: "工具", desc: "工具执行 / LLM 录制 / 工具清单 / Skill / MCP" },
  system: { kicker: "System", title: "系统", desc: "模型、智能体、拦截、通知、日志与系统配置" },
};

const DESCRIPTIONS: Record<string, string> = {
  assets: "域名 / IP / 服务 资产库",
  sync: "资产同步",
  workspace: "工作空间 · 文件",
  "cyberspace-search": "网络空间搜索引擎",
  commands: "工具执行记录",
  "llm-records": "LLM 调用原始录制",
  tools: "工具清单",
  skills: "渗透技能知识库",
  mcp: "MCP 服务接入",
  llm: "模型配置与轮询",
  agents: "智能体配置",
  notify: "通知推送",
  intercept: "拦截规则",
  "asset-intercept": "资产拦截",
  approvals: "审批记录",
  logs: "运行日志",
  settings: "系统配置",
};

export function HubView({ section }: { section: string }) {
  const ids = SECTION_IDS[section] ?? [];
  const meta = SECTION_TITLE[section] ?? { kicker: "Hub", title: "入口", desc: "" };
  const all = sidebarItems.flatMap((g) => g.items);
  const items = ids.map((id) => all.find((it) => it.id === id)).filter(Boolean) as typeof all;

  return (
    <div className="flex flex-col gap-6">
      <div>
        <div className="text-primary font-mono text-[10px] tracking-[0.28em] uppercase">{meta.kicker}</div>
        <h1 className="mt-1 text-3xl font-semibold tracking-tight">{meta.title}</h1>
        <p className="text-muted-foreground mt-1 text-sm">{meta.desc}</p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {items.map((item) => {
          const Icon = item.icon;
          return (
            <Link
              key={item.id}
              prefetch={false}
              href={(item as { url?: string }).url ?? "#"}
              className="border-foreground bg-white shadow-[6px_6px_0_0_var(--foreground)] hover:shadow-[8px_8px_0_0_var(--foreground)] group flex flex-col gap-3 border-2 p-5 transition-all hover:-translate-x-0.5 hover:-translate-y-0.5"
            >
              <div className="flex items-center gap-3">
                <span className="border-foreground bg-accent flex size-10 shrink-0 items-center justify-center border-2">
                  {Icon ? <Icon className="size-5" /> : null}
                </span>
                <span className="text-lg font-bold">{item.title}</span>
                <ArrowUpRight className="text-muted-foreground ml-auto size-4 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
              </div>
              <p className="text-muted-foreground text-sm">{DESCRIPTIONS[item.id] ?? ""}</p>
            </Link>
          );
        })}
      </div>
    </div>
  );
}
