/**
 * task-rail.tsx：设计稿 A 的「左任务列表」列——任务详情页常驻，点击可切换任务。
 */
"use client";

import * as React from "react";

import Link from "next/link";

import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATUS_LABEL: Record<string, string> = {
  running: "运行中",
  done: "已完成",
  paused: "已暂停",
  created: "未开始",
  queued: "排队中",
  stopped: "已停止",
  timeout: "超时",
  failed: "失败",
};

function dotClass(status: string): string {
  if (status === "running") return "bg-emerald-500";
  if (status === "done") return "bg-blue-500";
  if (status === "paused" || status === "queued") return "bg-amber-500";
  if (status === "timeout" || status === "failed") return "bg-red-500";
  return "bg-muted-foreground/50";
}

export function TaskRail({ currentId }: { currentId: string }) {
  const [tasks, setTasks] = React.useState<Task[] | null>(null);

  React.useEffect(() => {
    let alive = true;
    api
      .tasks()
      .then((r) => {
        if (alive) setTasks(r.tasks || []);
      })
      .catch(() => {
        if (alive) setTasks([]);
      });
    return () => {
      alive = false;
    };
  }, [currentId]);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between px-3 pb-1 pt-3">
        <span className="text-muted-foreground text-[11px] font-semibold tracking-[0.12em] uppercase">任务</span>
        <span className="text-muted-foreground text-[11px]">{tasks ? tasks.length : "…"}</span>
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-1.5 pb-3">
        {!tasks ? (
          <div className="text-muted-foreground px-2 py-2 text-xs">加载中…</div>
        ) : tasks.length === 0 ? (
          <div className="text-muted-foreground px-2 py-2 text-xs">还没有任务</div>
        ) : (
          tasks.slice(0, 60).map((t) => {
            const active = String(t.id) === String(currentId);
            return (
              <Link
                key={t.id}
                prefetch={false}
                href={`/function/tasks/detail/?id=${encodeURIComponent(String(t.id))}`}
                className={cn(
                  "block rounded-md px-2 py-1.5 transition-colors",
                  active ? "bg-muted font-medium" : "hover:bg-muted/60",
                )}
              >
                <div className="flex items-center gap-1.5">
                  <span className={cn("inline-block size-1.5 shrink-0 rounded-full", dotClass(t.status))} />
                  <span className="min-w-0 flex-1 truncate text-[13px]">{t.name || t.description || `任务 #${t.id}`}</span>
                  <span className="text-muted-foreground shrink-0 text-[10px] tabular-nums">#{t.id}</span>
                </div>
                <div className="text-muted-foreground mt-0.5 truncate pl-3 text-[11px]">
                  {STATUS_LABEL[t.status] || t.status}
                  {t.category_name ? ` · ${t.category_name}` : ""}
                </div>
              </Link>
            );
          })
        )}
      </div>
      <div className="border-t px-3 py-2">
        <Link
          prefetch={false}
          href="/function/tasks/manage"
          className="text-muted-foreground text-xs hover:underline"
        >
          任务管理 / 新建任务 →
        </Link>
      </div>
    </div>
  );
}
