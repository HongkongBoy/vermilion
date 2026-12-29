/**
 * page.tsx：任务入口 —— 设计稿 A 的统一工作台入口。
 * 点顶部「任务」直接进三栏工作台：自动打开 active（或最新）任务的详情页（左列就是任务列表）。
 * ?new=1 → 去 /function/tasks/manage 并弹出「新建任务」抽屉；没有任务时也去 manage。
 */
"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { api } from "@/lib/api";

export default function TasksEntryPage() {
  const router = useRouter();

  React.useEffect(() => {
    let alive = true;
    const q = new URLSearchParams(window.location.search);
    if (q.get("new") === "1") {
      router.replace("/function/tasks/manage/?new=1");
      return;
    }
    api
      .tasks()
      .then((r) => {
        if (!alive) return;
        const tasks = r.tasks || [];
        const target = tasks.find((t) => String(t.id) === String(r.active)) || tasks[0];
        if (target) {
          router.replace(`/function/tasks/detail/?id=${encodeURIComponent(String(target.id))}`);
        } else {
          router.replace("/function/tasks/manage/");
        }
      })
      .catch(() => {
        if (alive) router.replace("/function/tasks/manage/");
      });
    return () => {
      alive = false;
    };
  }, [router]);

  return <div className="text-muted-foreground p-6 text-sm">正在打开任务工作台…</div>;
}
