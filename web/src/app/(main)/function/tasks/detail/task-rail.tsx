/**
 * task-rail.tsx：设计稿 A 的「左任务列表」列——任务详情页常驻，点击可切换任务。
 */
"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { ArchiveIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { api } from "@/lib/api";
import type { DeleteTaskOptions, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import { BulkDeleteTasksDialog } from "../_components/bulk-delete-tasks-dialog";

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
  const router = useRouter();
  const [tasks, setTasks] = React.useState<Task[] | null>(null);
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());
  const [reloadKey, setReloadKey] = React.useState(0);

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
  }, [currentId, reloadKey]);

  React.useEffect(() => {
    if (!tasks) return;
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const valid = new Set(tasks.map((task) => String(task.id)));
      const next = new Set([...prev].filter((id) => valid.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [tasks]);

  const visibleTasks = tasks ?? [];
  const visibleIds = visibleTasks.map((task) => String(task.id));
  const allSelected = visibleIds.length > 0 && visibleIds.every((id) => selectedIds.has(id));
  const someSelected = visibleIds.some((id) => selectedIds.has(id));

  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) {
        next.add(id);
      } else {
        next.delete(id);
      }
      return next;
    });
  }, []);

  const toggleAll = React.useCallback(
    (checked: boolean) => {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const id of visibleIds) {
          if (checked) {
            next.add(id);
          } else {
            next.delete(id);
          }
        }
        return next;
      });
    },
    [visibleIds],
  );

  const deleteSelected = React.useCallback(
    async (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => {
      const deleted: string[] = [];
      const failed: { id: string; message: string }[] = [];
      let done = 0;
      for (const id of ids) {
        try {
          const result = await api.deleteTask(id, options);
          if (result.cleanup_warning) {
            toast.warning(`任务 #${id} 已删除；部分关联数据清理未完成：${result.cleanup_warning}`);
          }
          deleted.push(id);
        } catch (error) {
          failed.push({ id, message: (error as Error).message });
        }
        done++;
        onProgress(done);
      }
      if (deleted.length > 0) {
        const deletedKeys = new Set(deleted);
        setSelectedIds((prev) => {
          const next = new Set(prev);
          for (const id of deleted) next.delete(id);
          return next;
        });
        setTasks((prev) => (prev ? prev.filter((task) => !deletedKeys.has(String(task.id))) : prev));
        toast.success(`已删除 ${deleted.length} 个任务`);
        if (deleted.includes(String(currentId))) {
          router.replace("/function/tasks");
        } else {
          setReloadKey((key) => key + 1);
        }
      }
      if (failed.length > 0) {
        const head = failed
          .slice(0, 3)
          .map((failure) => `#${failure.id}（${failure.message}）`)
          .join("；");
        toast.error(`${failed.length} 个任务删除失败：${head}${failed.length > 3 ? " 等" : ""}`);
      }
    },
    [currentId, router],
  );

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between px-3 pb-1 pt-3">
        <span className="text-muted-foreground text-[11px] font-semibold tracking-[0.12em] uppercase">任务</span>
        <span className="text-muted-foreground text-[11px]">{tasks ? tasks.length : "…"}</span>
      </div>
      <div className="flex items-center justify-between px-3 pb-2">
        <label
          htmlFor="task-rail-select-all"
          className="text-muted-foreground flex cursor-pointer items-center gap-2 text-xs"
        >
          <Checkbox
            id="task-rail-select-all"
            checked={allSelected ? true : someSelected ? "indeterminate" : false}
            onCheckedChange={(checked) => toggleAll(checked === true)}
            disabled={visibleIds.length === 0}
          />
          全选
        </label>
        {selectedIds.size > 0 && (
          <span className="text-muted-foreground text-xs tabular-nums">已选 {selectedIds.size}</span>
        )}
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-1.5 pb-3">
        {!tasks ? (
          <div className="text-muted-foreground px-2 py-2 text-xs">加载中…</div>
        ) : tasks.length === 0 ? (
          <div className="text-muted-foreground px-2 py-2 text-xs">还没有任务</div>
        ) : (
          visibleTasks.map((t) => {
            const active = String(t.id) === String(currentId);
            const taskKey = String(t.id);
            return (
              <div
                key={t.id}
                className={cn(
                  "flex items-start gap-1 rounded-md px-1 transition-colors",
                  active ? "bg-muted" : "hover:bg-muted/60",
                )}
              >
                <Checkbox
                  checked={selectedIds.has(taskKey)}
                  onCheckedChange={(checked) => toggleSelected(taskKey, checked === true)}
                  className="mt-2 ml-1 shrink-0"
                  aria-label={`选择任务 #${t.id}`}
                />
                <Link
                  prefetch={false}
                  href={`/function/tasks/detail/?id=${encodeURIComponent(taskKey)}`}
                  className={cn("min-w-0 flex-1 rounded-md px-1.5 py-1.5", active && "font-medium")}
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
              </div>
            );
          })
        )}
      </div>
      <div className="flex flex-col gap-2 border-t px-3 py-2">
        <Button asChild size="sm" variant="outline" className="w-full">
          <Link prefetch={false} href="/function/tasks/manage">
            <ArchiveIcon /> 任务归档 / 管理
          </Link>
        </Button>
        <BulkDeleteTasksDialog
          ids={[...selectedIds]}
          onDelete={deleteSelected}
          trigger={
            <Button size="sm" variant="outline" className="w-full" disabled={selectedIds.size === 0}>
              <Trash2Icon className="text-destructive" /> 批量删除{selectedIds.size > 0 ? ` (${selectedIds.size})` : ""}
            </Button>
          }
        />
      </div>
    </div>
  );
}
