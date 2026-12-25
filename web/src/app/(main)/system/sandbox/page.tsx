"use client";

/**
 * 沙箱与蜜罐（ARTEX-Pro 移植）：全局开关 + Runner 状态/指标 + 任务策略快照。
 * 数据源：GET /api/settings（honeypot_avoidance_*）、GET /api/tasks（任务 DTO 的
 * honeypot_avoidance_enabled / anti_honeypot_enabled / runner_* 字段）。
 * 开关：PUT /api/settings { honeypot_avoidance_enabled: boolean }。
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";

import { Loader2Icon, RefreshCwIcon, ShieldCheckIcon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { HoneypotAvoidanceMetrics, Task } from "@/lib/types";

function fmtBytes(n?: number): string {
  if (!n || n <= 0) return "—";
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function taskTitle(t: Task): string {
  return t.name || t.description.slice(0, 40) || `#${t.id}`;
}

function isHoneypotTask(t: Task): boolean {
  return Boolean(t.honeypot_avoidance_enabled ?? t.anti_honeypot_enabled);
}

export default function SandboxHoneypotPage() {
  const [settings, setSettings] = useState<Record<string, unknown> | null>(null);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const [s, t] = await Promise.all([api.settings(), api.tasks()]);
      setSettings(s as unknown as Record<string, unknown>);
      setTasks(t.tasks);
    } catch (e) {
      toast.error(`加载失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const enabled = Boolean(settings?.honeypot_avoidance_enabled ?? settings?.anti_honeypot_enabled);
  const available = Boolean(settings?.honeypot_avoidance_runner_available);
  const metrics = settings?.honeypot_avoidance_metrics as HoneypotAvoidanceMetrics | undefined;
  const profile = (settings?.sandbox_profile ?? null) as Record<string, unknown> | null;
  const activeRunners = metrics?.tasks ?? [];

  const honeypotTasks = useMemo(() => tasks.filter(isHoneypotTask), [tasks]);
  const otherTasks = useMemo(() => tasks.filter((t) => !isHoneypotTask(t)), [tasks]);

  async function toggle(next: boolean) {
    setSaving(true);
    try {
      await api.setSettings({ honeypot_avoidance_enabled: next } as never);
      await load();
      toast.success(
        next ? "已开启：之后新建的任务会在隔离 Runner 中执行" : "已关闭：之后新建的任务不再启用沙箱隔离",
      );
    } catch (e) {
      toast.error(`保存失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight">沙箱与蜜罐</h1>
          <p className="text-muted-foreground text-sm">
            蜜罐识别与规避（ARTEX-Pro 移植）：隔离 Runner 状态、全局开关与任务策略快照
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            setRefreshing(true);
            void load();
          }}
          disabled={refreshing}
        >
          <RefreshCwIcon className={refreshing ? "size-4 animate-spin" : "size-4"} />
          刷新
        </Button>
      </div>

      {!loading && !available ? (
        <Alert variant="destructive">
          <TriangleAlertIcon />
          <AlertTitle>沙箱 Runner 未就绪</AlertTitle>
          <AlertDescription>
            控制面还没有连上专用 Worker Runner。请确认 Docker Desktop 正在运行，且 sandbox-supervisor / sandbox-egress
            容器已在启动脚本第 9 段被确保。未就绪时，新建启用沙箱的任务会被拒绝（fail-closed）。
          </AlertDescription>
        </Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4" />
            蜜罐识别与规避（全局默认）
          </CardTitle>
          <CardDescription>
            开启后，新任务默认启用沙箱隔离与蜜罐识别规避策略：任务在一次性隔离 Runner 容器中执行（非 root 65532、只读 rootfs、
            独立任务网络、cap-drop ALL、no-new-privileges、CPU/内存/进程数限制），出口流量经 Egress 网关按策略放行。
            新建任务时可单独覆盖（honeypot_avoidance_enabled 字段）。切换只影响之后新建的任务，不重启正在运行的任务。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex items-center justify-between gap-4">
          {loading ? (
            <Skeleton className="h-5 w-64" />
          ) : (
            <Label htmlFor="honeypot-avoidance" className="text-sm font-normal text-muted-foreground">
              {enabled
                ? "已开启 · 新任务默认进入隔离 Runner"
                : "已关闭 · 新任务沿用宿主直接执行（不启用沙箱）"}
            </Label>
          )}
          <Switch
            id="honeypot-avoidance"
            checked={enabled}
            onCheckedChange={(v) => void toggle(v)}
            disabled={loading || saving || !available}
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Runner 状态</CardTitle>
          <CardDescription>控制面从沙箱 Supervisor 采集的实时指标</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={available ? "default" : "destructive"}>{available ? "可用" : "不可用"}</Badge>
            {metrics?.collected_at ? (
              <span className="text-muted-foreground text-xs">采样时间 {metrics.collected_at}</span>
            ) : null}
          </div>

          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Stat label="活跃 Runner" value={metrics?.active_runners ?? "—"} />
            <Stat label="排队任务" value={metrics?.queued_tasks ?? "—"} />
            <Stat label="网络拒绝" value={metrics?.network_denied_count ?? "—"} />
            <Stat label="熔断次数" value={metrics?.circuit_breaker_count ?? "—"} />
            <Stat label="CPU 峰值" value={metrics?.cpu_percent_peak != null ? `${metrics.cpu_percent_peak}%` : "—"} />
            <Stat label="内存峰值" value={fmtBytes(metrics?.memory_bytes_peak)} />
            <Stat label="最久排队" value={metrics?.oldest_queue_wait_seconds != null ? `${metrics.oldest_queue_wait_seconds}s` : "—"} />
            <Stat label="沙箱规格" value={profile ? JSON.stringify(profile) : "—"} />
          </div>

          {activeRunners.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>任务 ID</TableHead>
                  <TableHead>运行秒数</TableHead>
                  <TableHead>创建耗时</TableHead>
                  <TableHead>CPU 峰值</TableHead>
                  <TableHead>内存峰值</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {activeRunners.map((m) => (
                  <TableRow key={m.task_id}>
                    <TableCell>{m.task_id}</TableCell>
                    <TableCell>{m.runtime_seconds ?? "—"}</TableCell>
                    <TableCell>{m.creation_millis != null ? `${m.creation_millis} ms` : "—"}</TableCell>
                    <TableCell>{m.cpu_percent_peak != null ? `${m.cpu_percent_peak}%` : "—"}</TableCell>
                    <TableCell>{fmtBytes(m.memory_bytes_peak)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <p className="text-muted-foreground text-sm">当前没有活跃的 Runner。</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">任务策略快照</CardTitle>
          <CardDescription>
            创建时定格的策略（快照）：{honeypotTasks.length} 个任务启用了沙箱隔离与蜜罐识别规避，{otherTasks.length} 个未启用。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <Skeleton className="h-32 w-full" />
          ) : tasks.length === 0 ? (
            <p className="text-muted-foreground text-sm">还没有任务。</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>任务</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>蜜罐策略</TableHead>
                  <TableHead>Runner</TableHead>
                  <TableHead>沙箱错误</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tasks.map((t) => (
                  <TableRow key={t.id}>
                    <TableCell className="max-w-[320px] truncate">
                      <Link
                        className="hover:underline"
                        href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}
                      >
                        {taskTitle(t)}
                      </Link>
                      <span className="text-muted-foreground ml-1 text-xs">#{t.id}</span>
                    </TableCell>
                    <TableCell>{t.status}</TableCell>
                    <TableCell>
                      {isHoneypotTask(t) ? (
                        <Badge variant="default">已启用</Badge>
                      ) : (
                        <Badge variant="outline">未启用</Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      {t.runner_exists ? (
                        <Badge variant={t.runner_active ? "default" : "secondary"}>
                          {t.runner_active ? "活跃" : "存在"}
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground text-xs">—</span>
                      )}
                    </TableCell>
                    <TableCell className="max-w-[240px] truncate text-xs text-destructive">
                      {t.sandbox_lifecycle_error || ""}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {loading ? (
        <div className="text-muted-foreground flex items-center gap-2 text-sm">
          <Loader2Icon className="size-4 animate-spin" /> 加载中…
        </div>
      ) : null}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="bg-muted/40 rounded-md border px-3 py-2">
      <div className="text-muted-foreground text-xs">{label}</div>
      <div className="mt-0.5 truncate text-sm font-medium" title={String(value)}>
        {value}
      </div>
    </div>
  );
}
