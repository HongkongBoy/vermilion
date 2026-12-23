/**
 * findings-tab.tsx：任务发现面板，分页列出漏洞发现并支持状态流转与排序偏好记忆。
 * 主要函数/类型：
 *   - FindingsTab：发现列表主组件（加载、排序、分页）。
 *   - Row：单条发现行，状态操作与详情展开。
 */
"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDownIcon, ArrowUpIcon, ArrowUpRightIcon, ChevronRightIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { api } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { findingStatusSolidClassFor, statusMeta } from "@/lib/status";
import type { Finding, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "vermilion_task_findings_sort";

// Single source of truth for the list columns. The header and every finding row
// share this template so the traffic / assets / status / time / action columns
// stay vertically aligned regardless of row content or editable state.
// Breakpoints mirror the hidden classes below: assets appear at `sm`, the
// timestamp (and its sort control) at `md`.
const FINDING_ROW_GRID =
  "grid w-full items-center gap-3 grid-cols-[minmax(0,1fr)_8rem_7rem_3rem] sm:grid-cols-[minmax(0,1fr)_8rem_12rem_7rem_3rem] md:grid-cols-[minmax(0,1fr)_8rem_12rem_7rem_8rem_3rem]";

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return "未分类";
}

const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function Row({
  f,
  contextTaskId,
  onStatus,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <div className="border-b last:border-b-0">
      <div className={cn(FINDING_ROW_GRID, "px-4 py-3 text-sm hover:bg-accent/40")}>
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 items-center gap-3 text-left"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <StatusBadge domain="severity" value={f.severity} dot />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-medium">{findingLabel(f)}</span>
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  来源 #{f.source_task_id} · 只读
                </Badge>
              )}
            </div>
            <span className="truncate text-xs text-muted-foreground">{f.summary}</span>
          </div>
        </button>
        <Badge variant="outline" className="w-full justify-center whitespace-nowrap tabular-nums">流量证据 {f.traffic_count ?? 0} 条</Badge>
        <div className="hidden min-w-0 flex-wrap justify-end gap-1 overflow-hidden sm:flex">
          {f.assets && f.assets.length > 0 && (
          <div className="flex flex-wrap justify-end gap-1">
            {f.assets.slice(0, 2).map((a) => (
              <code
                key={a.id}
                className="max-w-[10rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                title={`${a.type} · ${a.label}`}
              >
                {a.label}
              </code>
            ))}
            {f.assets.length > 2 && <span className="text-xs text-muted-foreground">+{f.assets.length - 2}</span>}
          </div>
          )}
        </div>
        {f.finding_id && !f.inherited ? (
          <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
            <SelectTrigger size="sm" className="h-auto w-full gap-1.5 border-none p-0 shadow-none focus-visible:ring-0 [&>svg]:size-3 [&>svg]:shrink-0">
              <StatusBadge domain="finding" value={f.status} className={cn("min-w-0 flex-1 justify-center", findingStatusSolidClassFor(f.status))} />
            </SelectTrigger>
            <SelectContent position="popper" align="end">
              <SelectGroup>
                {FINDING_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {statusMeta("finding", st).label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        ) : (
          /* 只读/继承行与可下拉行保持完全一致的几何：右侧留出与下拉箭头等宽的占位，
             否则只读胶囊会多占 18px，导致两种行的状态胶囊宽度与中心点对不齐。 */
          <span className="flex w-full items-center gap-1.5" aria-readonly="true">
            <StatusBadge domain="finding" value={f.status} className={cn("min-w-0 flex-1 justify-center", findingStatusSolidClassFor(f.status))} />
            <span aria-hidden="true" className="size-3 shrink-0" />
          </span>
        )}
        <span className="hidden whitespace-nowrap text-right text-xs text-muted-foreground tabular-nums md:block">
          {new Date(f.ts).toLocaleString("zh-CN")}
        </span>
        <div className="flex justify-end">
          {f.finding_id && (
            <Link
              href={
                f.inherited
                  ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}`
                  : `/function/findings/detail?id=${f.finding_id}`
              }
              className="text-muted-foreground hover:text-primary inline-flex shrink-0 items-center gap-0.5 whitespace-nowrap text-xs"
              title="查看漏洞详情"
            >
              详情
              <ArrowUpRightIcon className="size-3" />
            </Link>
          )}
        </div>
      </div>
      {open && (
        <div className="bg-muted/30 px-4 pb-4 pl-11">
          <div className="mb-1 text-xs font-medium text-muted-foreground">证据 / PoC</div>
          <pre className="overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
            {f.evidence}
          </pre>
        </div>
      )}
    </div>
  );
}

export function FindingsTab({ taskId }: { taskId: string }) {
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  React.useEffect(() => {
    let active = true;
    const load = () => {
      api
        .findings(taskId)
        .then((fs) => {
          if (active) setFindings(fs);
        })
        .catch(() => {
          // Keep the last successful snapshot during transient refresh failures.
        });
    };
    load();
    const t = setInterval(load, 3000);
    return () => {
      active = false;
      clearInterval(t);
    };
  }, [taskId]);

  const onStatus = React.useCallback(async (f: Finding, next: FindingStatus) => {
    if (f.inherited || !f.finding_id || next === f.status) return;
    const prev = f.status;
    setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: next } : x)));
    try {
      await api.setFindingStatus(f.finding_id, next);
      toast.success(`已标记为「${statusMeta("finding", next).label}」`);
    } catch (e) {
      setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: prev } : x)));
      toast.error("更新失败：" + (e as Error).message);
    }
  }, []);

  const items = findings
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });

  return (
    <Card className="overflow-hidden py-0">
      <CardContent className="px-0">
        <div className={cn(FINDING_ROW_GRID, "border-b px-4 py-2 text-xs text-muted-foreground")}>
          <span className="min-w-0 pl-7">漏洞</span>
          <span className="text-center">流量证据</span>
          <span className="hidden text-center sm:block">资产</span>
          <span className="text-center">状态</span>
          <button
            type="button"
            className="hidden items-center justify-end gap-1 whitespace-nowrap outline-none focus-visible:underline md:inline-flex"
            aria-label={`发现时间当前${sortPreference.direction === "asc" ? "正序" : "倒序"}，点击切换排序方向`}
            onClick={() =>
              setSortPreference((current) => ({
                field: "time",
                direction: current.direction === "asc" ? "desc" : "asc",
              }))
            }
          >
            <span>发现时间</span>
            {sortPreference.direction === "asc" ? (
              <ArrowUpIcon className="size-3.5" />
            ) : (
              <ArrowDownIcon className="size-3.5" />
            )}
          </button>
          <span className="text-center">操作</span>
        </div>
        {items.map((f) => (
          <Row key={f.id} f={f} contextTaskId={taskId} onStatus={onStatus} />
        ))}
        {items.length === 0 && (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">本任务及直接关联任务暂无确认发现。</p>
        )}
      </CardContent>
    </Card>
  );
}
