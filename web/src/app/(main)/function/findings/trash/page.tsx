"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowLeftIcon, HistoryIcon, TrashIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { Finding } from "@/lib/types";
import { vulnClassLabel } from "@/lib/vulnclass";

function fmtTime(ts?: string) {
  if (!ts) return "—";
  const date = new Date(ts);
  return Number.isNaN(date.getTime()) ? ts : date.toLocaleString("zh-CN");
}

export default function FindingsTrashPage() {
  const [items, setItems] = React.useState<Finding[]>([]);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [reloadKey, setReloadKey] = React.useState(0);
  const [busyId, setBusyId] = React.useState("");
  const [purgeTarget, setPurgeTarget] = React.useState<Finding | null>(null);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .findingsTrash(page, pageSize)
      .then((result) => {
        if (!active) return;
        setItems(result.items);
        setTotal(result.total);
        setError("");
      })
      .catch((e) => {
        if (!active) return;
        setError((e as Error).message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [page, pageSize, reloadKey]);

  const afterRemoval = () => {
    if (items.length === 1 && page > 1) {
      setPage(page - 1);
    } else {
      setReloadKey((key) => key + 1);
    }
  };

  const restore = async (finding: Finding) => {
    if (!finding.finding_id) return;
    setBusyId(finding.finding_id);
    try {
      await api.restoreFinding(finding.finding_id);
      toast.success("已恢复到发现列表");
      afterRemoval();
    } catch (e) {
      toast.error("恢复失败：" + (e as Error).message);
    } finally {
      setBusyId("");
    }
  };

  const purge = async () => {
    const target = purgeTarget;
    if (!target?.finding_id) return;
    setBusyId(target.finding_id);
    try {
      await api.deleteFindingPermanently(target.finding_id);
      toast.success("已彻底删除");
      setPurgeTarget(null);
      afterRemoval();
    } catch (e) {
      toast.error("彻底删除失败：" + (e as Error).message);
    } finally {
      setBusyId("");
    }
  };

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Button asChild variant="ghost" size="icon" className="size-8">
              <Link href="/function/findings" aria-label="返回发现列表">
                <ArrowLeftIcon />
              </Link>
            </Button>
            <h1 className="flex items-center gap-2 text-2xl font-semibold tracking-tight">
              <HistoryIcon className="size-5" /> 回收站
            </h1>
          </div>
          <p className="text-muted-foreground mt-1 text-sm">
            已移入回收站的漏洞不会出现在发现列表和报告中；可在此恢复，或二次确认后彻底删除。
          </p>
        </div>
      </div>

      <Card>
        <CardHeader className="flex-row items-center justify-between gap-3">
          <CardTitle className="text-sm">已移入回收站（{total}）</CardTitle>
          <span className="text-muted-foreground text-xs">系统不会自动清除这些记录</span>
        </CardHeader>
        <CardContent className="p-0">
          {error ? (
            <div className="p-6 text-destructive text-sm">加载失败：{error}</div>
          ) : loading && items.length === 0 ? (
            <div className="text-muted-foreground flex items-center justify-center gap-2 py-16 text-sm">
              <Spinner /> 加载中…
            </div>
          ) : items.length === 0 ? (
            <div className="text-muted-foreground flex flex-col items-center justify-center gap-3 py-16 text-sm">
              <HistoryIcon className="size-8 opacity-40" />
              回收站为空。
              <Button asChild size="sm" variant="outline">
                <Link href="/function/findings">返回发现列表</Link>
              </Button>
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[900px] text-sm">
                  <thead>
                    <tr className="text-muted-foreground border-b text-left text-xs">
                      <th className="px-4 py-2.5 font-medium">漏洞</th>
                      <th className="w-24 px-3 py-2.5 font-medium">严重度</th>
                      <th className="w-28 px-3 py-2.5 font-medium">状态</th>
                      <th className="w-44 px-3 py-2.5 font-medium">所属任务</th>
                      <th className="w-44 px-3 py-2.5 font-medium">移入时间</th>
                      <th className="w-56 px-4 py-2.5 text-right font-medium">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((finding) => {
                      const key = finding.finding_id || finding.id;
                      const busy = busyId === finding.finding_id;
                      return (
                        <tr key={key} className="border-b last:border-b-0">
                          <td className="px-4 py-3 align-top">
                            <div className="font-medium">
                              {finding.name || vulnClassLabel(finding.vulnclass) || "未分类"}
                            </div>
                            <div className="text-muted-foreground mt-0.5 line-clamp-2 max-w-xl text-xs">
                              {finding.summary || "—"}
                            </div>
                            <div className="text-muted-foreground mt-1 font-mono text-[11px]">#{finding.id}</div>
                          </td>
                          <td className="px-3 py-3 align-top">
                            <StatusBadge domain="severity" value={finding.severity} dot />
                          </td>
                          <td className="px-3 py-3 align-top">
                            <StatusBadge domain="finding" value={finding.status} />
                          </td>
                          <td className="max-w-44 truncate px-3 py-3 align-top text-xs" title={finding.task_name}>
                            {finding.task_name || finding.task_description || (finding.task_id ? `#${finding.task_id}` : "—")}
                          </td>
                          <td className="px-3 py-3 align-top text-xs tabular-nums">{fmtTime(finding.deleted_at)}</td>
                          <td className="px-4 py-3 align-top text-right">
                            <div className="flex items-center justify-end gap-2">
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={busy}
                                onClick={() => void restore(finding)}
                              >
                                {busy ? <Spinner data-icon="inline-start" /> : null}
                                恢复
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                className="text-destructive hover:text-destructive"
                                disabled={busy}
                                onClick={() => setPurgeTarget(finding)}
                              >
                                <TrashIcon /> 彻底删除
                              </Button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <TablePagination
                page={page}
                pageSize={pageSize}
                total={total}
                onPageChange={setPage}
                onPageSizeChange={(size) => {
                  setPageSize(size);
                  setPage(1);
                }}
              />
            </>
          )}
        </CardContent>
      </Card>

      <AlertDialog open={Boolean(purgeTarget)} onOpenChange={(open) => !open && setPurgeTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>彻底删除漏洞？</AlertDialogTitle>
            <AlertDialogDescription>
              将永久删除“{purgeTarget?.name || purgeTarget?.vulnclass || "该漏洞"}”的 findings
              记录、复核时间线和来源探索节点。此操作不可恢复，也无法从任务报告中找回。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={Boolean(busyId)}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={Boolean(busyId)}
              onClick={(event) => {
                event.preventDefault();
                void purge();
              }}
            >
              {busyId ? "删除中…" : "彻底删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
