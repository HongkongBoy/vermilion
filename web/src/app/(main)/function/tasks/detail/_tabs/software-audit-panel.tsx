"use client";

import * as React from "react";

import { ShieldAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Spinner } from "@/components/ui/spinner";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api } from "@/lib/api";
import type { SoftwareAuditRun } from "@/lib/types";

const STATUS_LABEL: Record<string, string> = {
  pending: "待扫描",
  uploading: "上传中",
  scanning: "扫描中",
  done: "已完成",
  failed: "失败",
};

export function SoftwareAuditPanel({ taskId }: { taskId: string }) {
  const [runs, setRuns] = React.useState<SoftwareAuditRun[] | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .taskSoftwareAuditRuns(taskId)
      .then((items) => {
        if (alive) setRuns(items);
      })
      .catch((e) => {
        if (alive) setError((e as Error).message);
      });
    return () => {
      alive = false;
    };
  }, [taskId]);

  if (error) {
    return (
      <div className="flex min-h-36 items-center justify-center text-sm text-destructive" role="alert">
        {error}
      </div>
    );
  }
  if (runs === null) {
    return (
      <div className="flex min-h-36 items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner data-icon="inline-start" />
        正在读取审计记录…
      </div>
    );
  }
  if (runs.length === 0) {
    return (
      <div className="flex min-h-36 flex-col items-center justify-center gap-2 text-sm text-muted-foreground">
        <ShieldAlertIcon className="size-5" />
        本任务还没有软件审计记录。
        <span className="text-xs">Worker 加载 software-security-audit skill 后调 scan_binary 即会产生。</span>
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="text-muted-foreground text-xs">共 {runs.length} 次静态扫描</div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>样本</TableHead>
            <TableHead>类型</TableHead>
            <TableHead>状态</TableHead>
            <TableHead className="text-right">安全分</TableHead>
            <TableHead className="text-right">CVSS</TableHead>
            <TableHead className="text-right">高/中/低/信息</TableHead>
            <TableHead>时间</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {runs.map((r) => (
            <TableRow key={r.id}>
              <TableCell className="font-mono text-xs">{r.file_name}</TableCell>
              <TableCell className="font-mono text-xs">{r.file_type}</TableCell>
              <TableCell>
                <Badge variant="outline">{STATUS_LABEL[r.status] ?? r.status}</Badge>
              </TableCell>
              <TableCell className="text-right tabular-nums">
                {r.security_score != null ? `${r.security_score}` : "—"}
              </TableCell>
              <TableCell className="text-right tabular-nums">{r.cvss != null ? r.cvss.toFixed(1) : "—"}</TableCell>
              <TableCell className="text-right tabular-nums">
                {r.summary
                  ? `${r.summary.high_count ?? 0} / ${r.summary.medium_count ?? 0} / ${r.summary.low_count ?? 0} / ${r.summary.info_count ?? 0}`
                  : "—"}
              </TableCell>
              <TableCell className="text-xs text-muted-foreground">
                {r.created_at ? new Date(r.created_at).toLocaleString() : ""}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {runs.some((r) => r.error) && (
        <div className="text-xs text-muted-foreground">
          失败详情：{runs.filter((r) => r.error).map((r) => `${r.file_name}(${r.error})`).join("；")}
        </div>
      )}
    </div>
  );
}