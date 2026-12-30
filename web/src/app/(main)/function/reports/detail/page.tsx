"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArrowLeftIcon,
  DownloadIcon,
  FileTextIcon,
  HistoryIcon,
  RotateCcwIcon,
  SaveIcon,
  TrashIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ReportDetail, ReportVersion } from "@/lib/types";

function fmtTime(ts?: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString("zh-CN");
}

function kindLabel(kind: string) {
  return kind === "html" ? "HTML" : "Markdown";
}

function ReportDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [report, setReport] = React.useState<ReportDetail | null>(null);
  const [title, setTitle] = React.useState("");
  const [content, setContent] = React.useState("");
  const [loaded, setLoaded] = React.useState(false);
  const [loadError, setLoadError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [downloading, setDownloading] = React.useState<"source" | "zip" | "">("");
  const [busyVersion, setBusyVersion] = React.useState<number | null>(null);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);

  const applyReport = React.useCallback((next: ReportDetail) => {
    setReport(next);
    setTitle(next.title);
    setContent(next.content);
  }, []);

  React.useEffect(() => {
    let active = true;
    if (!id) {
      setReport(null);
      setLoaded(true);
      return;
    }
    setLoaded(false);
    setLoadError("");
    api
      .reportCenterReport(id)
      .then((next) => {
        if (!active) return;
        applyReport(next);
      })
      .catch((e) => {
        if (!active) return;
        setReport(null);
        setLoadError((e as Error).message);
      })
      .finally(() => {
        if (active) setLoaded(true);
      });
    return () => {
      active = false;
    };
  }, [applyReport, id]);

  if (!report) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">
          {!loaded ? "加载中…" : loadError ? `加载失败：${loadError}` : id ? `未找到报告 ${id}` : "缺少报告 ID"}
        </p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/reports">
              <ArrowLeftIcon /> 返回报告中心
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const dirty = title !== report.title || content !== report.content;
  const missingSections = report.template_required_sections.filter((section) => !content.includes(section));

  const save = async () => {
    if (!title.trim()) {
      toast.error("报告标题不能为空");
      return;
    }
    if (missingSections.length > 0) {
      toast.error("缺少必填章节：" + missingSections.join("、"));
      return;
    }
    setSaving(true);
    try {
      const updated = await api.updateReportCenterReport(report.id, {
        title: title.trim(),
        content,
        note: "在线编辑保存",
      });
      applyReport(updated);
      toast.success(`已保存为 v${updated.version}`);
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const download = async (format: "source" | "zip") => {
    setDownloading(format);
    try {
      await api.downloadReportCenterReport(report.id, format);
    } catch (e) {
      toast.error("下载失败：" + (e as Error).message);
    } finally {
      setDownloading("");
    }
  };

  const restoreVersion = async (version: number) => {
    setBusyVersion(version);
    try {
      const updated = await api.restoreReportCenterVersion(report.id, version, `从 v${version} 恢复`);
      applyReport(updated);
      toast.success(`已恢复 v${version}，并保存为 v${updated.version}`);
    } catch (e) {
      toast.error("恢复版本失败：" + (e as Error).message);
    } finally {
      setBusyVersion(null);
    }
  };

  const loadVersion = (version: ReportVersion) => {
    setTitle(version.title);
    setContent(version.content);
    toast.info(`已把 v${version.version} 载入编辑器；保存后才会生成新版本`);
  };

  const deleteReport = async () => {
    setDeleting(true);
    try {
      await api.deleteReportCenterReport(report.id);
      toast.success("报告已删除");
      setDeleteOpen(false);
      router.push("/function/reports");
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button asChild variant="ghost" size="icon" className="size-8">
          <Link href="/function/reports" aria-label="返回报告中心">
            <ArrowLeftIcon />
          </Link>
        </Button>
        <FileTextIcon className="text-muted-foreground size-5" />
        <h1 className="max-w-[38rem] truncate text-lg font-semibold" title={report.title}>
          {report.title}
        </h1>
        <Badge variant="outline">{kindLabel(report.kind)}</Badge>
        <Badge variant="secondary">v{report.version}</Badge>
        {dirty && <Badge variant="outline">有未保存修改</Badge>}
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() => void download("source")}
            disabled={Boolean(downloading) || saving}
            title="下载已保存的当前版本源文件"
          >
            {downloading === "source" ? <Spinner data-icon="inline-start" /> : <DownloadIcon />}
            下载源文件
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void download("zip")}
            disabled={Boolean(downloading) || saving}
            title="下载 ZIP 报告包（报告 + 元数据 + 证据 JSON）"
          >
            {downloading === "zip" ? <Spinner data-icon="inline-start" /> : <DownloadIcon />}
            下载 ZIP
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="text-destructive hover:text-destructive"
            onClick={() => setDeleteOpen(true)}
            disabled={saving || Boolean(downloading)}
          >
            <TrashIcon /> 删除
          </Button>
          <Button size="sm" onClick={() => void save()} disabled={!dirty || saving}>
            {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon />}
            {saving ? "保存中…" : "保存新版本"}
          </Button>
        </div>
      </div>

      <div className="text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
        <span>报告 #{report.id}</span>
        <span>任务：{report.task_name || "—"}</span>
        <span>模板：{report.template_name || "—"}</span>
        <span>最近保存：{fmtTime(report.updated_at)}</span>
      </div>

      {missingSections.length > 0 && (
        <Alert variant="destructive">
          <TriangleAlertIcon />
          <AlertDescription>
            当前草稿缺少必填章节：{missingSections.join("、")}。补全后才能保存。
          </AlertDescription>
        </Alert>
      )}
      {dirty && (
        <Alert>
          <AlertDescription>
            预览显示的是当前草稿；“下载源文件 / ZIP”始终下载已保存的版本，保存后才会包含你的最新修改。
          </AlertDescription>
        </Alert>
      )}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle className="text-sm">编辑</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="report-detail-title">报告标题</Label>
              <Input id="report-detail-title" value={title} onChange={(event) => setTitle(event.target.value)} />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="report-detail-content">正文（{report.kind === "html" ? "HTML" : "Markdown"}）</Label>
              <Textarea
                id="report-detail-content"
                value={content}
                onChange={(event) => setContent(event.target.value)}
                spellCheck={false}
                className="min-h-[62vh] max-h-[82vh] font-mono text-xs leading-relaxed"
              />
              <p className="text-muted-foreground text-xs">
                每次保存都会增加版本号；历史版本不会被改写。必填章节：{report.template_required_sections.join("、") || "无"}。
              </p>
            </div>
          </CardContent>
        </Card>

        <Card className="min-w-0">
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle className="text-sm">实时预览</CardTitle>
            <Badge variant="outline">{kindLabel(report.kind)}</Badge>
          </CardHeader>
          <CardContent>
            {report.kind === "html" ? (
              <iframe
                title="HTML 报告预览"
                sandbox=""
                srcDoc={content}
                className="h-[70vh] w-full rounded-md border bg-white"
              />
            ) : (
              <div className="max-h-[70vh] overflow-auto rounded-md border bg-muted/10 p-4">
                <Markdown text={content} />
              </div>
            )}
            {report.kind === "html" && (
              <p className="text-muted-foreground mt-2 text-xs">
                HTML 预览运行在禁用脚本、表单和同源访问的 iframe 沙箱中。
              </p>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <Card>
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <HistoryIcon className="size-4" /> 版本历史
            </CardTitle>
            <span className="text-muted-foreground text-xs">{report.versions.length} 个版本</span>
          </CardHeader>
          <CardContent className="p-0">
            <div className="divide-y">
              {report.versions.map((version) => {
                const isCurrent = version.version === report.version;
                const restoring = busyVersion === version.version;
                return (
                  <div key={version.id} className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-start sm:justify-between">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant={isCurrent ? "secondary" : "outline"}>v{version.version}</Badge>
                        {isCurrent && <span className="text-xs text-muted-foreground">当前版本</span>}
                        <span className="truncate text-sm font-medium">{version.title}</span>
                      </div>
                      <div className="text-muted-foreground mt-1 text-xs">
                        {fmtTime(version.created_at)} · {version.editor || "—"} · {version.note || "—"}
                      </div>
                    </div>
                    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                      <Button size="sm" variant="ghost" onClick={() => loadVersion(version)}>
                        载入编辑
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={restoring || isCurrent}
                        onClick={() => void restoreVersion(version.version)}
                        title={isCurrent ? "已经是当前版本" : "复制该版本内容并保存为新版本"}
                      >
                        {restoring ? <Spinner data-icon="inline-start" /> : <RotateCcwIcon />}
                        恢复
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-sm">模板快照</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            <div>
              <div className="text-muted-foreground text-xs">模板</div>
              <div className="mt-0.5 font-medium">{report.template_name || "（模板已删除或未知）"}</div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">类型</div>
              <div className="mt-0.5">{kindLabel(report.kind)}</div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">必填章节</div>
              <div className="mt-1 flex flex-wrap gap-1">
                {report.template_required_sections.length > 0 ? (
                  report.template_required_sections.map((section) => (
                    <Badge key={section} variant="outline" className="text-[10px] font-normal">
                      {section}
                    </Badge>
                  ))
                ) : (
                  <span className="text-muted-foreground text-xs">无</span>
                )}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">创建时间</div>
              <div className="mt-0.5 text-xs tabular-nums">{fmtTime(report.created_at)}</div>
            </div>
            <p className="text-muted-foreground text-xs leading-relaxed">
              报告创建时已经保存模板正文与必填章节的快照；修改模板不会影响这份报告。需要新版式时，请用新模板重新生成报告。
            </p>
          </CardContent>
        </Card>
      </div>

      <AlertDialog open={deleteOpen} onOpenChange={(open) => !deleting && setDeleteOpen(open)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除报告？</AlertDialogTitle>
            <AlertDialogDescription>
              将永久删除“{report.title}”及其所有版本历史，模板本身不受影响。此操作不可恢复。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(event) => {
                event.preventDefault();
                void deleteReport();
              }}
            >
              {deleting ? "删除中…" : "删除报告"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default function ReportDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <ReportDetailInner />
    </React.Suspense>
  );
}
