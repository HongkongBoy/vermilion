"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  DownloadIcon,
  ExternalLinkIcon,
  FileTextIcon,
  PlusIcon,
  RefreshCwIcon,
  TrashIcon,
} from "lucide-react";
import { toast } from "sonner";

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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { ReportKind, ReportSummary, ReportTemplate, Task } from "@/lib/types";

import { ReportTemplateDialog } from "./_components/report-template-dialog";

function fmtTime(ts?: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString("zh-CN");
}

function kindLabel(kind: ReportKind) {
  return kind === "html" ? "HTML" : "Markdown";
}

function taskLabel(task: Task) {
  return task.name || task.description || `任务 #${task.id}`;
}

export default function ReportsPage() {
  const router = useRouter();
  const [tab, setTab] = React.useState("reports");

  const [reports, setReports] = React.useState<ReportSummary[]>([]);
  const [reportsTotal, setReportsTotal] = React.useState(0);
  const [reportsPage, setReportsPage] = React.useState(1);
  const [reportsPageSize, setReportsPageSize] = React.useState(20);
  const [reportsLoading, setReportsLoading] = React.useState(true);
  const [reportsError, setReportsError] = React.useState("");
  const [reportsReloadKey, setReportsReloadKey] = React.useState(0);

  const [templates, setTemplates] = React.useState<ReportTemplate[]>([]);
  const [templatesLoading, setTemplatesLoading] = React.useState(true);
  const [templatesError, setTemplatesError] = React.useState("");
  const [templatesReloadKey, setTemplatesReloadKey] = React.useState(0);

  const [newReportOpen, setNewReportOpen] = React.useState(false);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [tasksLoading, setTasksLoading] = React.useState(false);
  const [selectedTaskId, setSelectedTaskId] = React.useState("");
  const [selectedTemplateId, setSelectedTemplateId] = React.useState("");
  const [newTitle, setNewTitle] = React.useState("");
  const [creating, setCreating] = React.useState(false);

  const [templateDialogOpen, setTemplateDialogOpen] = React.useState(false);
  const [editingTemplate, setEditingTemplate] = React.useState<ReportTemplate | null>(null);

  const [deleteTarget, setDeleteTarget] = React.useState<ReportSummary | null>(null);
  const [deleteTemplateTarget, setDeleteTemplateTarget] = React.useState<ReportTemplate | null>(null);
  const [busy, setBusy] = React.useState("");

  React.useEffect(() => {
    let active = true;
    setReportsLoading(true);
    api
      .reportCenterReports(reportsPage, reportsPageSize)
      .then((result) => {
        if (!active) return;
        setReports(result.items);
        setReportsTotal(result.total);
        setReportsError("");
      })
      .catch((e) => {
        if (active) setReportsError((e as Error).message);
      })
      .finally(() => {
        if (active) setReportsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [reportsPage, reportsPageSize, reportsReloadKey]);

  React.useEffect(() => {
    let active = true;
    setTemplatesLoading(true);
    api
      .reportCenterTemplates()
      .then((result) => {
        if (!active) return;
        setTemplates(result.items);
        setTemplatesError("");
      })
      .catch((e) => {
        if (active) setTemplatesError((e as Error).message);
      })
      .finally(() => {
        if (active) setTemplatesLoading(false);
      });
    return () => {
      active = false;
    };
  }, [templatesReloadKey]);

  const loadTasks = React.useCallback(async () => {
    setTasksLoading(true);
    try {
      const result = await api.tasks();
      setTasks(result.tasks);
    } catch (e) {
      toast.error("任务列表加载失败：" + (e as Error).message);
    } finally {
      setTasksLoading(false);
    }
  }, []);

  const defaultTemplate = React.useMemo(
    () => templates.find((tpl) => tpl.builtin && tpl.kind === "markdown") || templates[0],
    [templates],
  );

  const openNewReport = () => {
    setNewTitle("");
    setSelectedTaskId("");
    setSelectedTemplateId(defaultTemplate?.id || "");
    setNewReportOpen(true);
    void loadTasks();
  };

  React.useEffect(() => {
    if (!newReportOpen) return;
    if (!selectedTemplateId && defaultTemplate) setSelectedTemplateId(defaultTemplate.id);
  }, [defaultTemplate, newReportOpen, selectedTemplateId]);

  const createReport = async () => {
    if (!selectedTaskId) {
      toast.error("请选择任务");
      return;
    }
    if (!selectedTemplateId) {
      toast.error("请选择报告模板");
      return;
    }
    setCreating(true);
    try {
      const report = await api.createReportCenterReport({
        task_id: selectedTaskId,
        template_id: selectedTemplateId,
        title: newTitle.trim() || undefined,
      });
      setNewReportOpen(false);
      setReportsPage(1);
      setReportsReloadKey((key) => key + 1);
      toast.success(`报告已生成（v${report.version}）`);
      router.push(`/function/reports/detail?id=${encodeURIComponent(report.id)}`);
    } catch (e) {
      toast.error("生成报告失败：" + (e as Error).message);
    } finally {
      setCreating(false);
    }
  };

  const downloadReport = async (report: ReportSummary, format: "source" | "zip") => {
    const key = `${report.id}:${format}`;
    setBusy(key);
    try {
      await api.downloadReportCenterReport(report.id, format);
    } catch (e) {
      toast.error("下载失败：" + (e as Error).message);
    } finally {
      setBusy("");
    }
  };

  const deleteReport = async () => {
    const target = deleteTarget;
    if (!target) return;
    setBusy(target.id);
    try {
      await api.deleteReportCenterReport(target.id);
      toast.success("报告已删除");
      setDeleteTarget(null);
      if (reports.length === 1 && reportsPage > 1) {
        setReportsPage(reportsPage - 1);
      } else {
        setReportsReloadKey((key) => key + 1);
      }
    } catch (e) {
      toast.error("删除报告失败：" + (e as Error).message);
    } finally {
      setBusy("");
    }
  };

  const deleteTemplate = async () => {
    const target = deleteTemplateTarget;
    if (!target) return;
    setBusy(target.id);
    try {
      await api.deleteReportCenterTemplate(target.id);
      toast.success("模板已删除");
      setDeleteTemplateTarget(null);
      setTemplatesReloadKey((key) => key + 1);
    } catch (e) {
      toast.error("删除模板失败：" + (e as Error).message);
    } finally {
      setBusy("");
    }
  };

  const openTemplateDialog = (template: ReportTemplate | null) => {
    setEditingTemplate(template);
    setTemplateDialogOpen(true);
  };

  const headerAction =
    tab === "reports" ? (
      <Button size="sm" onClick={openNewReport} disabled={templatesLoading || templates.length === 0}>
        <PlusIcon /> 新建报告
      </Button>
    ) : (
      <Button size="sm" onClick={() => openTemplateDialog(null)}>
        <PlusIcon /> 新建模板
      </Button>
    );

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold tracking-tight">
            <FileTextIcon className="size-6" /> 报告中心
          </h1>
          <p className="text-muted-foreground mt-1 max-w-3xl text-sm">
            从任务的正式漏洞记录生成模板化报告。创建时保存模板快照；在线编辑每次保存都会产生新版本，历史版本可查看或恢复。现有任务“报告”Tab 与
            Word 导出保持可用。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setReportsReloadKey((key) => key + 1);
              setTemplatesReloadKey((key) => key + 1);
            }}
          >
            <RefreshCwIcon /> 刷新
          </Button>
          {headerAction}
        </div>
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="reports">报告（{reportsTotal}）</TabsTrigger>
          <TabsTrigger value="templates">模板（{templates.length}）</TabsTrigger>
        </TabsList>

        <TabsContent value="reports" className="mt-4">
          <Card>
            <CardHeader className="flex-row items-center justify-between gap-3">
              <CardTitle className="text-sm">已保存报告</CardTitle>
              <span className="text-muted-foreground text-xs">共 {reportsTotal} 份</span>
            </CardHeader>
            <CardContent className="p-0">
              {reportsError ? (
                <div className="p-6 text-destructive text-sm">加载失败：{reportsError}</div>
              ) : reportsLoading && reports.length === 0 ? (
                <div className="text-muted-foreground flex items-center justify-center gap-2 py-16 text-sm">
                  <Spinner /> 加载中…
                </div>
              ) : reports.length === 0 ? (
                <div className="text-muted-foreground flex flex-col items-center justify-center gap-3 py-16 text-sm">
                  <FileTextIcon className="size-8 opacity-40" />
                  还没有报告。选择任务和模板生成第一份报告。
                  <Button size="sm" variant="outline" onClick={openNewReport} disabled={templates.length === 0}>
                    <PlusIcon /> 新建报告
                  </Button>
                </div>
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[960px] text-sm">
                      <thead>
                        <tr className="text-muted-foreground border-b text-left text-xs">
                          <th className="px-4 py-2.5 font-medium">报告</th>
                          <th className="w-40 px-3 py-2.5 font-medium">所属任务</th>
                          <th className="w-48 px-3 py-2.5 font-medium">模板</th>
                          <th className="w-20 px-3 py-2.5 font-medium">版本</th>
                          <th className="w-44 px-3 py-2.5 font-medium">更新时间</th>
                          <th className="w-64 px-4 py-2.5 text-right font-medium">操作</th>
                        </tr>
                      </thead>
                      <tbody>
                        {reports.map((report) => {
                          const sourceBusy = busy === `${report.id}:source`;
                          const zipBusy = busy === `${report.id}:zip`;
                          return (
                            <tr key={report.id} className="border-b last:border-b-0">
                              <td className="px-4 py-3 align-top">
                                <Link
                                  href={`/function/reports/detail?id=${encodeURIComponent(report.id)}`}
                                  className="font-medium text-primary hover:underline"
                                >
                                  {report.title}
                                </Link>
                                <div className="text-muted-foreground mt-1 flex items-center gap-1.5 text-xs">
                                  <Badge variant="outline" className="text-[10px] font-normal">
                                    {kindLabel(report.kind)}
                                  </Badge>
                                  <span>#{report.id}</span>
                                </div>
                              </td>
                              <td className="max-w-40 truncate px-3 py-3 align-top text-xs" title={report.task_name}>
                                {report.task_id ? (
                                  <Link
                                    href={`/function/tasks/detail?id=${encodeURIComponent(report.task_id)}`}
                                    className="text-primary hover:underline"
                                  >
                                    {report.task_name || `任务 #${report.task_id}`}
                                  </Link>
                                ) : (
                                  report.task_name || "—"
                                )}
                              </td>
                              <td className="max-w-48 px-3 py-3 align-top text-xs">
                                <div className="truncate" title={report.template_name}>
                                  {report.template_name || "—"}
                                </div>
                              </td>
                              <td className="px-3 py-3 align-top text-xs tabular-nums">v{report.version}</td>
                              <td className="px-3 py-3 align-top text-xs tabular-nums">{fmtTime(report.updated_at)}</td>
                              <td className="px-4 py-3 align-top text-right">
                                <div className="flex flex-wrap items-center justify-end gap-1.5">
                                  <Button asChild size="sm" variant="outline">
                                    <Link href={`/function/reports/detail?id=${encodeURIComponent(report.id)}`}>
                                      <ExternalLinkIcon /> 编辑 / 预览
                                    </Link>
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    disabled={Boolean(busy)}
                                    onClick={() => void downloadReport(report, "source")}
                                    title="下载已保存的当前版本源文件"
                                  >
                                    {sourceBusy ? <Spinner data-icon="inline-start" /> : <DownloadIcon />}
                                    源文件
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    disabled={Boolean(busy)}
                                    onClick={() => void downloadReport(report, "zip")}
                                    title="下载 ZIP 报告包（报告 + 元数据 + 证据 JSON）"
                                  >
                                    {zipBusy ? <Spinner data-icon="inline-start" /> : <DownloadIcon />}
                                    ZIP
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="text-destructive hover:text-destructive"
                                    disabled={Boolean(busy)}
                                    onClick={() => setDeleteTarget(report)}
                                    title="删除报告"
                                  >
                                    <TrashIcon />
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
                    page={reportsPage}
                    pageSize={reportsPageSize}
                    total={reportsTotal}
                    onPageChange={setReportsPage}
                    onPageSizeChange={(size) => {
                      setReportsPageSize(size);
                      setReportsPage(1);
                    }}
                  />
                </>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="templates" className="mt-4">
          <Card>
            <CardHeader className="flex-row items-center justify-between gap-3">
              <CardTitle className="text-sm">报告模板</CardTitle>
              <span className="text-muted-foreground text-xs">共 {templates.length} 个</span>
            </CardHeader>
            <CardContent className="p-0">
              {templatesError ? (
                <div className="p-6 text-destructive text-sm">加载失败：{templatesError}</div>
              ) : templatesLoading && templates.length === 0 ? (
                <div className="text-muted-foreground flex items-center justify-center gap-2 py-16 text-sm">
                  <Spinner /> 加载中…
                </div>
              ) : templates.length === 0 ? (
                <div className="text-muted-foreground flex flex-col items-center justify-center gap-3 py-16 text-sm">
                  <FileTextIcon className="size-8 opacity-40" />
                  还没有模板。
                  <Button size="sm" variant="outline" onClick={() => openTemplateDialog(null)}>
                    <PlusIcon /> 新建模板
                  </Button>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[900px] text-sm">
                    <thead>
                      <tr className="text-muted-foreground border-b text-left text-xs">
                        <th className="px-4 py-2.5 font-medium">模板</th>
                        <th className="w-24 px-3 py-2.5 font-medium">类型</th>
                        <th className="w-20 px-3 py-2.5 font-medium">来源</th>
                        <th className="w-64 px-3 py-2.5 font-medium">必填章节</th>
                        <th className="w-44 px-3 py-2.5 font-medium">更新时间</th>
                        <th className="w-44 px-4 py-2.5 text-right font-medium">操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {templates.map((template) => (
                        <tr key={template.id} className="border-b last:border-b-0">
                          <td className="px-4 py-3 align-top">
                            <div className="font-medium">{template.name}</div>
                            <div className="text-muted-foreground mt-0.5 max-w-xl text-xs">{template.description || "—"}</div>
                          </td>
                          <td className="px-3 py-3 align-top">
                            <Badge variant="outline" className="text-[10px] font-normal">
                              {kindLabel(template.kind)}
                            </Badge>
                          </td>
                          <td className="px-3 py-3 align-top text-xs">
                            {template.builtin ? "内置" : "自定义"}
                          </td>
                          <td className="px-3 py-3 align-top">
                            <div className="flex flex-wrap gap-1">
                              {(template.required_sections || []).map((section) => (
                                <Badge key={section} variant="secondary" className="text-[10px] font-normal">
                                  {section}
                                </Badge>
                              ))}
                            </div>
                          </td>
                          <td className="px-3 py-3 align-top text-xs tabular-nums">{fmtTime(template.updated_at)}</td>
                          <td className="px-4 py-3 align-top text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              <Button size="sm" variant="outline" onClick={() => openTemplateDialog(template)}>
                                编辑
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                className="text-destructive hover:text-destructive"
                                disabled={template.builtin}
                                title={template.builtin ? "内置模板不能删除" : "删除模板"}
                                onClick={() => setDeleteTemplateTarget(template)}
                              >
                                <TrashIcon />
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Dialog open={newReportOpen} onOpenChange={(next) => !creating && setNewReportOpen(next)}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>新建报告</DialogTitle>
            <DialogDescription>
              选择任务和模板后，将根据该任务当前正式漏洞（含 POC、CVSS、复核结论）生成 v1 报告。误报、忽略、重复和蜜罐已抑制的发现不会纳入报告。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4">
            <div className="flex flex-col gap-1.5">
              <Label>任务</Label>
              <Select value={selectedTaskId} onValueChange={setSelectedTaskId} disabled={tasksLoading}>
                <SelectTrigger className="w-full">
                  <SelectValue placeholder={tasksLoading ? "加载任务中…" : "选择任务"} />
                </SelectTrigger>
                <SelectContent>
                  {tasks.map((task) => (
                    <SelectItem key={task.id} value={task.id}>
                      {taskLabel(task)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {!tasksLoading && tasks.length === 0 && (
                <p className="text-muted-foreground text-xs">还没有可选任务，请先创建任务。</p>
              )}
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>报告模板</Label>
              <Select value={selectedTemplateId} onValueChange={setSelectedTemplateId} disabled={templatesLoading}>
                <SelectTrigger className="w-full">
                  <SelectValue placeholder={templatesLoading ? "加载模板中…" : "选择模板"} />
                </SelectTrigger>
                <SelectContent>
                  {templates.map((template) => (
                    <SelectItem key={template.id} value={template.id}>
                      {template.name} · {kindLabel(template.kind)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {templates.length === 0 && (
                <p className="text-destructive text-xs">暂无模板，请先在“模板”页创建或恢复内置模板。</p>
              )}
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="new-report-title">报告标题（可选）</Label>
              <Input
                id="new-report-title"
                value={newTitle}
                onChange={(event) => setNewTitle(event.target.value)}
                placeholder="留空则自动生成：任务名称 · 安全测试报告"
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setNewReportOpen(false)} disabled={creating}>
              取消
            </Button>
            <Button
              onClick={() => void createReport()}
              disabled={creating || !selectedTaskId || !selectedTemplateId}
            >
              {creating && <Spinner data-icon="inline-start" />}
              生成报告
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ReportTemplateDialog
        open={templateDialogOpen}
        onOpenChange={setTemplateDialogOpen}
        template={editingTemplate}
        onSaved={() => setTemplatesReloadKey((key) => key + 1)}
      />

      <AlertDialog open={Boolean(deleteTarget)} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除报告？</AlertDialogTitle>
            <AlertDialogDescription>
              将永久删除“{deleteTarget?.title}”及其所有版本历史，模板本身不受影响。此操作不可恢复。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={Boolean(busy)}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={Boolean(busy)}
              onClick={(event) => {
                event.preventDefault();
                void deleteReport();
              }}
            >
              {busy ? "删除中…" : "删除报告"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={Boolean(deleteTemplateTarget)}
        onOpenChange={(open) => !open && setDeleteTemplateTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除模板？</AlertDialogTitle>
            <AlertDialogDescription>
              将删除自定义模板“{deleteTemplateTarget?.name}”。已生成报告保存了模板快照，不受影响；之后新建报告不能再选择该模板。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={Boolean(busy)}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={Boolean(busy)}
              onClick={(event) => {
                event.preventDefault();
                void deleteTemplate();
              }}
            >
              {busy ? "删除中…" : "删除模板"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
