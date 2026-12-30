"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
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
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ReportKind, ReportTemplate, ReportTemplateInput } from "@/lib/types";

const DEFAULT_REQUIRED = "概述,测试范围,漏洞详情,修复建议";

const DEFAULT_MARKDOWN_BODY = `# {{title}}

> 任务 #{{task_id}} · {{task_name}} · {{generated_at}}

## 概述

{{overview}}

## 测试范围

{{scope}}

## 漏洞详情

{{findings}}

## 修复建议

{{remediation}}
`;

const DEFAULT_HTML_BODY = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>{{title}}</title>
</head>
<body>
  <h1>{{title}}</h1>
  <p>任务 #{{task_id}} · {{task_name}} · {{generated_at}}</p>
  <h2>概述</h2>
  {{overview}}
  <h2>测试范围</h2>
  {{scope}}
  <h2>漏洞详情</h2>
  {{findings}}
  <h2>修复建议</h2>
  {{remediation}}
</body>
</html>
`;

const PLACEHOLDERS = [
  "title",
  "task_id",
  "task_name",
  "generated_at",
  "template_name",
  "overview",
  "scope",
  "summary",
  "findings",
  "remediation",
  "appendix",
];

function bodyForKind(kind: ReportKind) {
  return kind === "html" ? DEFAULT_HTML_BODY : DEFAULT_MARKDOWN_BODY;
}

export function ReportTemplateDialog({
  open,
  onOpenChange,
  template,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  template: ReportTemplate | null;
  onSaved: () => void;
}) {
  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState<ReportKind>("markdown");
  const [description, setDescription] = React.useState("");
  const [required, setRequired] = React.useState(DEFAULT_REQUIRED);
  const [body, setBody] = React.useState(DEFAULT_MARKDOWN_BODY);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    if (template) {
      setName(template.name);
      setKind(template.kind);
      setDescription(template.description || "");
      setRequired((template.required_sections || []).join(","));
      setBody(template.body || "");
    } else {
      setName("");
      setKind("markdown");
      setDescription("");
      setRequired(DEFAULT_REQUIRED);
      setBody(DEFAULT_MARKDOWN_BODY);
    }
  }, [open, template]);

  const changeKind = (next: ReportKind) => {
    if (template) return;
    setBody((current) => {
      const blank = !current.trim();
      const oldDefault = bodyForKind(kind);
      return blank || current === oldDefault ? bodyForKind(next) : current;
    });
    setKind(next);
  };

  const save = async () => {
    const trimmedName = name.trim();
    if (!trimmedName) {
      toast.error("请填写模板名称");
      return;
    }
    if (!body.trim()) {
      toast.error("模板正文不能为空");
      return;
    }
    const requiredSections = required
      .split(/[,，\n]/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (requiredSections.length === 0) {
      toast.error("至少填写一个必填章节");
      return;
    }
    const input: ReportTemplateInput = {
      name: trimmedName,
      kind,
      description: description.trim(),
      body,
      required_sections: requiredSections,
    };
    setSaving(true);
    try {
      if (template) {
        await api.updateReportCenterTemplate(template.id, input);
        toast.success("模板已保存");
      } else {
        await api.createReportCenterTemplate(input);
        toast.success("模板已创建");
      }
      onOpenChange(false);
      onSaved();
    } catch (e) {
      toast.error("保存模板失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(next) => !saving && onOpenChange(next)}>
      <DialogContent className="max-h-[92vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{template ? `编辑模板：${template.name}` : "新建报告模板"}</DialogTitle>
          <DialogDescription>
            模板正文使用 {"{{占位符}}"} 注入任务报告片段；必填章节必须同时出现在模板正文中，否则模板无法保存。内置模板的名称和类型不可修改，正文可以编辑。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-4">
          <div className="grid gap-4 sm:grid-cols-[1fr_12rem]">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="report-template-name">模板名称</Label>
              <Input
                id="report-template-name"
                value={name}
                disabled={Boolean(template?.builtin)}
                onChange={(event) => setName(event.target.value)}
                placeholder="例如：客户正式交付版"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>类型</Label>
              <Select
                value={kind}
                onValueChange={(value) => changeKind(value as ReportKind)}
                disabled={Boolean(template?.builtin)}
              >
                <SelectTrigger id="report-template-kind" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="markdown">Markdown</SelectItem>
                  <SelectItem value="html">HTML</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="report-template-description">模板说明</Label>
            <Input
              id="report-template-description"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              placeholder="这个模板适合什么交付场景"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="report-template-required">必填章节</Label>
            <Input
              id="report-template-required"
              value={required}
              onChange={(event) => setRequired(event.target.value)}
              placeholder="概述,测试范围,漏洞详情,修复建议"
            />
            <p className="text-muted-foreground text-xs">
              用英文逗号、中文逗号或换行分隔。保存报告时会校验这些章节仍然存在。
            </p>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="report-template-body">模板正文</Label>
            <Textarea
              id="report-template-body"
              value={body}
              onChange={(event) => setBody(event.target.value)}
              className="min-h-[42vh] font-mono text-xs"
              placeholder="在此粘贴 Markdown 或 HTML 模板..."
              spellCheck={false}
            />
            <div className="text-muted-foreground flex flex-wrap items-center gap-1.5 text-xs">
              <span>可用占位符：</span>
              {PLACEHOLDERS.map((key) => (
                <code key={key} className="rounded bg-muted px-1.5 py-0.5 text-[11px]">{`{{${key}}}`}</code>
              ))}
            </div>
            <p className="text-muted-foreground text-xs">
              模板必须包含 {"{{title}}"} 和至少一个内容占位符（overview / scope / summary / findings /
              remediation / appendix）。HTML 模板禁止 script、iframe、object、embed、javascript: 和内联事件。
            </p>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
            取消
          </Button>
          <Button onClick={() => void save()} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            保存模板
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
