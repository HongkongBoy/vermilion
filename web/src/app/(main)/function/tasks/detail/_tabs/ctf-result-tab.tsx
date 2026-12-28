"use client";

/**
 * ctf-result-tab.tsx：CTF 场景专用「结果」tab —— 和「报告」页一样的报告样式：
 * Markdown 渲染 + 「下载 Word」 + 「复制」。数据来自 /api/ctf/flags/{taskId}/report。
 */

import * as React from "react";

import { CheckIcon, CopyIcon, FileDownIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { getToken } from "@/lib/api/http";
import { copyText } from "@/lib/utils";

async function ctfFetch(path: string, init?: RequestInit): Promise<Response> {
  const token = getToken();
  return fetch(`/api/ctf${path}`, {
    ...init,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(init?.headers || {}) },
  });
}

export function CtfResultTab({ taskId }: { taskId: string }) {
  const [markdown, setMarkdown] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [downloading, setDownloading] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    ctfFetch(`/flags/${encodeURIComponent(taskId)}/report`)
      .then((r) => {
        if (!r.ok) throw new Error(`report: ${r.status}`);
        return r.json() as Promise<{ markdown?: string }>;
      })
      .then((d) => {
        if (active) setMarkdown(d.markdown || "");
      })
      .catch(() => {
        if (active) setMarkdown("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  async function copy() {
    if (!markdown) return;
    const ok = await copyText(markdown);
    if (ok) {
      setCopied(true);
      toast.success("已复制 Markdown");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("复制失败，请手动选择文本复制");
    }
  }

  async function downloadDocx() {
    setDownloading(true);
    try {
      const r = await ctfFetch(`/flags/${encodeURIComponent(taskId)}/docx`);
      if (!r.ok) throw new Error(`docx: ${r.status}`);
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `CTF解题报告-${taskId}.docx`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success("Word 已开始下载");
    } catch {
      toast.error("Word 下载失败，请确认已安装 python 与 python-docx");
    } finally {
      setDownloading(false);
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="text-muted-foreground flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        加载中…
      </div>
    );
  } else if (markdown) {
    content = (
      <div className="bg-muted/20 max-h-[60vh] overflow-auto rounded-md border p-4">
        <Markdown text={markdown} />
      </div>
    );
  } else {
    content = (
      <div className="text-muted-foreground flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        暂无结果
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> CTF 解题结果（Markdown）
        </CardTitle>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" onClick={downloadDocx} disabled={downloading || !markdown}>
            <FileDownIcon /> {downloading ? "生成中…" : "下载 Word"}
          </Button>
          {markdown && (
            <Button size="sm" variant="outline" onClick={copy}>
              {copied ? <CheckIcon /> : <CopyIcon />} 复制
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
