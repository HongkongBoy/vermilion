"use client";

/**
 * ctf-result-tab.tsx：CTF 场景专用「结果」tab。
 * 显示从任务活动/节点里抓到的 flag 候选；候选要人工点「确认」才算已验证（没有平台校验器时不假装验过）。
 */

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

type Json = Record<string, any>;
type Candidate = { value: string; verified: boolean; finding_id?: number; finding_name?: string; severity?: string; writeup?: string };

function getToken(): string {
  if (typeof window === "undefined") return "";
  return window.localStorage.getItem("vermilion_token") || "";
}

async function ctfCall<T = Json>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(`/api/ctf${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${getToken()}`,
      ...(init?.headers || {}),
    },
  });
  const text = await r.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { error: text };
  }
  if (!r.ok) throw new Error(data?.error || `请求失败 (${r.status})`);
  return data as T;
}

export function CtfResultTab({ taskId }: { taskId: string }) {
  const [candidates, setCandidates] = React.useState<Candidate[] | null>(null);
  const [err, setErr] = React.useState("");
  const [busy, setBusy] = React.useState("");

  const load = React.useCallback(() => {
    ctfCall<{ candidates?: Candidate[] }>(`/flags/${encodeURIComponent(taskId)}`)
      .then((r) => {
        setCandidates(r.candidates || []);
        setErr("");
      })
      .catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  }, [taskId]);

  React.useEffect(() => {
    load();
    const t = window.setInterval(load, 8000);
    return () => window.clearInterval(t);
  }, [load]);

  async function verify(value: string) {
    setBusy(value);
    try {
      await ctfCall(`/flags/${encodeURIComponent(taskId)}/verify`, {
        method: "POST",
        body: JSON.stringify({ value }),
      });
      load();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="flex flex-col gap-3">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Flag 结果</CardTitle>
          <CardDescription>候选 = 从任务输出里抓到的 flag 形态字符串（未验证）；人工确认后才算「已验证」。</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {err ? (
            <div className="border-destructive/40 bg-destructive/5 text-destructive flex items-center gap-3 rounded-md border p-3 text-sm">
              <span className="min-w-0 flex-1">{err}</span>
              <Button size="sm" variant="outline" onClick={load}>
                重试
              </Button>
            </div>
          ) : null}
          {!candidates ? (
            <div className="text-muted-foreground text-sm">加载中…</div>
          ) : candidates.length === 0 ? (
            <p className="text-muted-foreground text-sm">还没有发现 flag 候选。任务继续跑，找到后会出现在这里。</p>
          ) : (
            candidates.map((c) => (
              <div key={c.value} className="flex flex-col gap-2 rounded-md border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={c.verified ? "default" : "secondary"}>{c.verified ? "已验证" : "候选"}</Badge>
                  <code className="text-sm break-all font-semibold">{c.value}</code>
                  {!c.verified ? (
                    <Button size="sm" variant="outline" disabled={busy !== ""} onClick={() => void verify(c.value)}>
                      {busy === c.value ? "确认中…" : "确认为正确 flag"}
                    </Button>
                  ) : null}
                </div>
                {c.finding_id ? (
                  <div className="text-muted-foreground text-xs">
                    来源发现 #{c.finding_id} · {c.finding_name || ""} {c.severity ? `· ${c.severity}` : ""}
                  </div>
                ) : null}
                {c.writeup ? (
                  <details className="bg-muted/30 rounded border p-2 text-xs" open={!c.verified ? false : undefined}>
                    <summary className="cursor-pointer font-medium">复现 WP（writeup）</summary>
                    <pre className="mt-2 max-h-[480px] overflow-auto text-xs break-words whitespace-pre-wrap">{c.writeup}</pre>
                  </details>
                ) : null}
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
