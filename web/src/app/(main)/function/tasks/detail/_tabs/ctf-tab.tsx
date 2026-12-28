"use client";

/**
 * ctf-tab.tsx：CTF 场景任务的 Heimdall 数据 tab。
 * - CtfSessionTab：Heimdall /api/sessions/{code} 的调用列表 + /api/sessions/{code}/{callId} 的完整 messages
 * - CtfGraphTab：Heimdall Observer 发布的探索图（DAG）+ 节点证据
 * 两者通过 /api/ctf/bridge/{taskId} 找到对应的 Heimdall project / code。
 */

import * as React from "react";
import { Loader2Icon, RefreshCwIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ExplorationGraph } from "@/components/exploration-graph";
import type { Edge, TaskNode } from "@/lib/types";

type Json = Record<string, any>;
type Link = { project: string; code: string; url?: string };

function getToken(): string {
  if (typeof window === "undefined") return "";
  return window.localStorage.getItem("vermilion_token") || "";
}

async function ctffetch<T = Json>(path: string): Promise<T> {
  const r = await fetch(`/api/ctf${path}`, {
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` },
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

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const STATUS_LABEL: Record<string, string> = {
  idle: "未开始",
  queued: "排队中",
  starting: "启动中",
  running: "运行中",
  stopping: "停止中",
  stopped: "已停止",
  done: "已完成",
  timeout: "超时",
  failed: "失败",
};

function fmtSecs(sec: any): string {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  const m = Math.floor(s / 60);
  return `${m}:${String(s % 60).padStart(2, "0")}`;
}

function num(v: any): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

function useCtfLink(taskId: string) {
  const [link, setLink] = React.useState<Link | null>(null);
  const [err, setErr] = React.useState("");
  const [tick, setTick] = React.useState(0);
  React.useEffect(() => {
    let stop = false;
    setErr("");
    ctffetch<{ link?: Link }>(`/bridge/${encodeURIComponent(taskId)}`)
      .then((r) => {
        if (!stop) setLink(r.link || null);
      })
      .catch((e) => {
        if (!stop) setErr(errMsg(e));
      });
    return () => {
      stop = true;
    };
  }, [taskId, tick]);
  return { link, err, reload: () => setTick((x) => x + 1) };
}

function NoLink({ err, retry }: { err: string; retry: () => void }) {
  return (
    <div className="border-destructive/40 bg-destructive/5 text-destructive flex flex-wrap items-center gap-3 rounded-md border p-3 text-sm">
      <span className="min-w-0 flex-1">{err}</span>
      <Button size="sm" variant="outline" onClick={retry}>
        重试
      </Button>
    </div>
  );
}

export function CtfSessionTab({ taskId }: { taskId: string }) {
  const { link, err: linkErr, reload: reloadLink } = useCtfLink(taskId);
  const [calls, setCalls] = React.useState<Json[] | null>(null);
  const [err, setErr] = React.useState("");
  const [callId, setCallId] = React.useState("");
  const [detail, setDetail] = React.useState<Json | null>(null);
  const [loadingDetail, setLoadingDetail] = React.useState(false);
  const [progress, setProgress] = React.useState<Json | null>(null);

  React.useEffect(() => {
    if (!link) return;
    const load = () => {
      ctffetch<Json>(`/progress/${encodeURIComponent(link.code)}?project=${encodeURIComponent(link.project)}`)
        .then(setProgress)
        .catch(() => {});
    };
    load();
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [link]);

  const loadCalls = React.useCallback(() => {
    if (!link) return;
    setErr("");
    ctffetch<Json>(`/sessions/${encodeURIComponent(link.code)}?project=${encodeURIComponent(link.project)}`)
      .then((r) => {
        const items: Json[] = r.items || [];
        setCalls(items);
        setCallId((prev) => prev || (items.length ? String(items[0].id) : ""));
      })
      .catch((e) => setErr(errMsg(e)));
  }, [link]);

  React.useEffect(() => {
    loadCalls();
    const t = window.setInterval(loadCalls, 15000);
    return () => window.clearInterval(t);
  }, [loadCalls]);

  React.useEffect(() => {
    if (!link || !callId) return;
    setLoadingDetail(true);
    ctffetch<Json>(`/sessions/${encodeURIComponent(link.code)}/${encodeURIComponent(callId)}?project=${encodeURIComponent(link.project)}`)
      .then(setDetail)
      .catch((e) => setErr(errMsg(e)))
      .finally(() => setLoadingDetail(false));
  }, [link, callId]);

  if (linkErr) return <NoLink err={linkErr} retry={reloadLink} />;
  if (!link) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载 CTF 任务…
      </div>
    );
  }
  if (err) return <NoLink err={err} retry={loadCalls} />;
  if (!calls) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载会话…
      </div>
    );
  }

  const msgs: Json[] = detail?.messages || [];
  const cur = calls.find((c) => String(c.id) === callId);
  const textOf = (pt: Json) => String(pt?.text ?? pt?.content ?? JSON.stringify(pt));

  return (
    <div className="flex flex-col gap-3 md:flex-row">
      <Card className="md:w-80 md:shrink-0">
        <CardHeader>
          <CardTitle className="text-base">CTF 会话 · {calls.length} 次 LLM 调用</CardTitle>
          <CardDescription>每次模型调用（点开看完整 messages）</CardDescription>
          {progress ? (
            <div className="text-xs">
              解题状态：<b>{STATUS_LABEL[String(progress.status || "idle")] || String(progress.status || "")}</b>
              {" · "}turns {num(progress.turns)} · token {num(progress.tokens?.total_tokens)} · 已用{" "}
              {progress.elapsed_sec != null ? fmtSecs(progress.elapsed_sec) : "—"}
            </div>
          ) : null}
        </CardHeader>
        <CardContent className="max-h-[640px] overflow-auto">
          {calls.length === 0 ? (
            <p className="text-muted-foreground text-sm">还没有调用记录。</p>
          ) : (
            <div className="flex flex-col gap-1">
              {calls.map((c) => {
                const u = c.usage || {};
                const active = String(c.id) === callId;
                return (
                  <button
                    key={String(c.id)}
                    type="button"
                    onClick={() => setCallId(String(c.id))}
                    className={"rounded border px-2 py-1 text-left text-xs " + (active ? "bg-muted font-medium" : "hover:bg-muted/50")}
                  >
                    <div>
                      {String(c.role || "solver")} · {String(c.model || "—")}
                    </div>
                    <div className="text-muted-foreground">
                      {c.ts ? new Date(Number(c.ts) * 1000).toLocaleString() : ""} · {c.n_messages ?? 0} msg ·{" "}
                      {Number(u.input_tokens || 0) + Number(u.output_tokens || 0)} tok
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <Card className="min-w-0 flex-1">
        <CardHeader>
          <CardTitle className="text-base">{cur ? String(cur.role || "solver") + " · " + String(cur.model || "") : "选择一次调用"}</CardTitle>
          <CardDescription>
            {cur
              ? `${cur.id} · ${cur.n_messages ?? 0} messages · in ${cur.usage?.input_tokens ?? 0} / out ${cur.usage?.output_tokens ?? 0} · inject: ${(cur.inject || []).join(", ") || "—"} · status ${cur.status ?? ""}`
              : ""}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex max-h-[680px] flex-col gap-2 overflow-auto">
          {loadingDetail && !detail ? <div className="text-muted-foreground text-sm">加载中…</div> : null}
          {detail && msgs.length === 0 ? <p className="text-muted-foreground text-sm">这次调用没有 messages。</p> : null}
          {msgs.map((m, i) => {
            const role = String(m.role || "");
            const parts: Json[] = Array.isArray(m.parts) ? m.parts : [];
            if (role === "system") {
              return (
                <details key={i} className="bg-muted/30 rounded border p-2 text-xs">
                  <summary className="text-muted-foreground cursor-pointer">system · {parts.length} 段</summary>
                  {parts.map((pt, j) => (
                    <pre key={j} className="mt-1 max-h-80 overflow-auto text-xs break-all whitespace-pre-wrap">
                      {textOf(pt)}
                    </pre>
                  ))}
                </details>
              );
            }
            return (
              <div key={i} className={"rounded border p-2 " + (role === "assistant" ? "bg-card" : "bg-muted/40")}>
                <div className="text-muted-foreground mb-1 text-[11px] font-semibold uppercase">{role}</div>
                {parts.map((pt, j) => (
                  <div key={j}>
                    {pt.kind === "map" || pt.kind === "brief" ? <Badge variant="secondary">{pt.kind}</Badge> : null}
                    <pre className="max-h-96 overflow-auto text-xs break-all whitespace-pre-wrap">{textOf(pt)}</pre>
                  </div>
                ))}
              </div>
            );
          })}
        </CardContent>
      </Card>
    </div>
  );
}

export function CtfGraphTab({ taskId }: { taskId: string }) {
  const { link, err: linkErr, reload: reloadLink } = useCtfLink(taskId);
  const [graph, setGraph] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");

  const load = React.useCallback(() => {
    if (!link) return;
    setErr("");
    ctffetch<Json>(`/graph/${encodeURIComponent(link.code)}?project=${encodeURIComponent(link.project)}`)
      .then(setGraph)
      .catch((e) => setErr(errMsg(e)));
  }, [link]);

  React.useEffect(() => {
    load();
    const t = window.setInterval(load, 10000);
    return () => window.clearInterval(t);
  }, [load]);

  if (linkErr) return <NoLink err={linkErr} retry={reloadLink} />;
  if (!link) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载 CTF 任务…
      </div>
    );
  }
  if (err) return <NoLink err={err} retry={load} />;
  if (!graph) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载探索图…
      </div>
    );
  }

  const gr: Json = graph?.graph || graph || {};
  const nodes: Json[] = gr?.view?.nodes || graph?.view?.nodes || [];
  const edges: Json[] = gr?.view?.edges || graph?.view?.edges || [];
  const warming = graph?.warming_up === true || graph?.published === false;

  const flowNodes: TaskNode[] = nodes.map((n) => {
    const isStart = String(n.id) === "start" || n.group === "start";
    const confirmed = n.status === "confirmed" || n.status === "proven";
    const miss = n.status === "miss" || n.status === "tried-miss";
    const summary = String(n.summary?.conclusion || n.label || n.id);
    const basis = String(n.summary?.basis || "");
    const uncertainty = String(n.summary?.uncertainty || "");
    const steps: Json[] = Array.isArray(n.steps) ? n.steps : [];
    const stepText = steps
      .map((st, i) => `${i + 1}. ${st.action || ""} → ${st.result || ""}${st.assessment ? `（${st.assessment}）` : ""}`)
      .join("\n");
    return {
      id: String(n.id),
      type: isStart ? "task" : confirmed ? "fact" : "intent",
      state: confirmed ? "done" : miss ? "blocked" : "open",
      priority: 0,
      origin: String(n.group || "ctf"),
      ts: "",
      payload: JSON.stringify({
        summary,
        basis,
        uncertainty,
        status: n.status || "",
        steps: stepText,
        evidenceRefs: n.evidenceRefs || [],
      }),
    } as TaskNode;
  });
  const flowEdges: Edge[] = edges.map((e) => ({ src: String(e.from), dst: String(e.to), rel: "yields" as const }));

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="outline" onClick={load}>
          <RefreshCwIcon className="size-4" /> 刷新
        </Button>
        <span className="text-muted-foreground text-xs">
          {nodes.length} 节点 / {edges.length} 条边 · 观察者 {warming ? "预热中（运行后约 11 分钟首次出图）" : "已发布"} · 点击节点看详情
        </span>
      </div>

      {nodes.length === 0 ? (
        <p className="text-muted-foreground text-sm">观察者还没发布探索图。预热期间请先看「会话」里的完整解题过程。</p>
      ) : (
        <Card>
          <CardContent className="p-0">
            <ExplorationGraph nodes={flowNodes} edges={flowEdges} className="h-[72vh]" />
          </CardContent>
        </Card>
      )}
    </div>
  );
}

export function CtfConversationTab({ taskId }: { taskId: string }) {
  const { link, err: linkErr, reload: reloadLink } = useCtfLink(taskId);
  const [progress, setProgress] = React.useState<Json | null>(null);
  const [detail, setDetail] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");
  const [callCount, setCallCount] = React.useState(0);
  const latestIdRef = React.useRef("");
  const [digest, setDigest] = React.useState<Json | null>(null);
  const [digestLoading, setDigestLoading] = React.useState(false);

  React.useEffect(() => {
    if (!link) return;
    const load = () => {
      ctffetch<Json>(`/progress/${encodeURIComponent(link.code)}?project=${encodeURIComponent(link.project)}`)
        .then(setProgress)
        .catch(() => {});
    };
    load();
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [link]);

  const loadCalls = React.useCallback(() => {
    if (!link) return;
    ctffetch<Json>(`/sessions/${encodeURIComponent(link.code)}?project=${encodeURIComponent(link.project)}`)
      .then((r) => {
        const items: Json[] = r.items || [];
        setCallCount(items.length);
        const top = items[0];
        if (!top) return;
        const id = String(top.id);
        if (latestIdRef.current === id) return;
        latestIdRef.current = id;
        return ctffetch<Json>(`/sessions/${encodeURIComponent(link.code)}/${encodeURIComponent(id)}?project=${encodeURIComponent(link.project)}`)
          .then(setDetail)
          .catch((e) => setErr(errMsg(e)));
      })
      .catch((e) => setErr(errMsg(e)));
  }, [link]);

  React.useEffect(() => {
    loadCalls();
    const t = window.setInterval(loadCalls, 5000);
    return () => window.clearInterval(t);
  }, [loadCalls]);

  React.useEffect(() => {
    if (!detail) return;
    let alive = true;
    setDigestLoading(true);
    ctffetch<Json>(`/digest/${encodeURIComponent(taskId)}`)
      .then((r) => {
        if (alive) setDigest(r);
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setDigestLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [detail, taskId]);

  function refresh() {
    latestIdRef.current = "";
    loadCalls();
  }

  if (linkErr) return <NoLink err={linkErr} retry={reloadLink} />;
  if (!link) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载 CTF 任务…
      </div>
    );
  }
  if (err) return <NoLink err={err} retry={refresh} />;

  const msgs: Json[] = (detail?.messages || []).filter((m: Json) => String(m.role) !== "system");
  const textOf = (pt: Json) => String(pt?.text ?? pt?.content ?? "");
  const st = String(progress?.status || "idle");

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm">
          CTF 解题过程
          {progress ? (
            <span className="text-muted-foreground">
              {" · "}状态 <b>{STATUS_LABEL[st] || st}</b> · turns {num(progress.turns)} · token {num(progress.tokens?.total_tokens)} · 已用{" "}
              {progress.elapsed_sec != null ? fmtSecs(progress.elapsed_sec) : "—"}
            </span>
          ) : null}
          <span className="text-muted-foreground"> · 已调用模型 {callCount} 次</span>
        </div>
        <Button size="sm" variant="outline" onClick={refresh}>
          <RefreshCwIcon className="size-4" /> 刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">中文思考记录</CardTitle>
          <CardDescription>由 vermilion 的 LLM 根据最新对话自动整理（按最新一次模型调用缓存）</CardDescription>
        </CardHeader>
        <CardContent>
          {digestLoading ? (
            <div className="text-muted-foreground flex items-center gap-2 text-sm">
              <Loader2Icon className="size-4 animate-spin" /> 正在整理中文思考记录…
            </div>
          ) : digest?.digest ? (
            <pre className="font-sans text-sm break-words whitespace-pre-wrap">{String(digest.digest)}</pre>
          ) : (
            <p className="text-muted-foreground text-sm">还没有可整理的对话内容。</p>
          )}
        </CardContent>
      </Card>

      <details className="rounded-md border p-2">
        <summary className="text-muted-foreground cursor-pointer text-sm">查看原始对话（英文原文）</summary>
        <div className="mt-2">
      {!detail ? (
        <div className="text-muted-foreground flex items-center gap-2 text-sm">
          <Loader2Icon className="size-4 animate-spin" /> 加载对话…
        </div>
      ) : msgs.length === 0 ? (
        <p className="text-muted-foreground text-sm">还没有对话内容（任务刚启动，稍等）。</p>
      ) : (
        <div className="flex flex-col gap-2">
          {msgs.map((m, i) => {
            const role = String(m.role || "");
            const parts: Json[] = Array.isArray(m.parts) ? m.parts : [];
            const isAssistant = role === "assistant";
            return (
              <div key={i} className={"rounded-md border p-3 text-sm " + (isAssistant ? "bg-card" : "bg-muted/40")}>
                <div className="text-muted-foreground mb-1 text-[11px] font-semibold uppercase">{isAssistant ? "agent" : "user / 工具"}</div>
                {parts.map((pt, j) => {
                  if (pt.kind === "map" || pt.kind === "brief") {
                    return (
                      <div key={j}>
                        <Badge variant="secondary">{pt.kind}</Badge>
                        <pre className="max-h-80 overflow-auto text-xs break-all whitespace-pre-wrap">{textOf(pt)}</pre>
                      </div>
                    );
                  }
                  const text = textOf(pt);
                  if (!isAssistant && text.startsWith("[tool_result]")) {
                    return (
                      <details key={j} className="text-xs">
                        <summary className="text-muted-foreground cursor-pointer">🔧 工具结果（{text.length} 字）</summary>
                        <pre className="max-h-80 overflow-auto text-xs break-all whitespace-pre-wrap">{text.replace(/^\[tool_result\]\s*/, "")}</pre>
                      </details>
                    );
                  }
                  return (
                    <pre key={j} className="max-h-[600px] overflow-auto font-sans text-sm break-words whitespace-pre-wrap">
                      {text}
                    </pre>
                  );
                })}
              </div>
            );
          })}
        </div>
      )}
        </div>
      </details>
    </div>
  );
}


export function CtfTrajectoryTab({ taskId }: { taskId: string }) {
  const { link, err: linkErr, reload: reloadLink } = useCtfLink(taskId);
  const [progress, setProgress] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");
  const [tick, setTick] = React.useState(0);

  React.useEffect(() => {
    if (!link) return;
    const load = () => {
      ctffetch<Json>(`/progress/${encodeURIComponent(link.code)}?project=${encodeURIComponent(link.project)}`)
        .then((p) => {
          setProgress(p);
          setErr("");
        })
        .catch((e) => setErr(errMsg(e)));
    };
    load();
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [link, tick]);

  if (linkErr) return <NoLink err={linkErr} retry={reloadLink} />;
  if (!link || (!progress && !err)) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载轨迹…
      </div>
    );
  }
  if (err) return <NoLink err={err} retry={() => setTick((x) => x + 1)} />;
  const st = String(progress?.status || "idle");
  const lines: any[] = Array.isArray(progress?.lines) ? progress!.lines : [];
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <div>
          CTF 解题轨迹 · 状态 <b>{STATUS_LABEL[st] || st}</b> · turns {num(progress?.turns)} · tools {num(progress?.tools)} · token{" "}
          {num(progress?.tokens?.total_tokens)} · 已用 {progress?.elapsed_sec != null ? fmtSecs(progress.elapsed_sec) : "—"}
        </div>
        <Button size="sm" variant="outline" onClick={() => setTick((x) => x + 1)}>
          <RefreshCwIcon className="size-4" /> 刷新
        </Button>
      </div>
      {lines.length === 0 ? (
        <p className="text-muted-foreground text-sm">还没有轨迹。任务开始后这里会按时间显示每个动作。</p>
      ) : (
        <ol className="border-muted-foreground/20 relative ml-2 flex flex-col gap-3 border-l-2 pl-4">
          {lines.map((l, i) => (
            <li key={i} className="relative">
              <span className="bg-primary absolute top-1.5 -left-[22px] size-2 rounded-full" />
              <pre className="font-mono text-xs break-all whitespace-pre-wrap">{typeof l === "string" ? l : JSON.stringify(l)}</pre>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

export function CtfResultTab({ taskId }: { taskId: string }) {
  const { link, err: linkErr, reload: reloadLink } = useCtfLink(taskId);
  const [flags, setFlags] = React.useState<Json[] | null>(null);
  const [progress, setProgress] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");

  React.useEffect(() => {
    if (!link) return;
    const load = () => {
      Promise.all([
        ctffetch<{ items?: Json[] }>(`/flags?code=${encodeURIComponent(link.code)}&project=${encodeURIComponent(link.project)}`).catch(() => ({ items: [] })),
        ctffetch<Json>(`/progress/${encodeURIComponent(link.code)}?project=${encodeURIComponent(link.project)}`).catch(() => null),
      ])
        .then(([f, p]) => {
          setFlags(f.items || []);
          setProgress(p);
          setErr("");
        })
        .catch((e) => setErr(errMsg(e)));
    };
    load();
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [link]);

  if (linkErr) return <NoLink err={linkErr} retry={reloadLink} />;
  if (!link) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载结果…
      </div>
    );
  }
  if (err) return <NoLink err={err} retry={reloadLink} />;
  const st = String(progress?.status || "idle");
  return (
    <div className="flex flex-col gap-3">
      <div className="text-sm">
        解题结果 · 状态 <b>{STATUS_LABEL[st] || st}</b> · turns {num(progress?.turns)} · token {num(progress?.tokens?.total_tokens)}
      </div>
      {!flags ? (
        <div className="text-muted-foreground flex items-center gap-2 text-sm">
          <Loader2Icon className="size-4 animate-spin" /> 加载结果…
        </div>
      ) : flags.length === 0 ? (
        <Card>
          <CardContent className="text-muted-foreground p-6 text-sm">
            {["running", "starting", "queued"].includes(st)
              ? "还没有找到 flag —— 任务还在运行中，找到后会显示在这里。"
              : "没有找到 flag。"}
          </CardContent>
        </Card>
      ) : (
        flags.map((f, i) => (
          <Card key={i}>
            <CardContent className="flex flex-col gap-1 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={f.submit_correct ? "default" : "secondary"}>{f.submit_correct ? "已验证" : "候选"}</Badge>
                <code className="text-sm break-all">{String(f.flag_value || "")}</code>
              </div>
              <div className="text-muted-foreground text-xs">
                来源 {String(f.source || "—")}
                {f.created_at ? " · " + new Date(Number(f.created_at) * 1000).toLocaleString() : ""}
                {f.submit_correct === false ? " · 平台未通过" : ""}
              </div>
            </CardContent>
          </Card>
        ))
      )}
    </div>
  );
}
