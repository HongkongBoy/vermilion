"use client";

/**
 * CTF 任务详情页：/ctf/task?project=<pid>&code=<code>&name=<name>
 * 数据：/api/ctf/progress/{code}（状态/用时/turns/tools/最近的 lines/token）
 *      /api/ctf/graph/{code}（探索图）
 *      /api/ctf/node-evidence/{code}?node=..&revision=..
 * 自动轮询（运行中 4s）。
 */

import * as React from "react";
import Link from "next/link";

import { Loader2Icon, PlayIcon, RefreshCwIcon, SquareIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";

type Json = Record<string, any>;

function getToken(): string {
  if (typeof window === "undefined") return "";
  return window.localStorage.getItem("vermilion_token") || "";
}

async function ctf<T = Json>(path: string, init?: RequestInit): Promise<T> {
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

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function num(v: any): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

function fmtTime(sec: any): string {
  const s = Math.max(0, Math.floor(num(sec)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const ss = s % 60;
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${String(ss).padStart(2, "0")}` : `${m}:${String(ss).padStart(2, "0")}`;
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

function statusBadge(status: string) {
  const label = STATUS_LABEL[status] || status || "未知";
  if (status === "running" || status === "starting" || status === "queued") return <Badge>{label}</Badge>;
  if (status === "done") return <Badge variant="default">{label}</Badge>;
  if (status === "failed" || status === "timeout") return <Badge variant="destructive">{label}</Badge>;
  return <Badge variant="outline">{label}</Badge>;
}

export default function CtfTaskPage() {
  const [project, setProject] = React.useState("");
  const [code, setCode] = React.useState("");
  const [taskName, setTaskName] = React.useState("");
  const [progress, setProgress] = React.useState<Json | null>(null);
  const [graph, setGraph] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");
  const [busy, setBusy] = React.useState("");
  const [flag, setFlag] = React.useState("");
  const [selectedNode, setSelectedNode] = React.useState("");
  const [evidence, setEvidence] = React.useState<Json | null>(null);
  const [ready, setReady] = React.useState(false);
  const [tab, setTab] = React.useState<"overview" | "session" | "graph">("overview");

  React.useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    setProject(p.get("project") || "");
    setCode(p.get("code") || "");
    setTaskName(p.get("name") || "");
    setReady(true);
  }, []);

  const load = React.useCallback(() => {
    if (!code) return;
    setErr("");
    const q = `?project=${encodeURIComponent(project)}`;
    Promise.all([
      ctf<Json>(`/progress/${encodeURIComponent(code)}${q}`),
      ctf<Json>(`/graph/${encodeURIComponent(code)}${q}`).catch(() => null),
    ])
      .then(([p, g]) => {
        setProgress(p);
        setGraph(g);
      })
      .catch((e) => setErr(errMsg(e)));
  }, [code, project]);

  React.useEffect(() => {
    if (!ready) return;
    load();
    const timer = window.setInterval(load, 4000);
    return () => window.clearInterval(timer);
  }, [ready, load]);

  if (!ready) return null;
  if (!code) {
    return (
      <div className="text-muted-foreground p-6 text-sm">
        缺少任务参数。<Link className="underline" href="/ctf">返回 CTF</Link>
      </div>
    );
  }

  async function post(path: string, body: any) {
    setBusy(path);
    try {
      const r = await ctf<Json>(path, { method: "POST", body: JSON.stringify(body) });
      if (r.ok === false) throw new Error(r.error || "操作失败");
      toast.success("已提交");
      load();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy("");
    }
  }

  async function openNode(id: string) {
    setSelectedNode(id);
    setEvidence(null);
    try {
      const rev = pub?.revision || graph?.graph?.publication?.revision || graph?.publication?.revision || "";
      const rec = await ctf<Json>(
        `/node-evidence/${encodeURIComponent(code)}?node=${encodeURIComponent(id)}&project=${encodeURIComponent(project)}&revision=${encodeURIComponent(rev)}`,
      );
      setEvidence(rec);
    } catch (e) {
      toast.error(errMsg(e));
    }
  }

  const status = String(progress?.status || "idle");
  const job = progress?.job || {};
  const tokens = progress?.tokens || {};
  const lines: any[] = Array.isArray(progress?.lines) ? progress.lines : [];
  // Heimdall 发布后返回 { code, graph: { view: { nodes, edges }, publication, width, height }, published: true }
  // （预热阶段返回 { warming_up, published:false }）。两种形状都兼容。
  const gr: Json = graph?.graph || graph || {};
  const nodes: Json[] = gr?.view?.nodes || graph?.view?.nodes || [];
  const edges: Json[] = gr?.view?.edges || graph?.view?.edges || [];
  const pub = gr?.publication || graph?.publication;
  const W = Math.max(800, num(gr?.width), ...nodes.map((n) => num(n.x) + num(n.width) + 40));
  const H = Math.max(420, num(gr?.height), ...nodes.map((n) => num(n.y) + num(n.height) + 40));
  const byId = new Map<string, Json>();
  for (const n of nodes) byId.set(String(n.id), n);
  const url = String(job?.url || "");

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <Link href="/ctf" className="text-muted-foreground text-xs hover:underline">
          ← 返回 CTF
        </Link>
        <div className="mt-1 flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-semibold tracking-tight break-all">{taskName || code}</h1>
          {statusBadge(status)}
          {url ? (
            <a href={url} target="_blank" rel="noreferrer" className="text-muted-foreground text-xs underline break-all">
              {url}
            </a>
          ) : null}
        </div>
        <div className="text-muted-foreground text-xs">
          code {code} · job {String(job?.id || "—")} · {String(job?.job_kind || job?.kind || "")}
        </div>
      </div>

      {err ? (
        <div className="border-destructive/40 bg-destructive/5 text-destructive flex items-center gap-3 rounded-md border p-3 text-sm">
          <span className="min-w-0 flex-1">{err}</span>
          <Button size="sm" variant="outline" onClick={load}>
            重试
          </Button>
        </div>
      ) : null}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
        <div className="bg-muted/40 rounded-md border px-3 py-2">
          <div className="text-muted-foreground text-xs">状态</div>
          <div className="mt-0.5 text-lg font-semibold">{STATUS_LABEL[status] || status}</div>
        </div>
        <div className="bg-muted/40 rounded-md border px-3 py-2">
          <div className="text-muted-foreground text-xs">已用时间</div>
          <div className="mt-0.5 text-lg font-semibold">{progress?.elapsed_sec != null ? fmtTime(progress.elapsed_sec) : "—"}</div>
        </div>
        <div className="bg-muted/40 rounded-md border px-3 py-2">
          <div className="text-muted-foreground text-xs">turns</div>
          <div className="mt-0.5 text-lg font-semibold">{num(progress?.turns)}</div>
        </div>
        <div className="bg-muted/40 rounded-md border px-3 py-2">
          <div className="text-muted-foreground text-xs">tools</div>
          <div className="mt-0.5 text-lg font-semibold">{num(progress?.tools)}</div>
        </div>
        <div className="bg-muted/40 rounded-md border px-3 py-2">
          <div className="text-muted-foreground text-xs">Token</div>
          <div className="mt-0.5 text-lg font-semibold">{num(tokens.total_tokens)}</div>
        </div>
        <div className="bg-muted/40 rounded-md border px-3 py-2">
          <div className="text-muted-foreground text-xs">goal</div>
          <div className="mt-0.5 text-sm font-semibold">{String(progress?.goal_state || "—")}</div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={busy !== ""} onClick={() => post("/run", { code, url, close_after: !url, workspace: "auto", project_id: project })}>
          <PlayIcon className="size-3.5" /> 运行 / 重跑
        </Button>
        <Button size="sm" variant="outline" disabled={busy !== ""} onClick={() => post("/stop", { code, project_id: project })}>
          <SquareIcon className="size-3.5" /> 停止
        </Button>
        <Button size="sm" variant="outline" onClick={load}>
          <RefreshCwIcon className="size-4" /> 刷新
        </Button>
        <span className="text-muted-foreground text-xs">
          {pub ? `观察者发布 ${pub.phase} · rev ${pub.revision} · ${pub.jobId || ""}` : "观察者还没发布图"}
          {progress?.observer_wait_sec ? ` · 观察者预热 ${progress.observer_wait_sec}s` : ""}
        </span>
      </div>

      <div className="flex flex-wrap gap-1 border-b pb-1">
        {(
          [
            ["overview", "总览"],
            ["session", "会话"],
            ["graph", "探索图"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={
              "rounded-md px-3 py-1.5 text-sm font-medium transition-colors " +
              (tab === id ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted")
            }
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "overview" ? (
        <>
      <Card>
        <CardHeader>
          <CardTitle className="text-base">最新进展</CardTitle>
          <CardDescription>来自 Heimdall progress（执行事件摘要）</CardDescription>
        </CardHeader>
        <CardContent>
          {lines.length === 0 ? (
            <p className="text-muted-foreground text-sm">还没有执行记录。任务可能还在启动 / 排队。</p>
          ) : (
            <ul className="flex flex-col gap-1 font-mono text-xs">
              {lines.slice(-40).map((l, i) => (
                <li key={i} className="break-all whitespace-pre-wrap">
                  {typeof l === "string" ? l : JSON.stringify(l)}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">提交 Flag</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2">
          <Input value={flag} onChange={(e) => setFlag(e.target.value)} placeholder="flag{...}" className="w-72" />
          <Button
            size="sm"
            disabled={busy !== "" || !flag.trim()}
            onClick={async () => {
              await post("/flags", { code, flag: flag.trim(), project_id: project });
              setFlag("");
            }}
          >
            提交
          </Button>
          <span className="text-muted-foreground text-xs">提交后平台/校验器会判定；观察者据结果生成复盘。</span>
        </CardContent>
      </Card>


        </>
      ) : null}

      {tab === "graph" ? (
        <>
      <Card>
        <CardHeader>
          <CardTitle className="text-base">探索图</CardTitle>
          <CardDescription>
            {nodes.length} 节点 / {edges.length} 条边 — 点击节点看证据
          </CardDescription>
        </CardHeader>
        <CardContent>
          {nodes.length === 0 ? (
            <p className="text-muted-foreground text-sm">观察者还没发布探索图（运行后稍等片刻，或检查任务是否已启动）。</p>
          ) : (
            <div className="max-h-[560px] overflow-auto rounded-md border">
              <div style={{ position: "relative", width: W, height: H }}>
                <svg width={W} height={H} style={{ position: "absolute", left: 0, top: 0, pointerEvents: "none" }}>
                  {edges.map((e, i) => {
                    const a = byId.get(String(e.from));
                    const b = byId.get(String(e.to));
                    if (!a || !b) return null;
                    return (
                      <line
                        key={i}
                        x1={num(a.x) + num(a.width) / 2}
                        y1={num(a.y) + num(a.height) / 2}
                        x2={num(b.x) + num(b.width) / 2}
                        y2={num(b.y) + num(b.height) / 2}
                        stroke="currentColor"
                        strokeOpacity={0.25}
                        strokeDasharray={e.dashes ? "4 4" : undefined}
                      />
                    );
                  })}
                </svg>
                {nodes.map((n) => {
                  const id = String(n.id);
                  const active = selectedNode === id;
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => void openNode(id)}
                      className={
                        "absolute overflow-hidden rounded-md border p-1 text-left text-[11px] leading-tight " +
                        (active ? "ring-primary ring-2 " : "") +
                        (n.status === "confirmed" || n.status === "proven"
                          ? "border-emerald-500/60 bg-emerald-500/10"
                          : n.status === "miss" || n.status === "tried-miss"
                            ? "border-muted-foreground/40 bg-muted"
                            : "bg-card")
                      }
                      style={{
                        left: num(n.x),
                        top: num(n.y),
                        width: Math.max(80, num(n.width) || 140),
                        height: Math.max(28, num(n.height) || 44),
                      }}
                      title={`${n.label || ""}\n${n.status || ""}`}
                    >
                      <div className="h-full overflow-hidden">
                        <span className="font-medium">{n.label || n.summary?.conclusion || id}</span>
                        {n.status ? <span className="text-muted-foreground"> · {n.status}</span> : null}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {selectedNode ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">节点证据 · {selectedNode}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-sm">
            {(() => {
              const n = nodes.find((x) => String(x.id) === selectedNode);
              if (!n) return null;
              const s = n.summary || {};
              const steps: Json[] = n.steps || [];
              return (
                <>
                  {s.conclusion ? <div><b>结论：</b>{s.conclusion}</div> : null}
                  {s.basis ? <div className="text-muted-foreground"><b>依据：</b>{s.basis}</div> : null}
                  {s.uncertainty ? <div className="text-muted-foreground"><b>不确定：</b>{s.uncertainty}</div> : null}
                  {steps.length > 0 ? (
                    <ol className="list-decimal space-y-1 pl-5">
                      {steps.map((st, i) => (
                        <li key={i}>
                          <span className="font-medium">{st.action}</span> → {st.result}
                          {st.assessment ? <span className="text-muted-foreground">（{st.assessment}）</span> : null}
                        </li>
                      ))}
                    </ol>
                  ) : null}
                </>
              );
            })()}
            {evidence ? (
              <div className="flex flex-col gap-2">
                <div className="text-muted-foreground text-xs">
                  证据 {(evidence.items || []).length} 条{evidence.error ? ` · ${evidence.error}` : ""}
                </div>
                {(evidence.items || []).map((ev: Json, i: number) => (
                  <div key={i} className="bg-muted/40 rounded border p-2">
                    <div className="text-muted-foreground mb-1 text-xs">
                      {ev.kind} · {ev.ref}
                    </div>
                    <pre className="max-h-60 overflow-auto text-xs break-all whitespace-pre-wrap">{ev.text}</pre>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-muted-foreground text-xs">加载证据…</div>
            )}
          </CardContent>
        </Card>
      ) : null}


        </>
      ) : null}

      {tab === "session" ? <SessionPane code={code} project={project} /> : null}

      {!progress && !err ? (
        <div className="text-muted-foreground flex items-center gap-2 text-sm">
          <Loader2Icon className="size-4 animate-spin" /> 加载中…
        </div>
      ) : null}
    </div>
  );
}


function SessionPane({ code, project }: { code: string; project: string }) {
  const [calls, setCalls] = React.useState<Json[] | null>(null);
  const [err, setErr] = React.useState("");
  const [callId, setCallId] = React.useState("");
  const [detail, setDetail] = React.useState<Json | null>(null);
  const [loadingDetail, setLoadingDetail] = React.useState(false);

  const loadCalls = React.useCallback(() => {
    setErr("");
    ctf<Json>(`/sessions/${encodeURIComponent(code)}?project=${encodeURIComponent(project)}`)
      .then((r) => {
        const items: Json[] = r.items || [];
        setCalls(items);
        setCallId((prev) => prev || (items.length ? String(items[0].id) : ""));
      })
      .catch((e) => setErr(errMsg(e)));
  }, [code, project]);

  React.useEffect(() => {
    loadCalls();
    const t = window.setInterval(loadCalls, 15000);
    return () => window.clearInterval(t);
  }, [loadCalls]);

  React.useEffect(() => {
    if (!callId) return;
    setLoadingDetail(true);
    ctf<Json>(`/sessions/${encodeURIComponent(code)}/${encodeURIComponent(callId)}?project=${encodeURIComponent(project)}`)
      .then(setDetail)
      .catch((e) => toast.error(errMsg(e)))
      .finally(() => setLoadingDetail(false));
  }, [callId, code, project]);

  if (err) {
    return (
      <div className="border-destructive/40 bg-destructive/5 text-destructive flex items-center gap-3 rounded-md border p-3 text-sm">
        <span className="min-w-0 flex-1">{err}</span>
        <Button size="sm" variant="outline" onClick={loadCalls}>
          重试
        </Button>
      </div>
    );
  }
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
          <CardTitle className="text-base">会话 · {calls.length} 次 LLM 调用</CardTitle>
          <CardDescription>Heimdall 每次模型调用（点开看完整 messages）</CardDescription>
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
