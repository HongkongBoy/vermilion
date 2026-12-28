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
  const [selectedNode, setSelectedNode] = React.useState("");
  const [evidence, setEvidence] = React.useState<Json | null>(null);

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

  async function openNode(id: string) {
    setSelectedNode(id);
    setEvidence(null);
    if (!link) return;
    try {
      const gr: Json = graph?.graph || graph || {};
      const rev = gr?.publication?.revision || "";
      const rec = await ctffetch<Json>(
        `/node-evidence/${encodeURIComponent(link.code)}?node=${encodeURIComponent(id)}&project=${encodeURIComponent(link.project)}&revision=${encodeURIComponent(rev)}`,
      );
      setEvidence(rec);
    } catch (e) {
      setErr(errMsg(e));
    }
  }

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
  const W = Math.max(800, num(gr?.width), ...nodes.map((n) => num(n.x) + num(n.width) + 40));
  const H = Math.max(420, num(gr?.height), ...nodes.map((n) => num(n.y) + num(n.height) + 40));
  const byId = new Map<string, Json>();
  for (const n of nodes) byId.set(String(n.id), n);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="outline" onClick={load}>
          <RefreshCwIcon className="size-4" /> 刷新
        </Button>
        <span className="text-muted-foreground text-xs">
          {nodes.length} 节点 / {edges.length} 条边 · 观察者 {warming ? "预热中（运行后约 11 分钟首次出图）" : "已发布"}
        </span>
      </div>

      {nodes.length === 0 ? (
        <p className="text-muted-foreground text-sm">观察者还没发布探索图。预热期间请先看「CTF 会话」里的完整对话。</p>
      ) : (
        <div className="max-h-[600px] overflow-auto rounded-md border">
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
  );
}
