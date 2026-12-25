"use client";

/**
 * CTF 解题页：把 Heimdall（sidecar，127.0.0.1:8700）的 CTF 能力接到 vermilion。
 * 单一页面 + tab：概览 / 项目 / 工作台 / 会话日志 / Prompt 工厂 / 设置。
 * 所有请求走 vermilion 的 `/api/ctf/*`（BFF 代理，带 vermilion JWT）。
 */

import * as React from "react";

import { Loader2Icon, PlayIcon, RefreshCwIcon, SquareIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

type Json = Record<string, any>;

const TABS = [
  { id: "overview", label: "概览" },
  { id: "projects", label: "项目" },
  { id: "desk", label: "工作台" },
  { id: "sessions", label: "会话日志" },
  { id: "prompts", label: "Prompt 工厂" },
  { id: "settings", label: "设置" },
] as const;
type TabId = (typeof TABS)[number]["id"];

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

function fmtNum(n: any): string {
  const v = num(n);
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(2)}M`;
  if (v >= 1_000) return `${(v / 1_000).toFixed(1)}K`;
  return String(v);
}

function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="border-destructive/40 bg-destructive/5 text-destructive flex flex-wrap items-center gap-3 rounded-md border p-3 text-sm">
      <span className="min-w-0 flex-1 break-all">{message}</span>
      {onRetry ? (
        <Button size="sm" variant="outline" onClick={onRetry}>
          重试
        </Button>
      ) : null}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="bg-muted/40 rounded-md border px-3 py-2">
      <div className="text-muted-foreground text-xs">{label}</div>
      <div className="mt-0.5 text-lg font-semibold">{value}</div>
    </div>
  );
}

type DeskTask = { code: string; projectId: string; name?: string };

export default function CtfPage() {
  const [tab, setTab] = React.useState<TabId>("overview");
  const [deskTask, setDeskTask] = React.useState<DeskTask | null>(null);
  const [engineOk, setEngineOk] = React.useState<boolean | null>(null);
  const [engineErr, setEngineErr] = React.useState("");

  React.useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    const t = p.get("tab");
    if (t && TABS.some((x) => x.id === t)) setTab(t as TabId);
  }, []);

  const checkEngine = React.useCallback(() => {
    setEngineOk(null);
    setEngineErr("");
    ctf("/health")
      .then(() => setEngineOk(true))
      .catch((e) => {
        setEngineOk(false);
        setEngineErr(errMsg(e));
      });
  }, []);

  React.useEffect(() => {
    checkEngine();
  }, [checkEngine]);

  // 打开 CTF 页且引擎连通后，自动把 vermilion 的 LLM 配置同步给 Heimdall（用户不需要单独配模型）。
  React.useEffect(() => {
    if (engineOk === true) {
      void ctf("/model-sync", { method: "POST", body: "{}" }).catch(() => {});
    }
  }, [engineOk]);

  function switchTab(t: TabId) {
    setTab(t);
    const u = new URL(window.location.href);
    u.searchParams.set("tab", t);
    window.history.replaceState(null, "", u.toString());
  }

  function openDesk(task: DeskTask) {
    setDeskTask(task);
    switchTab("desk");
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight">CTF 解题</h1>
          <p className="text-muted-foreground text-sm">
            Heimdall 引擎 · Circle of Circles 求解 + 观察者循环（Pi solver / Claude loop）
          </p>
        </div>
        <div className="flex items-center gap-2">
          {engineOk === true ? <Badge>引擎已连接</Badge> : null}
          {engineOk === false ? <Badge variant="destructive">引擎未连接</Badge> : null}
          <Button variant="outline" size="sm" onClick={checkEngine}>
            <RefreshCwIcon className="size-4" /> 检查
          </Button>
        </div>
      </div>

      {engineOk === false ? (
        <ErrorBox
          message={`CTF 引擎（Heimdall）不可用：${engineErr || "未连接"}。请确认 vermilion-heimdall 容器已启动（127.0.0.1:8700）。`}
          onRetry={checkEngine}
        />
      ) : null}

      <div className="flex flex-wrap gap-1 border-b pb-1">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => switchTab(t.id)}
            className={
              "rounded-md px-3 py-1.5 text-sm font-medium transition-colors " +
              (tab === t.id
                ? "bg-primary text-primary-foreground"
                : "text-muted-foreground hover:bg-muted")
            }
          >
            {t.label}
          </button>
        ))}
      </div>

      {engineOk === true ? (
        <>
          {tab === "overview" ? <OverviewTab /> : null}
          {tab === "projects" ? <ProjectsTab onOpenDesk={openDesk} /> : null}
          {tab === "desk" ? <DeskTab task={deskTask} setTask={setDeskTask} /> : null}
          {tab === "sessions" ? <SessionsTab /> : null}
          {tab === "prompts" ? <PromptsTab /> : null}
          {tab === "settings" ? <SettingsTab /> : null}
        </>
      ) : engineOk === null ? (
        <div className="text-muted-foreground flex items-center gap-2 text-sm">
          <Loader2Icon className="size-4 animate-spin" /> 正在连接 CTF 引擎…
        </div>
      ) : null}
    </div>
  );
}

/* ============================== 概览 ============================== */

function OverviewTab() {
  const [projects, setProjects] = React.useState<Json[] | null>(null);
  const [tokens, setTokens] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");

  const load = React.useCallback(() => {
    setErr("");
    Promise.all([ctf<{ items?: Json[] }>("/projects"), ctf<Json>("/tokens")])
      .then(([p, t]) => {
        setProjects(p.items || []);
        setTokens(t);
      })
      .catch((e) => setErr(errMsg(e)));
  }, []);

  React.useEffect(load, [load]);

  if (err) return <ErrorBox message={err} onRetry={load} />;
  if (!projects || !tokens) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载中…
      </div>
    );
  }

  const totalTasks = projects.reduce((s, p) => s + num(p.task_count ?? p.progress?.total ?? 0), 0);
  const done = projects.reduce((s, p) => s + num(p.progress?.done ?? 0), 0);
  const live = projects.reduce((s, p) => s + num(p.progress?.live ?? 0), 0);
  const rate = totalTasks > 0 ? Math.round((done / totalTasks) * 100) : 0;
  const total = tokens.total || {};
  const tokenProjects: Json[] = tokens.projects || [];
  const tokenModels: Json[] = tokens.models || [];

  return (
    <div className="flex flex-col gap-4 md:gap-6">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
        <Stat label="项目" value={projects.length} />
        <Stat label="任务" value={totalTasks} />
        <Stat label="已完成" value={done} />
        <Stat label="进行中" value={live} />
        <Stat label="未完成" value={Math.max(0, totalTasks - done)} />
        <Stat label="完成率" value={`${rate}%`} />
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Token 消耗</CardTitle>
          <CardDescription>Heimdall 按题累计（llm-tap）</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <Stat label="合计" value={fmtNum(total.total_tokens)} />
          <Stat label="输入" value={fmtNum(total.input_tokens)} />
          <Stat label="输出" value={fmtNum(total.output_tokens)} />
          <Stat label="缓存命中" value={fmtNum(total.cache_read_tokens)} />
          <Stat label="调用" value={fmtNum(total.calls)} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">项目进度</CardTitle>
        </CardHeader>
        <CardContent>
          {projects.length === 0 ? (
            <p className="text-muted-foreground text-sm">还没有项目。到「项目」tab 新建一个。</p>
          ) : (
            <div className="flex flex-col gap-3">
              {projects.map((p) => {
                const t = num(p.progress?.total ?? p.task_count);
                const d = num(p.progress?.done);
                const pct = t > 0 ? Math.round((d / t) * 100) : 0;
                return (
                  <div key={p.id} className="flex items-center gap-3">
                    <div className="w-48 truncate text-sm">{p.name}</div>
                    <div className="bg-muted h-2 flex-1 overflow-hidden rounded">
                      <div className="bg-primary h-full" style={{ width: `${pct}%` }} />
                    </div>
                    <div className="text-muted-foreground w-24 text-right text-xs">
                      {d}/{t} · {pct}%
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {tokenProjects.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Token · 按项目</CardTitle>
          </CardHeader>
          <CardContent>
            <table className="w-full text-sm">
              <thead>
                <tr className="text-muted-foreground border-b text-left text-xs">
                  <th className="py-1">项目</th>
                  <th>输入</th>
                  <th>输出</th>
                  <th>缓存</th>
                  <th>调用</th>
                </tr>
              </thead>
              <tbody>
                {tokenProjects.map((r, i) => (
                  <tr key={i} className="border-b last:border-0">
                    <td className="py-1">{r.name || r.project_id || r.id}</td>
                    <td>{fmtNum(r.input_tokens)}</td>
                    <td>{fmtNum(r.output_tokens)}</td>
                    <td>{fmtNum(r.cache_read_tokens)}</td>
                    <td>{fmtNum(r.calls)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      ) : null}

      {tokenModels.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Token · 按模型</CardTitle>
          </CardHeader>
          <CardContent>
            <pre className="bg-muted/40 max-h-60 overflow-auto rounded p-2 text-xs">
              {JSON.stringify(tokenModels, null, 2)}
            </pre>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

/* ============================== 项目 ============================== */

function ProjectsTab({ onOpenDesk }: { onOpenDesk: (t: DeskTask) => void }) {
  const [projects, setProjects] = React.useState<Json[] | null>(null);
  const [err, setErr] = React.useState("");
  const [busy, setBusy] = React.useState("");
  const [newName, setNewName] = React.useState("");
  const [newNote, setNewNote] = React.useState("");
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const [bundles, setBundles] = React.useState<Record<string, Json>>({});

  const load = React.useCallback(() => {
    setErr("");
    ctf<{ items?: Json[] }>("/projects")
      .then((r) => setProjects(r.items || []))
      .catch((e) => setErr(errMsg(e)));
  }, []);

  React.useEffect(load, [load]);

  async function act(key: string, fn: () => Promise<any>, okMsg?: string) {
    setBusy(key);
    try {
      const r = await fn();
      if (r && r.ok === false) throw new Error(r.error || "操作失败");
      if (okMsg) toast.success(okMsg);
      load();
      return r;
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy("");
    }
  }

  async function toggleProject(id: string) {
    if (expanded === id) {
      setExpanded(null);
      return;
    }
    setExpanded(id);
    try {
      const b = await ctf<Json>(`/projects/${id}`);
      setBundles((prev) => ({ ...prev, [id]: b }));
    } catch (e) {
      toast.error(errMsg(e));
    }
  }

  async function refreshBundle(id: string) {
    try {
      const b = await ctf<Json>(`/projects/${id}`);
      setBundles((prev) => ({ ...prev, [id]: b }));
    } catch (e) {
      toast.error(errMsg(e));
    }
  }

  if (err) return <ErrorBox message={err} onRetry={load} />;
  if (!projects) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载中…
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">新建项目</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end gap-2">
          <div className="grid gap-1">
            <Label htmlFor="ctf-pname" className="text-xs">名称</Label>
            <Input id="ctf-pname" value={newName} onChange={(e) => setNewName(e.target.value)} className="w-56" />
          </div>
          <div className="grid gap-1">
            <Label htmlFor="ctf-pnote" className="text-xs">备注</Label>
            <Input id="ctf-pnote" value={newNote} onChange={(e) => setNewNote(e.target.value)} className="w-64" />
          </div>
          <Button
            size="sm"
            disabled={busy !== "" || !newName.trim()}
            onClick={() =>
              act("new-project", async () => {
                const r = await ctf("/projects", {
                  method: "POST",
                  body: JSON.stringify({ name: newName.trim(), note: newNote.trim() }),
                });
                setNewName("");
                setNewNote("");
                return r;
              }, "项目已创建")
            }
          >
            创建
          </Button>
        </CardContent>
      </Card>

      {projects.length === 0 ? (
        <p className="text-muted-foreground text-sm">还没有项目。</p>
      ) : (
        <div className="flex flex-col gap-3">
          {projects.map((p) => {
            const id = String(p.id);
            const bundle = bundles[id];
            const tasks: Json[] = bundle?.tasks || [];
            return (
              <Card key={id}>
                <CardHeader>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                        <button type="button" className="hover:underline" onClick={() => toggleProject(id)}>
                          {p.name}
                        </button>
                        <span className="text-muted-foreground text-xs">#{id}</span>
                        {p.progress ? (
                          <Badge variant="secondary">
                            {num(p.progress.done)}/{num(p.progress.total ?? p.task_count)}
                          </Badge>
                        ) : null}
                      </CardTitle>
                      {p.note ? <CardDescription>{p.note}</CardDescription> : null}
                    </div>
                    <div className="flex flex-wrap gap-1">
                      <Button size="sm" variant="outline" onClick={() => toggleProject(id)}>
                        {expanded === id ? "收起" : "打开任务"}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy !== ""}
                        onClick={() => act(`${id}-import`, () => ctf(`/projects/${id}/import`, { method: "POST", body: "{}" }), "已导入未解题")}
                      >
                        导入未解题
                      </Button>
                      <Button
                        size="sm"
                        disabled={busy !== ""}
                        onClick={() => act(`${id}-run`, () => ctf(`/projects/${id}/run`, { method: "POST", body: JSON.stringify({ resume: true }) }), "已开始跑题")}
                      >
                        <PlayIcon className="size-3.5" /> 开始跑题
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy !== ""}
                        onClick={() => act(`${id}-stop`, () => ctf(`/projects/${id}/stop`, { method: "POST", body: "{}" }), "已请求停止")}
                      >
                        <SquareIcon className="size-3.5" /> 停止
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="text-destructive"
                        disabled={busy !== ""}
                        onClick={() => {
                          if (!window.confirm(`删除项目「${p.name}」及其所有任务/记录？`)) return;
                          void act(`${id}-del`, () => ctf(`/projects/${id}`, { method: "DELETE" }), "项目已删除");
                        }}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  </div>
                </CardHeader>
                {expanded === id ? (
                  <CardContent className="flex flex-col gap-3">
                    <AddTaskForm projectId={id} onAdded={() => refreshBundle(id)} />
                    {!bundle ? (
                      <div className="text-muted-foreground text-sm">加载任务中…</div>
                    ) : tasks.length === 0 ? (
                      <p className="text-muted-foreground text-sm">这个项目还没有任务。</p>
                    ) : (
                      <table className="w-full text-sm">
                        <thead>
                          <tr className="text-muted-foreground border-b text-left text-xs">
                            <th className="py-1">任务</th>
                            <th>类型</th>
                            <th>目标</th>
                            <th>Workspace</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {tasks.map((t) => {
                            const code = String(t.code || "");
                            return (
                              <tr key={String(t.id)} className="border-b last:border-0">
                                <td className="py-1">{t.name || t.id}</td>
                                <td>{t.kind || "—"}</td>
                                <td className="max-w-[260px] truncate" title={t.url || t.code || ""}>
                                  {t.url || t.code || "—"}
                                </td>
                                <td>{t.workspace || "auto"}</td>
                                <td className="py-1 text-right">
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    disabled={!code && !t.url}
                                    onClick={() => onOpenDesk({ code: code || String(t.id), projectId: id, name: t.name })}
                                  >
                                    工作台
                                  </Button>{" "}
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    disabled={busy !== ""}
                                    onClick={() => {
                                      if (!window.confirm(`删除任务「${t.name}」？`)) return;
                                      void act(`${t.id}-del`, async () => {
                                        const r = await ctf(`/tasks/${t.id}`, { method: "DELETE" });
                                        await refreshBundle(id);
                                        return r;
                                      }, "任务已删除");
                                    }}
                                  >
                                    <Trash2Icon className="size-3.5" />
                                  </Button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    )}
                  </CardContent>
                ) : null}
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}

function AddTaskForm({ projectId, onAdded }: { projectId: string; onAdded: () => void }) {
  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState<"url" | "tsec">("url");
  const [url, setUrl] = React.useState("");
  const [code, setCode] = React.useState("");
  const [workspace, setWorkspace] = React.useState("auto");
  const [busy, setBusy] = React.useState(false);

  async function submit() {
    if (!name.trim()) {
      toast.error("请填写任务名称");
      return;
    }
    if (kind === "url" && !url.trim()) {
      toast.error("请填写目标 URL");
      return;
    }
    if (kind === "tsec" && !code.trim()) {
      toast.error("请填写题库题号");
      return;
    }
    setBusy(true);
    try {
      const r = await ctf(`/projects/${projectId}/tasks`, {
        method: "POST",
        body: JSON.stringify({ name: name.trim(), kind, url: url.trim(), code: code.trim(), workspace: workspace.trim() || "auto" }),
      });
      if (r.ok === false) throw new Error(r.error || "创建失败");
      toast.success("任务已创建");
      setName("");
      setUrl("");
      setCode("");
      onAdded();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="bg-muted/30 flex flex-wrap items-end gap-2 rounded-md border p-3">
      <div className="grid gap-1">
        <Label className="text-xs">名称</Label>
        <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="登录入口" className="w-44" />
      </div>
      <div className="grid gap-1">
        <Label className="text-xs">类型</Label>
        <select
          value={kind}
          onChange={(e) => setKind(e.target.value as "url" | "tsec")}
          className="h-9 rounded-md border bg-transparent px-2 text-sm"
        >
          <option value="url">网址</option>
          <option value="tsec">题库题号</option>
        </select>
      </div>
      {kind === "url" ? (
        <div className="grid gap-1">
          <Label className="text-xs">目标网址</Label>
          <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://..." className="w-64" />
        </div>
      ) : (
        <div className="grid gap-1">
          <Label className="text-xs">题库题号</Label>
          <Input value={code} onChange={(e) => setCode(e.target.value)} placeholder="e.g. b-01" className="w-36" />
        </div>
      )}
      <div className="grid gap-1">
        <Label className="text-xs">Workspace</Label>
        <Input value={workspace} onChange={(e) => setWorkspace(e.target.value)} className="w-28" />
      </div>
      <Button size="sm" disabled={busy} onClick={() => void submit()}>
        {busy ? "创建中…" : "添加任务"}
      </Button>
    </div>
  );
}

/* ============================== 工作台 ============================== */

function DeskTab({ task, setTask }: { task: DeskTask | null; setTask: (t: DeskTask | null) => void }) {
  const [graph, setGraph] = React.useState<Json | null>(null);
  const [progress, setProgress] = React.useState<Json | null>(null);
  const [selectedNode, setSelectedNode] = React.useState<string>("");
  const [evidence, setEvidence] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");
  const [busy, setBusy] = React.useState("");
  const [flag, setFlag] = React.useState("");
  const [auto, setAuto] = React.useState(true);

  const load = React.useCallback(() => {
    if (!task) return;
    setErr("");
    const q = `?project=${encodeURIComponent(task.projectId)}`;
    Promise.all([ctf<Json>(`/graph/${encodeURIComponent(task.code)}${q}`), ctf<Json>(`/progress/${encodeURIComponent(task.code)}${q}`).catch(() => null)])
      .then(([g, p]) => {
        setGraph(g);
        setProgress(p);
      })
      .catch((e) => setErr(errMsg(e)));
  }, [task]);

  React.useEffect(load, [load]);

  React.useEffect(() => {
    if (!auto || !task) return;
    const timer = window.setInterval(load, 8000);
    return () => window.clearInterval(timer);
  }, [auto, task, load]);

  async function openNode(id: string) {
    setSelectedNode(id);
    setEvidence(null);
    if (!task) return;
    try {
      const rev = graph?.publication?.revision || "";
      const rec = await ctf<Json>(
        `/node-evidence/${encodeURIComponent(task.code)}?node=${encodeURIComponent(id)}&project=${encodeURIComponent(task.projectId)}&revision=${encodeURIComponent(rev)}`,
      );
      setEvidence(rec);
    } catch (e) {
      toast.error(errMsg(e));
    }
  }

  async function post(path: string, body: any) {
    setBusy(path);
    try {
      const r = await ctf<Json>(path, { method: "POST", body: JSON.stringify(body) });
      if (r.ok === false) throw new Error(r.error || "操作失败");
      toast.success(r.recap?.status ? `已提交（复盘 ${r.recap.status}）` : "已提交");
      load();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy("");
    }
  }

  if (!task) {
    return (
      <Card>
        <CardContent className="text-muted-foreground p-6 text-sm">
          还没有选择任务。请到「项目」tab → 打开项目的任务列表 → 点「工作台」。
        </CardContent>
      </Card>
    );
  }

  const nodes: Json[] = graph?.view?.nodes || graph?.nodes || [];
  const edges: Json[] = graph?.view?.edges || graph?.edges || [];
  const pub = graph?.publication;
  const W = Math.max(
    800,
    num(graph?.width),
    ...nodes.map((n) => num(n.x) + num(n.width) + 40),
  );
  const H = Math.max(
    420,
    num(graph?.height),
    ...nodes.map((n) => num(n.y) + num(n.height) + 40),
  );
  const byId = new Map<string, Json>();
  for (const n of nodes) byId.set(String(n.id), n);

  const errMsg2 = graph?.error;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base">
                {task.name || task.code} <span className="text-muted-foreground text-xs">#{task.code}</span>
              </CardTitle>
              <CardDescription>
                {pub ? `job ${pub.jobId} · ${pub.phase} · rev ${pub.revision}` : "尚无观察者发布"}
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <label className="text-muted-foreground flex items-center gap-1 text-xs">
                <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} /> 自动刷新
              </label>
              <Button size="sm" variant="outline" onClick={load}>
                <RefreshCwIcon className="size-4" /> 刷新
              </Button>
              <Button
                size="sm"
                disabled={busy !== ""}
                onClick={() =>
                  post("/run", {
                    code: task.code,
                    url: "",
                    close_after: true,
                    workspace: "auto",
                    project_id: task.projectId,
                  })
                }
              >
                <PlayIcon className="size-3.5" /> 运行
              </Button>
              <Button size="sm" variant="outline" disabled={busy !== ""} onClick={() => post("/stop", { code: task.code, project_id: task.projectId })}>
                <SquareIcon className="size-3.5" /> 停止
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2">
          <Input value={flag} onChange={(e) => setFlag(e.target.value)} placeholder="flag{...}" className="w-72" />
          <Button
            size="sm"
            disabled={busy !== "" || !flag.trim()}
            onClick={async () => {
              await post("/flags", { code: task.code, flag: flag.trim(), project_id: task.projectId });
              setFlag("");
            }}
          >
            提交 Flag
          </Button>
          <span className="text-muted-foreground text-xs">提交后平台/校验器会判定；观察者据结果生成复盘。</span>
        </CardContent>
      </Card>

      {err || errMsg2 ? <ErrorBox message={err || String(errMsg2)} onRetry={load} /> : null}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">探索图</CardTitle>
          <CardDescription>点击节点查看证据；观察者每轮更新（{nodes.length} 节点 / {edges.length} 条边）</CardDescription>
        </CardHeader>
        <CardContent>
          {nodes.length === 0 ? (
            <p className="text-muted-foreground text-sm">
              还没有探索图。任务尚未运行，或观察者还没发布第一版。
            </p>
          ) : (
            <div className="max-h-[560px] overflow-auto rounded-md border">
              <div style={{ position: "relative", width: W, height: H }}>
                <svg width={W} height={H} style={{ position: "absolute", left: 0, top: 0, pointerEvents: "none" }}>
                  {edges.map((e, i) => {
                    const a = byId.get(String(e.from));
                    const b = byId.get(String(e.to));
                    if (!a || !b) return null;
                    const ax = num(a.x) + num(a.width) / 2;
                    const ay = num(a.y) + num(a.height) / 2;
                    const bx = num(b.x) + num(b.width) / 2;
                    const by = num(b.y) + num(b.height) / 2;
                    return (
                      <line
                        key={i}
                        x1={ax}
                        y1={ay}
                        x2={bx}
                        y2={by}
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
            <CardDescription>观察者对这一个节点的认识与引用</CardDescription>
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
                  证据 { (evidence.items || []).length } 条{evidence.error ? ` · ${evidence.error}` : ""}
                </div>
                {(evidence.items || []).map((ev: Json, i: number) => (
                  <div key={i} className="bg-muted/40 rounded border p-2">
                    <div className="text-muted-foreground mb-1 text-xs">
                      {ev.kind} · {ev.ref}
                    </div>
                    <pre className="max-h-60 overflow-auto text-xs whitespace-pre-wrap break-all">{ev.text}</pre>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-muted-foreground text-xs">加载证据…</div>
            )}
          </CardContent>
        </Card>
      ) : null}

      {progress ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">进度 / 验收</CardTitle>
          </CardHeader>
          <CardContent>
            <pre className="bg-muted/40 max-h-72 overflow-auto rounded p-2 text-xs">
              {JSON.stringify(progress, null, 2)}
            </pre>
          </CardContent>
        </Card>
      ) : null}

      {!graph && !err ? <div className="text-muted-foreground text-sm">加载中…</div> : null}
    </div>
  );
}

/* ============================== 会话日志 ============================== */

function SessionsTab() {
  const [data, setData] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");

  const load = React.useCallback(() => {
    setErr("");
    ctf<Json>("/sessions")
      .then(setData)
      .catch((e) => setErr(errMsg(e)));
  }, []);

  React.useEffect(load, [load]);

  if (err) return <ErrorBox message={err} onRetry={load} />;
  if (!data) return <div className="text-muted-foreground text-sm">加载中…</div>;

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <div>
            <CardTitle className="text-base">会话日志</CardTitle>
            <CardDescription>Heimdall 的 session / 工具调用记录</CardDescription>
          </div>
          <Button size="sm" variant="outline" onClick={load}>
            <RefreshCwIcon className="size-4" /> 刷新
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        <pre className="bg-muted/40 max-h-[640px] overflow-auto rounded p-2 text-xs">
          {JSON.stringify(data, null, 2)}
        </pre>
      </CardContent>
    </Card>
  );
}

/* ============================== Prompt 工厂 ============================== */

function PromptsTab() {
  const [items, setItems] = React.useState<Json[] | null>(null);
  const [err, setErr] = React.useState("");
  const [current, setCurrent] = React.useState<string>("");
  const [detail, setDetail] = React.useState<Json | null>(null);
  const [text, setText] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(() => {
    setErr("");
    ctf<{ items?: Json[] }>("/prompts")
      .then((r) => setItems(r.items || []))
      .catch((e) => setErr(errMsg(e)));
  }, []);
  React.useEffect(load, [load]);

  async function open(id: string) {
    setCurrent(id);
    setDetail(null);
    try {
      const rec = await ctf<Json>(`/prompts/${encodeURIComponent(id)}`);
      setDetail(rec);
      setText(String(rec.content ?? rec.body ?? ""));
    } catch (e) {
      toast.error(errMsg(e));
    }
  }

  async function save() {
    if (!current) return;
    setBusy(true);
    try {
      const r = await ctf<Json>(`/prompts/${encodeURIComponent(current)}`, {
        method: "POST",
        body: JSON.stringify({ content: text }),
      });
      if (r.ok === false) throw new Error(r.error || "保存失败");
      toast.success("已保存（对之后的新任务生效）");
      load();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  async function reset() {
    if (!current) return;
    setBusy(true);
    try {
      await ctf<Json>(`/prompts/${encodeURIComponent(current)}/reset`, { method: "POST", body: "{}" });
      toast.success("已恢复默认");
      await open(current);
      load();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  if (err) return <ErrorBox message={err} onRetry={load} />;
  if (!items) return <div className="text-muted-foreground text-sm">加载中…</div>;

  return (
    <div className="flex flex-col gap-3 md:flex-row">
      <Card className="md:w-72 md:shrink-0">
        <CardHeader>
          <CardTitle className="text-base">提示词 / 手册</CardTitle>
        </CardHeader>
        <CardContent className="max-h-[600px] overflow-auto">
          <div className="flex flex-col gap-1">
            {items.map((it) => (
              <button
                key={it.id}
                type="button"
                onClick={() => void open(String(it.id))}
                className={
                  "rounded px-2 py-1 text-left text-xs hover:bg-muted " + (current === String(it.id) ? "bg-muted font-medium" : "")
                }
              >
                <div>{it.title_zh || it.title_en || it.id}</div>
                <div className="text-muted-foreground">{it.group || it.kind || ""}</div>
              </button>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card className="min-w-0 flex-1">
        <CardHeader>
          <CardTitle className="text-base">{detail ? detail.title_zh || detail.title_en || current : "选择左侧一个提示词"}</CardTitle>
          <CardDescription>{detail?.inject_zh || detail?.inject_en || detail?.path || ""}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {detail ? (
            <>
              <Textarea value={text} onChange={(e) => setText(e.target.value)} className="min-h-[400px] font-mono text-xs" />
              <div className="flex items-center gap-2">
                <Button size="sm" disabled={busy} onClick={() => void save()}>
                  保存
                </Button>
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void reset()}>
                  恢复默认
                </Button>
                <span className="text-muted-foreground text-xs">保存后用于新任务；已有任务保留原文。</span>
              </div>
            </>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

/* ============================== 设置 ============================== */

function SettingsTab() {
  const [bundle, setBundle] = React.useState<Json | null>(null);
  const [err, setErr] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(() => {
    setErr("");
    ctf<Json>("/settings")
      .then(setBundle)
      .catch((e) => setErr(errMsg(e)));
  }, []);
  React.useEffect(load, [load]);

  async function syncModels() {
    setBusy(true);
    try {
      const r = await ctf<Json>("/model-sync", { method: "POST", body: "{}" });
      toast.success(r.note || "已同步 vermilion 的模型配置");
      load();
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  if (err) return <ErrorBox message={err} onRetry={load} />;
  if (!bundle) return <div className="text-muted-foreground text-sm">加载中…</div>;

  const llm = bundle.llm || {};
  const solver = llm.solver || {};
  const loop = llm.loop || {};
  const eff = llm.effective || {};
  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">模型（来自 vermilion 系统配置）</CardTitle>
          <CardDescription>
            不再单独配置模型：把 vermilion「系统配置 → LLM」当前激活的 profile 同步给 Heimdall 的 solver（Pi）和 loop（Claude Agent SDK）。
            改了 vermilion 的模型后回来点一下同步即可。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" disabled={busy} onClick={() => void syncModels()}>
              {busy ? "同步中…" : "从 vermilion 同步模型配置"}
            </Button>
            <span className="text-muted-foreground text-xs">
              solver: {solver.ANTHROPIC_MODEL?.value || solver.ANTHROPIC_MODEL?.set ? (solver.ANTHROPIC_MODEL?.value || "已设置") : "未设置"}
              {loop.HEIMDALL_LOOP_MODEL?.value ? ` · loop: ${loop.HEIMDALL_LOOP_MODEL.value}` : ""}
            </span>
          </div>
          {eff ? (
            <pre className="bg-muted/40 max-h-72 overflow-auto rounded p-2 text-xs">{JSON.stringify(eff, null, 2)}</pre>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Heimdall 设置（原始）</CardTitle>
          <CardDescription>调度 / 平台 / VPN 等原始设置数据</CardDescription>
        </CardHeader>
        <CardContent>
          <pre className="bg-muted/40 max-h-[500px] overflow-auto rounded p-2 text-xs">{JSON.stringify(bundle, null, 2).slice(0, 20000)}</pre>
        </CardContent>
      </Card>
    </div>
  );
}
