"use client";

import * as React from "react";

import {
  CircleXIcon,
  ExternalLinkIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { SecurityPluginJob, SecurityPluginsResponse, SecurityPluginStatus } from "@/lib/types";

const ACTIVE_JOB_STATES = ["installing", "starting", "stopping", "uninstalling"];

function jobActive(job?: SecurityPluginJob) {
  return Boolean(job && ACTIVE_JOB_STATES.includes(job.state));
}

function jobLabel(job?: SecurityPluginJob) {
  switch (job?.state) {
    case "installing":
      return "安装中";
    case "starting":
      return "启动中";
    case "stopping":
      return "停止中";
    case "uninstalling":
      return "卸载中";
    default:
      return "";
  }
}

function truncatedLog(log?: string) {
  if (!log) return "";
  const lines = log.replace(/\r\n/g, "\n").split("\n");
  return lines.slice(-100).join("\n");
}

function PluginPanel({
  item,
  dockerAvailable,
  pendingAction,
  onAction,
  onUninstall,
}: {
  item: SecurityPluginStatus;
  dockerAvailable: boolean;
  pendingAction: string;
  onAction: (item: SecurityPluginStatus, action: "install" | "start" | "stop") => void;
  onUninstall: (item: SecurityPluginStatus) => void;
}) {
  const activeJob = jobActive(item.job);
  const pending = pendingAction.startsWith(`${item.id}:`);
  const busy = activeJob || pending;
  const primaryAction: "install" | "start" | "stop" = !item.image_ready
    ? "install"
    : !item.running
      ? "start"
      : "stop";
  const primaryLabel = { install: "安装并启动", start: "启动", stop: "停止" }[primaryAction];
  const disabled = !dockerAvailable || busy || (primaryAction === "install" && !item.build_context_ready);
  const tone = item.running
    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
    : activeJob
      ? "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300"
      : item.installed
        ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
        : "border-border bg-muted/40 text-muted-foreground";
  const label = activeJob
    ? jobLabel(item.job)
    : item.running
      ? "运行中"
      : item.installed
        ? item.container_exists
          ? "已停止"
          : "已安装 / 未启动"
        : !dockerAvailable
          ? "Docker 不可用"
          : "未安装";
  const canUninstall = item.installed || item.mcp_registered || item.container_exists;
  const showJobPanel = activeJob || item.job?.state === "error";

  return (
    <div className="flex min-w-0 flex-col gap-3 rounded-lg border p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold">{item.name}</h3>
            <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium ${tone}`}>
              {activeJob && <Spinner data-icon="inline-start" />}
              {label}
            </span>
          </div>
          <p className="text-muted-foreground mt-1 text-xs leading-relaxed">{item.description}</p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {item.running && item.ui_url && (
            <Button asChild size="sm" variant="outline">
              <a href={item.ui_url} target="_blank" rel="noopener noreferrer">
                <ExternalLinkIcon /> 调用历史
              </a>
            </Button>
          )}
        </div>
      </div>

      <div className="grid gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-muted-foreground">MCP</span>
          {item.mcp_registered ? (
            <>
              <Badge variant={item.mcp_enabled ? "secondary" : "outline"}>
                {item.mcp_enabled ? "已启用" : "已停用"}
              </Badge>
              <span className="text-muted-foreground">{item.mcp_tools} 个工具</span>
            </>
          ) : (
            <span className="text-muted-foreground">未注册</span>
          )}
        </div>
        <div className="text-muted-foreground">
          端口 <code>127.0.0.1:{item.host_port}</code> · 默认仅 {item.agents.join(", ")} 可见
        </div>
        <div className="text-muted-foreground truncate" title={item.image}>
          镜像 <code>{item.image}</code>
        </div>
        <div className="text-muted-foreground">
          限额 {item.memory} / {item.cpus} CPU / pids {item.pids_limit}
        </div>
      </div>

      {!item.build_context_ready && (
        <p className="text-amber-700 dark:text-amber-300 text-xs">
          缺少构建上下文 <code>security-plugins/{item.id}</code>，暂时无法安装。
        </p>
      )}
      {item.license_note && (
        <p className="text-amber-700 dark:text-amber-300 text-[11px] leading-relaxed">{item.license_note}</p>
      )}

      {showJobPanel && item.job && (
        <div
          className={`rounded-md border px-3 py-2 text-xs ${
            item.job.state === "error"
              ? "border-destructive/30 bg-destructive/5 text-destructive"
              : "border-sky-500/30 bg-sky-500/5"
          }`}
        >
          <div className="flex items-center gap-2">
            {activeJob ? <Spinner data-icon="inline-start" /> : <CircleXIcon className="size-3.5" />}
            <span className="font-medium">{activeJob ? jobLabel(item.job) : "操作失败"}</span>
            <span className="min-w-0 break-words">{item.job.message}</span>
          </div>
          {item.job.log && (
            <details className="mt-2">
              <summary className="cursor-pointer">查看运行日志</summary>
              <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-background/70 p-2 font-mono text-[11px]">
                {truncatedLog(item.job.log)}
              </pre>
            </details>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" onClick={() => onAction(item, primaryAction)} disabled={disabled}>
          {busy && primaryAction !== "stop" ? <Spinner data-icon="inline-start" /> : null}
          {activeJob ? `${jobLabel(item.job)}…` : primaryLabel}
        </Button>
        {canUninstall && (
          <Button
            size="sm"
            variant="outline"
            className="text-destructive hover:text-destructive"
            disabled={!dockerAvailable || busy}
            onClick={() => onUninstall(item)}
          >
            卸载
          </Button>
        )}
        {item.running && item.mcp_registered && !item.mcp_enabled && (
          <span className="text-muted-foreground text-xs">可在「启动」后重新启用 MCP</span>
        )}
      </div>
    </div>
  );
}

export function SecurityPluginsCard() {
  const [data, setData] = React.useState<SecurityPluginsResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState("");
  const [pendingAction, setPendingAction] = React.useState("");
  const [uninstallTarget, setUninstallTarget] = React.useState<SecurityPluginStatus | null>(null);

  const load = React.useCallback(async (silent: boolean) => {
    if (!silent) setLoading(true);
    try {
      setData(await api.securityPlugins());
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  const anyBusy = Boolean(data?.items.some((item) => jobActive(item.job)));

  React.useEffect(() => {
    void load(false);
  }, [load]);

  React.useEffect(() => {
    if (!anyBusy) return;
    const timer = setInterval(() => void load(true), 2000);
    return () => clearInterval(timer);
  }, [anyBusy, load]);

  const refresh = async () => {
    setRefreshing(true);
    await load(true);
    setRefreshing(false);
  };

  const runAction = async (item: SecurityPluginStatus, action: "install" | "start" | "stop") => {
    setPendingAction(`${item.id}:${action}`);
    try {
      if (action === "install") {
        await api.installSecurityPlugin(item.id);
        toast.success(`${item.name} 开始安装：首次构建可能下载较大依赖，请稍候`);
      } else if (action === "start") {
        await api.startSecurityPlugin(item.id);
        toast.success(`${item.name} 开始启动`);
      } else {
        await api.stopSecurityPlugin(item.id);
        toast.success(`${item.name} 开始停止`);
      }
      await load(true);
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    } finally {
      setPendingAction("");
    }
  };

  const confirmUninstall = async () => {
    const target = uninstallTarget;
    if (!target) return;
    setPendingAction(`${target.id}:uninstall`);
    setUninstallTarget(null);
    try {
      await api.uninstallSecurityPlugin(target.id);
      toast.success(`${target.name} 开始卸载`);
      await load(true);
    } catch (e) {
      toast.error("卸载失败：" + (e as Error).message);
    } finally {
      setPendingAction("");
    }
  };

  return (
    <>
      <Card id="security-tools" className="mb-4 scroll-mt-24 break-inside-avoid md:mb-6">
        <CardHeader className="flex-row flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" /> 安全 MCP 工具包（可选）
            </CardTitle>
            <CardDescription className="max-w-3xl">
              Java Chains 与 MemShellParty 仅在你点击安装时构建/启动；未安装不会自动拉取，也不影响核心服务。容器只绑定{" "}
              <code>127.0.0.1</code>，启动后自动注册 HTTP MCP（默认仅 <code>worker</code> 可见）。首次安装需构建镜像并下载较大依赖，可能耗时数分钟。
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {data?.docker_available && (
              <Badge variant="outline" className="text-[10px] font-normal">
                Docker {data.docker_version}
              </Badge>
            )}
            <Button size="sm" variant="outline" onClick={() => void refresh()} disabled={refreshing}>
              {refreshing ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon />}
              刷新
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {error && (
            <Alert variant="destructive">
              <TriangleAlertIcon />
              <AlertDescription>工具包状态读取失败：{error}</AlertDescription>
            </Alert>
          )}
          {data && !data.docker_available && (
            <Alert variant="destructive">
              <TriangleAlertIcon />
              <AlertDescription>
                Docker 当前不可用：{data.docker_error || "请启动 Docker Desktop 后刷新"}。工具包无法安装或启停，已有容器状态不受影响。
              </AlertDescription>
            </Alert>
          )}

          {loading && !data ? (
            <div className="text-muted-foreground flex items-center justify-center gap-2 py-8 text-sm">
              <Spinner /> 正在读取工具包状态…
            </div>
          ) : data ? (
            <div className="grid gap-4 xl:grid-cols-2">
              {data.items.map((item) => (
                <PluginPanel
                  key={item.id}
                  item={item}
                  dockerAvailable={data.docker_available}
                  pendingAction={pendingAction}
                  onAction={(current, action) => void runAction(current, action)}
                  onUninstall={setUninstallTarget}
                />
              ))}
            </div>
          ) : null}

          <Alert>
            <TriangleAlertIcon />
            <AlertDescription className="text-xs leading-relaxed">
              这些工具会生成攻击载荷，仅限已获得授权的测试与安全研究。卸载会删除容器、MCP 配置和本地镜像，但不会删除{" "}
              <code>data/security-plugins</code> 下的调用历史与产物；请按数据敏感级别自行清理。MCP 默认只开放给 worker，可在 MCP 页面调整可见性。
            </AlertDescription>
          </Alert>
        </CardContent>
      </Card>

      <AlertDialog open={Boolean(uninstallTarget)} onOpenChange={(open) => !open && setUninstallTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>卸载 {uninstallTarget?.name}？</AlertDialogTitle>
            <AlertDialogDescription>
              将停止并删除容器、移除名为 <code>{uninstallTarget?.mcp_name}</code> 的 MCP 配置，并尝试删除本地镜像。调用历史与产物目录会保留。
              此操作不会影响其他插件或 vermilion 核心服务。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={pendingAction.endsWith(":uninstall")}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={pendingAction.endsWith(":uninstall")}
              onClick={(event) => {
                event.preventDefault();
                void confirmUninstall();
              }}
            >
              {pendingAction.endsWith(":uninstall") ? "卸载中…" : "确认卸载"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
