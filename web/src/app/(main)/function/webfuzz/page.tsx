"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CircleXIcon,
  ExternalLinkIcon,
  FileTextIcon,
  HistoryIcon,
  Network,
  RefreshCwIcon,
  SendIcon,
  ShieldCheckIcon,
  TerminalIcon,
  TriangleAlertIcon,
} from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import type { WebFuzzStatus } from "@/lib/types";

function StatusPill({
  tone,
  children,
}: {
  tone: "ok" | "warn" | "muted";
  children: React.ReactNode;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium",
        tone === "ok" && "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
        tone === "warn" && "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
        tone === "muted" && "border-border bg-muted/40 text-muted-foreground",
      )}
    >
      {children}
    </span>
  );
}

function InfoRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-2 border-b py-2 last:border-b-0">
      <span className="text-muted-foreground text-xs">{label}</span>
      <div className="min-w-0 text-right text-sm">{children}</div>
    </div>
  );
}

export default function WebFuzzPage() {
  const [status, setStatus] = React.useState<WebFuzzStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async (silent: boolean) => {
    if (!silent) setLoading(true);
    try {
      setStatus(await api.webfuzzStatus());
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load(false);
    const timer = setInterval(() => void load(true), 10000);
    return () => clearInterval(timer);
  }, [load]);

  const refresh = async () => {
    setRefreshing(true);
    await load(true);
    setRefreshing(false);
  };

  const running = Boolean(status?.running);
  const installed = Boolean(status?.installed);
  const configured = Boolean(status?.configured);
  const tone: "ok" | "warn" | "muted" = running ? "ok" : configured || installed ? "warn" : "muted";

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="flex items-center gap-2 text-2xl font-semibold tracking-tight">
              <SendIcon className="size-6" /> WebFuzz
            </h1>
            <Badge variant="outline">replayd sidecar</Badge>
            {status?.version && <Badge variant="secondary">{status.version}</Badge>}
          </div>
          <p className="text-muted-foreground mt-1 max-w-4xl text-sm">
            vermilion 内置的 HTTP 手动测试工作台：字节级保真 Repeater、HTTPS MITM 抓包、JS 请求/响应钩子、历史检索、证据截图，以及供
            Agent 使用的 HTTP MCP。由本机回环地址上的 replayd 提供。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <StatusPill tone={tone}>
            {running ? (
              <>
                <CheckCircle2Icon className="size-3.5" /> 运行中
              </>
            ) : installed || configured ? (
              <>
                <TriangleAlertIcon className="size-3.5" /> 未运行
              </>
            ) : (
              <>
                <CircleXIcon className="size-3.5" /> 未安装
              </>
            )}
          </StatusPill>
          <Button size="sm" variant="outline" onClick={() => void refresh()} disabled={refreshing}>
            {refreshing ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon />}
            刷新状态
          </Button>
        </div>
      </div>

      {error && (
        <Alert variant="destructive">
          <TriangleAlertIcon />
          <AlertDescription>WebFuzz 状态读取失败：{error}</AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader className="flex-row flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <CardTitle className="flex items-center gap-2 text-base">
              {running ? <CheckCircle2Icon className="size-4 text-emerald-500" /> : <TriangleAlertIcon className="size-4 text-amber-500" />}
              {running ? "replayd 已就绪" : "WebFuzz 尚未运行"}
            </CardTitle>
            <CardDescription className="max-w-3xl">
              {running
                ? "工作台、抓包代理和 MCP 已可用。点击右侧按钮会在新标签页打开 replayd 独立界面；首次访问通过一次性 token 换取会话 Cookie，之后地址栏不再带 token。"
                : installed
                  ? "已检测到 webfuzz/replayd.exe，但本机旁挂进程没有响应。请通过 启动.bat 启动或重启本地工具；若仍失败，查看 data/replayd 下的日志。"
                  : "未检测到 webfuzz/replayd.exe。请确认完整部署包含 webfuzz 目录，并通过 启动.bat 启动本地工具。"}
            </CardDescription>
          </div>
          {running && status && (
            <Button asChild size="lg">
              <a href={status.open_url} target="_blank" rel="noopener noreferrer">
                <ExternalLinkIcon /> 打开 WebFuzz 工作台
              </a>
            </Button>
          )}
        </CardHeader>
        <CardContent className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(22rem,0.8fr)]">
          <div className="flex flex-col gap-3">
            {running && status ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-muted-foreground text-xs">控制台</span>
                  <code className="rounded bg-muted px-2 py-0.5 text-xs">{status.url}</code>
                </div>
                {status.proxy && (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-muted-foreground text-xs">MITM 代理</span>
                    {status.proxy.running ? (
                      <code className="rounded bg-muted px-2 py-0.5 text-xs">{status.proxy.listen}</code>
                    ) : (
                      <StatusPill tone="warn">代理未启动，可在 replayd 页面启动</StatusPill>
                    )}
                    {status.proxy.ca_ready && <Badge variant="outline">本地 CA 已就绪</Badge>}
                  </div>
                )}
                <p className="text-muted-foreground text-xs leading-relaxed">
                  新标签打开是为了让 replayd 的根路径资源、WebSocket 事件流和内置截图页保持原样。不要在公共电脑上保留带 token 的书签；
                  正常访问后地址栏只保留干净的 replayd 地址。
                </p>
              </>
            ) : (
              <div className="flex flex-col gap-3 rounded-md border border-dashed p-4 text-sm">
                <p className="font-medium">启动方式</p>
                <ol className="text-muted-foreground list-decimal space-y-1.5 pl-5 text-xs leading-relaxed">
                  <li>确认 <code>webfuzz\replayd.exe</code> 和 <code>webfuzz\ensure-webfuzz.ps1</code> 存在。</li>
                  <li>通过根目录 <code>启动.bat</code> 启动本地工具；脚本会自动选择空闲回环端口并拉起 replayd。</li>
                  <li>刷新本页，看到「运行中」后点击「打开 WebFuzz 工作台」。</li>
                </ol>
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              <Badge variant="outline">仅监听 127.0.0.1</Badge>
              <Badge variant="outline">MIT 许可</Badge>
              <Badge variant="outline">独立回环 origin</Badge>
            </div>
          </div>

          <div className="rounded-md border bg-muted/20 px-3">
            <InfoRow label="旁挂状态">
              {running ? "运行中" : installed ? "已安装 / 未运行" : "未检测到"}
            </InfoRow>
            <InfoRow label="MCP 注册">
              {status?.mcp?.registered ? (
                <span>
                  {status.mcp.tools} 个工具 · {status.mcp.enabled ? "已启用" : "已停用"}
                </span>
              ) : (
                <span className="text-muted-foreground">未注册</span>
              )}
            </InfoRow>
            <InfoRow label="默认 Agent 可见性">
              <span className="text-muted-foreground">worker（可在 MCP 页调整）</span>
            </InfoRow>
            <InfoRow label="抓包/历史">
              {running ? (
                <span>{status?.flow_count ?? 0} 条流量记录</span>
              ) : (
                <span className="text-muted-foreground">—</span>
              )}
            </InfoRow>
            <InfoRow label="版本">
              <span className="text-muted-foreground">{status?.version || "—"}</span>
            </InfoRow>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card>
          <CardHeader className="gap-1">
            <CardTitle className="flex items-center gap-2 text-sm">
              <SendIcon className="size-4" /> 字节保真 Repeater
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs leading-relaxed">
            按原始字节发送 HTTP 请求，保留 header 顺序、大小写、重复头、畸形 Content-Length 与手工 chunked；响应对照 Pretty /
            Raw / Hex。
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="gap-1">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Network className="size-4" /> HTTPS MITM 抓包
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs leading-relaxed">
            本机 CA、HTTPS 解密、WebSocket 隧道、bypass 规则与实时事件流；适合定位参数、Cookie、JSON 与 WAF 行为。
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="gap-1">
            <CardTitle className="flex items-center gap-2 text-sm">
              <TerminalIcon className="size-4" /> JS 请求/响应钩子
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs leading-relaxed">
            在 onRequest / onResponse / onAssert 中读写 headers 与 body，支持签名、AES/HMAC 等辅助与试跑记录。
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="gap-1">
            <CardTitle className="flex items-center gap-2 text-sm">
              <HistoryIcon className="size-4" /> 历史与取证
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs leading-relaxed">
            历史检索、请求重放、截图取证与高亮；Agent 也可用 replayd MCP 的 replay_request、list_flows、capture_repeater 等工具。
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheckIcon className="size-4" /> 使用约定
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground flex flex-col gap-2 text-xs leading-relaxed">
            <p>只对已获得明确授权的目标使用 WebFuzz 与 MITM 抓包；不要用回放去测试范围外的地址。</p>
            <p>
              抓 HTTPS 前在浏览器中导入 replayd 界面提供的本地 CA；用完后可按需在 replayd 中重置或移除。抓包历史与响应正文可能包含
              Cookie、Token 和敏感数据，请及时清理。
            </p>
            <p>
              token、CA 私钥与抓包数据库保存在本机 <code>webfuzz</code> 与 <code>data</code> 下，不会随仓库提交；请限制本机其他用户读取。
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <FileTextIcon className="size-4" /> Agent 使用方式
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground flex flex-col gap-2 text-xs leading-relaxed">
            <p>
              通过 <code>启动.bat</code> 启动时，vermilion 会根据 <code>webfuzz\url.txt</code> 与 <code>token.txt</code> 自动注册名为{" "}
              <code>replayd</code> 的 HTTP MCP，Bearer 密钥以环境变量引用，不写入数据库，并默认只授予 <code>worker</code> 可见。
            </p>
            <p>
              MCP 端点使用回环地址的 <code>/mcp</code>，支持 JSON-RPC 2.0；当前工具为 replay_request、list_flows、get_flow、
              capture_repeater、render_url、render_status。
            </p>
            <p>如果已在 MCP 页面修改可见性或停用该服务，后续启动不会覆盖你的选择。</p>
          </CardContent>
        </Card>
      </div>

      {loading && !status && (
        <div className="text-muted-foreground flex items-center justify-center gap-2 py-10 text-sm">
          <Spinner /> 正在读取 WebFuzz 状态…
        </div>
      )}
    </div>
  );
}
