"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CircleXIcon,
  FileTextIcon,
  HistoryIcon,
  PencilIcon,
  ShieldCheckIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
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
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  Finding,
  FindingCVSS,
  FindingPOC,
  FindingReviewEvent,
  FindingReviews,
  Severity,
} from "@/lib/types";
import { statusMeta } from "@/lib/status";
import { cn } from "@/lib/utils";

const REVIEW_LABEL: Record<string, string> = {
  unreviewed: "未复核",
  ai_confirmed: "AI 已确认",
  ai_needs_more_evidence: "AI 需补充证据",
  ai_not_reproducible: "AI 未能复现",
  operator_confirmed: "人工已确认",
  operator_disputed: "人工有异议",
  operator_needs_more_evidence: "人工需补充证据",
};

const SOURCE_LABEL: Record<string, string> = {
  agent: "Agent",
  model: "独立模型",
  operator: "操作员",
  system: "系统",
};

const ACTION_LABEL: Record<string, string> = {
  submitted: "登记漏洞",
  evidence_merged: "合并证据",
  evidence_updated: "更新 POC / CVSS",
  ai_review: "独立 AI 复核",
  operator_review: "人工复核",
  trashed: "移入回收站",
  restored: "从回收站恢复",
};

const VERDICT_LABEL: Record<string, string> = {
  confirmed: "确认成立",
  disputed: "标记争议",
  needs_more_evidence: "需补充证据",
  not_reproducible: "未能复现",
};

const EMPTY_POC: FindingPOC = {
  filename: "",
  script: "",
  command: "",
  success_criteria: "",
  actual_output: "",
};

type OperatorVerdict = "confirmed" | "disputed" | "needs_more_evidence";

function fmtTime(ts?: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString("zh-CN");
}

function severityLabel(value?: string) {
  if (!value) return "—";
  return statusMeta("severity", value).label;
}

function CodeBlock({ children, maxHeight = "max-h-72" }: { children?: string; maxHeight?: string }) {
  return (
    <pre
      className={cn(
        "font-mono text-xs leading-relaxed whitespace-pre-wrap rounded-md bg-muted px-3 py-2",
        maxHeight,
        "overflow-auto break-words",
      )}
    >
      {children || "（空）"}
    </pre>
  );
}

function FieldBlock({
  label,
  children,
  hint,
}: {
  label: string;
  children: React.ReactNode;
  hint?: string;
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <Label>{label}</Label>
      {children}
      {hint && <p className="text-muted-foreground text-xs">{hint}</p>}
    </div>
  );
}

function ReviewEventRow({ event }: { event: FindingReviewEvent }) {
  const isAI = event.source === "model";
  const isOperator = event.source === "operator";
  const hasSuggestion = isAI && (event.severity || event.cvss_vector || event.verdict);
  return (
    <div className="flex gap-3 py-2.5">
      <div
        className={cn(
          "mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-full border",
          isAI ? "border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-400" : "",
          isOperator ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400" : "",
          !isAI && !isOperator ? "border-border bg-muted/40 text-muted-foreground" : "",
        )}
      >
        {isOperator ? (
          <ShieldCheckIcon className="size-3.5" />
        ) : isAI ? (
          <CheckCircle2Icon className="size-3.5" />
        ) : event.action === "trashed" ? (
          <TriangleAlertIcon className="size-3.5" />
        ) : (
          <FileTextIcon className="size-3.5" />
        )}
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-sm font-medium">{ACTION_LABEL[event.action] || event.action}</span>
          <Badge variant="outline" className="text-[10px] font-normal">
            {SOURCE_LABEL[event.source] || event.source}
          </Badge>
          {event.verdict && (
            <Badge variant={event.verdict === "confirmed" ? "secondary" : "outline"} className="text-[10px] font-normal">
              {event.verdict === "confirmed" ? "确认成立" : VERDICT_LABEL[event.verdict] || event.verdict}
            </Badge>
          )}
          {hasSuggestion && event.source === "model" && (
            <Badge variant="outline" className="text-[10px] font-normal">
              建议
            </Badge>
          )}
        </div>
        <div className="text-muted-foreground mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
          <span>{fmtTime(event.created_at)}</span>
          {event.actor && <span>· {event.actor}</span>}
          {event.severity && <span>· 建议等级 {severityLabel(event.severity)}</span>}
          {event.cvss_vector && (
            <span>
              · CVSS {Number(event.cvss_score || 0).toFixed(1)} {event.cvss_vector}
            </span>
          )}
        </div>
        {event.comment && (
          <p className="mt-1.5 text-sm leading-relaxed whitespace-pre-wrap text-foreground/90">{event.comment}</p>
        )}
      </div>
    </div>
  );
}

export function FindingEvidencePanel({
  findingId,
  finding,
  readOnly = false,
  onChanged,
}: {
  findingId: string;
  finding: Finding;
  readOnly?: boolean;
  onChanged: () => void;
}) {
  const [reviews, setReviews] = React.useState<FindingReviews | null>(null);
  const [loadingReviews, setLoadingReviews] = React.useState(true);
  const [reviewsError, setReviewsError] = React.useState("");
  const [editOpen, setEditOpen] = React.useState(false);
  const [reviewOpen, setReviewOpen] = React.useState(false);
  const [pocForm, setPocForm] = React.useState<FindingPOC>(EMPTY_POC);
  const [cvssScore, setCvssScore] = React.useState("");
  const [cvssVector, setCvssVector] = React.useState("");
  const [editComment, setEditComment] = React.useState("");
  const [savingEvidence, setSavingEvidence] = React.useState(false);
  const [aiBusy, setAiBusy] = React.useState(false);
  const [adoptBusy, setAdoptBusy] = React.useState(false);
  const [operatorVerdict, setOperatorVerdict] = React.useState<OperatorVerdict>("confirmed");
  const [reviewComment, setReviewComment] = React.useState("");
  const [savingReview, setSavingReview] = React.useState(false);

  const loadReviews = React.useCallback(async () => {
    if (!findingId) return;
    setLoadingReviews(true);
    try {
      const next = await api.findingReviews(findingId);
      setReviews(next);
      setReviewsError("");
    } catch (e) {
      setReviewsError((e as Error).message);
    } finally {
      setLoadingReviews(false);
    }
  }, [findingId]);

  React.useEffect(() => {
    setReviews(null);
    setReviewsError("");
    void loadReviews();
  }, [loadReviews]);

  React.useEffect(() => {
    // A changed review status means an action just completed; refresh the
    // timeline even if the parent cached the previous events.
    void loadReviews();
  }, [finding.review_status, loadReviews]);

  React.useEffect(() => {
    setEditOpen(false);
    setReviewOpen(false);
    setEditComment("");
    setReviewComment("");
    setPocForm(EMPTY_POC);
    setCvssScore("");
    setCvssVector("");
  }, [findingId]);

  const reviewStatus = reviews?.review_status || finding.review_status || "unreviewed";
  const latestAI = React.useMemo(
    () =>
      reviews?.events.find(
        (event) => event.source === "model" && event.action === "ai_review" && (event.severity || event.cvss_vector),
      ),
    [reviews],
  );

  const pocComplete = Boolean(
    finding.poc_complete &&
      finding.poc?.script?.trim() &&
      finding.poc?.command?.trim() &&
      finding.poc?.success_criteria?.trim() &&
      finding.poc?.actual_output?.trim(),
  );

  const openEdit = () => {
    setPocForm({
      filename: finding.poc?.filename || "",
      script: finding.poc?.script || "",
      command: finding.poc?.command || "",
      success_criteria: finding.poc?.success_criteria || "",
      actual_output: finding.poc?.actual_output || "",
    });
    setCvssScore(finding.cvss?.vector || finding.cvss?.score ? String(finding.cvss?.score ?? "") : "");
    setCvssVector(finding.cvss?.vector || "");
    setEditComment("");
    setEditOpen(true);
  };

  const saveEvidence = async () => {
    const nextPOC: FindingPOC = {
      filename: pocForm.filename.trim(),
      script: pocForm.script.trim(),
      command: pocForm.command.trim(),
      success_criteria: pocForm.success_criteria.trim(),
      actual_output: pocForm.actual_output.trim(),
    };
    if (!nextPOC.script || !nextPOC.command || !nextPOC.success_criteria || !nextPOC.actual_output) {
      toast.error("POC 需要填写复现脚本/步骤、命令、成功判定和实际输出");
      return;
    }
    const score = Number(cvssScore);
    if (!cvssScore.trim() || !Number.isFinite(score) || score < 0 || score > 10) {
      toast.error("CVSS 评分必须是 0 到 10 之间的数字");
      return;
    }
    if (!cvssVector.trim()) {
      toast.error("请填写 CVSS 向量（CVSS 4.0 或 3.x）");
      return;
    }
    setSavingEvidence(true);
    try {
      await api.updateFindingEvidence(findingId, {
        poc: nextPOC,
        cvss: { score, vector: cvssVector.trim() },
        comment: editComment.trim(),
      });
      setEditOpen(false);
      toast.success("POC 与 CVSS 已保存");
      await loadReviews();
      onChanged();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSavingEvidence(false);
    }
  };

  const runAIReview = async () => {
    if (!pocComplete) {
      toast.error("请先补充完整的结构化 POC，再运行独立复核");
      return;
    }
    setAiBusy(true);
    try {
      const result = await api.aiReviewFinding(findingId);
      const verdict = VERDICT_LABEL[result.review.verdict || ""] || result.review.verdict || "已完成";
      toast.success(`独立 AI 复核：${verdict}`);
      await loadReviews();
      onChanged();
    } catch (e) {
      toast.error("独立复核失败：" + (e as Error).message);
    } finally {
      setAiBusy(false);
    }
  };

  const adoptAISuggestion = async () => {
    if (!latestAI) return;
    const suggestedSeverity = latestAI.severity || "";
    const suggestedCVSS: FindingCVSS | null =
      latestAI.cvss_vector && Number.isFinite(Number(latestAI.cvss_score))
        ? { score: Number(latestAI.cvss_score), vector: latestAI.cvss_vector }
        : null;
    const severityChanged = Boolean(suggestedSeverity && suggestedSeverity !== finding.severity);
    if (!severityChanged && !suggestedCVSS) {
      toast.info("AI 建议与当前提交一致，没有需要采纳的变更");
      return;
    }
    setAdoptBusy(true);
    try {
      if (severityChanged && suggestedSeverity) {
        await api.setFindingSeverity(findingId, suggestedSeverity as Severity);
      }
      if (suggestedCVSS) {
        await api.updateFindingEvidence(findingId, {
          cvss: suggestedCVSS,
          comment: "采纳独立 AI 复核建议",
        });
      }
      toast.success("已采纳 AI 建议，请再完成人工复核确认");
      await loadReviews();
      onChanged();
    } catch (e) {
      toast.error("采纳建议失败：" + (e as Error).message);
    } finally {
      setAdoptBusy(false);
    }
  };

  const submitOperatorReview = async () => {
    const comment = reviewComment.trim();
    if (operatorVerdict !== "confirmed" && !comment) {
      toast.error("标记争议或需要补充证据时，请填写复核说明");
      return;
    }
    setSavingReview(true);
    try {
      await api.reviewFinding(findingId, operatorVerdict, comment);
      setReviewOpen(false);
      setReviewComment("");
      toast.success("人工复核记录已保存");
      await loadReviews();
      onChanged();
    } catch (e) {
      toast.error("人工复核失败：" + (e as Error).message);
    } finally {
      setSavingReview(false);
    }
  };

  const originalDifferent =
    Boolean(finding.original_severity && finding.original_severity !== finding.severity) ||
    Boolean(
      finding.original_cvss_vector &&
        (finding.original_cvss_vector !== finding.cvss?.vector ||
          Number(finding.original_cvss_score || 0) !== Number(finding.cvss?.score || 0)),
    );

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex-row flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheckIcon className="size-4" /> 证据闭环（POC / CVSS）
            </CardTitle>
            <p className="text-muted-foreground text-xs">
              结构化复现证据、CVSS、独立模型复核与人工复核共同构成漏洞证据链。
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {!readOnly && (
              <Button size="sm" variant="outline" onClick={openEdit}>
                <PencilIcon /> 编辑 POC / CVSS
              </Button>
            )}
            {!readOnly && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => void runAIReview()}
                disabled={aiBusy || !pocComplete}
                title={!pocComplete ? "先补充完整 POC 才能运行独立复核" : undefined}
              >
                {aiBusy ? <Spinner data-icon="inline-start" /> : <ShieldCheckIcon />}
                {aiBusy ? "复核中…" : "独立 AI 复核"}
              </Button>
            )}
            {!readOnly && (
              <Button size="sm" variant="outline" onClick={() => setReviewOpen(true)}>
                <CheckCircle2Icon /> 人工复核
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {!pocComplete && (
            <Alert>
              <TriangleAlertIcon />
              <AlertDescription>
                {readOnly
                  ? "该漏洞尚未提交完整的结构化 POC，仍可查看已有证据。"
                  : "该漏洞尚未提交完整的结构化 POC。请补充复现脚本/步骤、命令、成功判定和实际输出；系统开关开启时，新漏洞必须提供这些内容。"}
              </AlertDescription>
            </Alert>
          )}
          <div className="grid gap-x-8 gap-y-3 rounded-md border bg-muted/20 p-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <div className="text-muted-foreground text-xs">当前严重等级</div>
              <div className="mt-0.5 flex items-center gap-2">
                <Badge variant="outline">{severityLabel(finding.severity)}</Badge>
                {finding.original_severity && finding.original_severity !== finding.severity && (
                  <span className="text-muted-foreground text-xs">原始提交：{severityLabel(finding.original_severity)}</span>
                )}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">CVSS</div>
              <div className="mt-0.5 flex flex-wrap items-center gap-2">
                {finding.cvss?.vector ? (
                  <>
                    <Badge variant="outline">{Number(finding.cvss.score || 0).toFixed(1)}</Badge>
                    <code className="text-[11px] break-all">{finding.cvss.vector}</code>
                  </>
                ) : (
                  <span className="text-muted-foreground">未评分</span>
                )}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">POC 完整性</div>
              <div className="mt-0.5">
                {pocComplete ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2Icon className="size-3.5" /> 完整
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                    <CircleXIcon className="size-3.5" /> 缺失
                  </span>
                )}
              </div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">复核状态</div>
              <div className="mt-0.5 flex flex-wrap items-center gap-2">
                <Badge variant={reviewStatus === "unreviewed" ? "outline" : "secondary"}>
                  {REVIEW_LABEL[reviewStatus] || reviewStatus}
                </Badge>
                {reviews?.reviewed_at && (
                  <span className="text-muted-foreground text-[11px]">{fmtTime(reviews.reviewed_at)}</span>
                )}
              </div>
            </div>
          </div>

          {originalDifferent && (
            <div className="text-muted-foreground text-xs leading-relaxed">
              原始提交：等级 {severityLabel(finding.original_severity || finding.severity)}
              {finding.original_cvss_vector
                ? ` · CVSS ${Number(finding.original_cvss_score || 0).toFixed(1)} ${finding.original_cvss_vector}`
                : " · CVSS 未评分"}
              。原始提交值会保留，操作员采纳复核建议不会覆盖该记录。
            </div>
          )}

          {latestAI && !readOnly && (
            <Alert>
              <ShieldCheckIcon />
              <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm">
                  最近一次独立 AI 复核建议：
                  {latestAI.verdict ? `${VERDICT_LABEL[latestAI.verdict] || latestAI.verdict} · ` : ""}
                  {latestAI.severity ? `等级 ${severityLabel(latestAI.severity)}` : "等级未给出"}
                  {latestAI.cvss_vector
                    ? ` · CVSS ${Number(latestAI.cvss_score || 0).toFixed(1)} ${latestAI.cvss_vector}`
                    : ""}
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={adoptBusy || (!latestAI.severity && !latestAI.cvss_vector)}
                  onClick={() => void adoptAISuggestion()}
                >
                  {adoptBusy ? <Spinner data-icon="inline-start" /> : null}
                  采纳建议
                </Button>
              </AlertDescription>
            </Alert>
          )}

          <div className="grid gap-4 lg:grid-cols-2">
            <div className="flex flex-col gap-3 rounded-md border p-3">
              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">复现命令与判定</div>
              <div>
                <div className="text-muted-foreground mb-1 text-xs">文件名</div>
                <code className="text-xs">{finding.poc?.filename || "—"}</code>
              </div>
              <div>
                <div className="text-muted-foreground mb-1 text-xs">复现命令</div>
                <CodeBlock>{finding.poc?.command}</CodeBlock>
              </div>
              <div>
                <div className="text-muted-foreground mb-1 text-xs">成功判定</div>
                <p className="text-sm leading-relaxed whitespace-pre-wrap">
                  {finding.poc?.success_criteria || "—"}
                </p>
              </div>
            </div>
            <div className="flex flex-col gap-3 rounded-md border p-3">
              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">复现脚本 / 步骤</div>
              <CodeBlock maxHeight="max-h-80">{finding.poc?.script}</CodeBlock>
              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">实际输出</div>
              <CodeBlock maxHeight="max-h-80">{finding.poc?.actual_output}</CodeBlock>
            </div>
          </div>

          <div>
            <div className="text-muted-foreground mb-1 text-xs">原始文字证据（兼容旧记录）</div>
            <CodeBlock maxHeight="max-h-80">{finding.evidence}</CodeBlock>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <HistoryIcon className="size-4" /> 复核时间线
          </CardTitle>
          <span className="text-muted-foreground text-xs">
            {loadingReviews ? "加载中…" : `${reviews?.events.length ?? 0} 条记录`}
          </span>
        </CardHeader>
        <CardContent>
          {reviewsError ? (
            <Alert variant="destructive">
              <AlertDescription>复核时间线加载失败：{reviewsError}</AlertDescription>
            </Alert>
          ) : loadingReviews && !reviews ? (
            <div className="flex items-center justify-center gap-2 py-8 text-muted-foreground text-sm">
              <Spinner /> 加载中…
            </div>
          ) : reviews && reviews.events.length > 0 ? (
            <div className="divide-y">
              {reviews.events.map((event) => (
                <ReviewEventRow key={event.id} event={event} />
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground py-6 text-center text-sm">暂无复核记录。</p>
          )}
        </CardContent>
      </Card>

      <Dialog open={editOpen} onOpenChange={setEditOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>编辑 POC / CVSS</DialogTitle>
            <DialogDescription>
              保存后会新增一条 POC / CVSS 复核记录，并使已生成的详细报告标记为待更新。POC
              的脚本、命令、成功判定和实际输出为必填项。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4">
            <div className="grid gap-4 sm:grid-cols-[1fr_12rem]">
              <FieldBlock label="JSON / 脚本文件名（可选）">
                <Input
                  value={pocForm.filename}
                  onChange={(event) => setPocForm((current) => ({ ...current, filename: event.target.value }))}
                  placeholder="例如 repro.py"
                />
              </FieldBlock>
              <FieldBlock label="CVSS 评分（0-10）">
                <Input
                  type="number"
                  min={0}
                  max={10}
                  step={0.1}
                  value={cvssScore}
                  onChange={(event) => setCvssScore(event.target.value)}
                  placeholder="8.1"
                />
              </FieldBlock>
            </div>
            <FieldBlock label="CVSS 向量">
              <Input
                value={cvssVector}
                onChange={(event) => setCvssVector(event.target.value)}
                placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"
              />
            </FieldBlock>
            <FieldBlock label="复现命令" hint="实际执行或发送的命令；可多行。">
              <Textarea
                value={pocForm.command}
                onChange={(event) => setPocForm((current) => ({ ...current, command: event.target.value }))}
                placeholder="curl -sS ..."
                className="min-h-24 font-mono text-xs"
              />
            </FieldBlock>
            <FieldBlock label="成功判定" hint="什么现象可以判定漏洞复现成功。">
              <Textarea
                value={pocForm.success_criteria}
                onChange={(event) =>
                  setPocForm((current) => ({ ...current, success_criteria: event.target.value }))
                }
                placeholder="响应体包含 ...，或命令返回 root ..."
                className="min-h-20"
              />
            </FieldBlock>
            <FieldBlock label="复现脚本 / 完整步骤" hint="脚本正文或按顺序编号的复现步骤。">
              <Textarea
                value={pocForm.script}
                onChange={(event) => setPocForm((current) => ({ ...current, script: event.target.value }))}
                placeholder="1. ...&#10;2. ..."
                className="min-h-40 font-mono text-xs"
              />
            </FieldBlock>
            <FieldBlock label="实际输出" hint="必须是本次实际运行得到的结果，不要编造。">
              <Textarea
                value={pocForm.actual_output}
                onChange={(event) =>
                  setPocForm((current) => ({ ...current, actual_output: event.target.value }))
                }
                placeholder="实际成功输出片段..."
                className="min-h-40 font-mono text-xs"
              />
            </FieldBlock>
            <FieldBlock label="修改说明（可选）">
              <Input
                value={editComment}
                onChange={(event) => setEditComment(event.target.value)}
                placeholder="例如：补充复现输出 / 修正 CVSS 向量"
              />
            </FieldBlock>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditOpen(false)} disabled={savingEvidence}>
              取消
            </Button>
            <Button onClick={() => void saveEvidence()} disabled={savingEvidence}>
              {savingEvidence && <Spinner data-icon="inline-start" />}
              保存 POC / CVSS
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={reviewOpen} onOpenChange={setReviewOpen}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>人工复核</DialogTitle>
            <DialogDescription>
              人工复核结论会进入时间线并更新复核状态，但不会自动改变漏洞等级或 CVSS；如需调整，请使用“编辑 POC /
              CVSS”和严重等级下拉框。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4">
            <FieldBlock label="复核结论">
              <Select value={operatorVerdict} onValueChange={(value) => setOperatorVerdict(value as OperatorVerdict)}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="confirmed">确认漏洞成立</SelectItem>
                  <SelectItem value="disputed">标记为有争议</SelectItem>
                  <SelectItem value="needs_more_evidence">需要补充证据</SelectItem>
                </SelectContent>
              </Select>
            </FieldBlock>
            <FieldBlock
              label="复核说明"
              hint={operatorVerdict === "confirmed" ? "可选。" : "标记争议或需要补充证据时为必填。"}
            >
              <Textarea
                value={reviewComment}
                onChange={(event) => setReviewComment(event.target.value)}
                placeholder="说明复核依据、需要补充的证据或争议点"
                className="min-h-28"
              />
            </FieldBlock>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setReviewOpen(false)} disabled={savingReview}>
              取消
            </Button>
            <Button onClick={() => void submitOperatorReview()} disabled={savingReview}>
              {savingReview && <Spinner data-icon="inline-start" />}
              保存人工复核
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
