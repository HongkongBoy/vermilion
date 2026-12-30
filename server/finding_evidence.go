// finding_evidence.go：漏洞证据闭环的 HTTP 接口。
// 提供复核时间线、POC/CVSS 更新、独立模型复核、人工复核与回收站恢复。
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"norma/llm"
	"vermilion/db"
)

const findingEvidenceUpdateMaxComment = 4000

// findingEvidenceActor is the local console operator identity. The product
// currently has a single admin account, so every UI write is attributed to the
// operator while model writes use source=model and agent writes source=agent.
func findingEvidenceActor(_ *http.Request) string { return "operator" }

func findingReviewEventDTO(ev db.FindingReviewEvent) db.FindingReviewEvent {
	return ev
}

// listFindingReviews returns the newest-first evidence/review timeline.
func (s *Server) listFindingReviews(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	events, err := s.m.pg.ListFindingReviewEvents(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]db.FindingReviewEvent, 0, len(events))
	for _, ev := range events {
		out = append(out, findingReviewEventDTO(ev))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"review_status": f.ReviewStatus,
		"reviewed_at":   findingTimeString(f.ReviewedAt),
		"reviewed_by":   f.ReviewedBy,
		"events":        out,
	})
}

// updateFindingEvidence saves an operator's structured POC/CVSS correction.
// POC/CVSS changes bump evidence_version, so generated detailed reports become
// stale until regenerated.
func (s *Server) updateFindingEvidence(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	var body struct {
		POC     *db.FindingPOC  `json:"poc"`
		CVSS    *db.FindingCVSS `json:"cvss"`
		Comment string          `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if body.POC == nil && body.CVSS == nil {
		writeErr(w, http.StatusBadRequest, "nothing to update: provide poc or cvss")
		return
	}
	comment := strings.TrimSpace(body.Comment)
	if len(comment) > findingEvidenceUpdateMaxComment {
		comment = comment[:findingEvidenceUpdateMaxComment]
	}
	if err := s.m.pg.UpdateFindingEvidence(r.Context(), id, body.POC, body.CVSS, findingEvidenceActor(r), comment); err != nil {
		if errors.Is(err, db.ErrFindingNotFound) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	events, err := s.m.pg.ListFindingReviewEvents(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"finding": findingFromDB(f, s.resolveAssetIDs(f.AssetIDs)),
		"events":  events,
	})
}

// AI review prompt. The reviewer only reads supplied evidence; it must not
// execute commands, contact targets, or treat a generated report as ground truth.
const findingReviewSystemPrompt = `你是独立的漏洞证据复核员。你只能依据用户提供的漏洞摘要、证据、结构化 POC、实际输出和已绑定流量元数据做判断；不得执行命令、访问网络，也不要把其他 Agent 生成的详细报告当作事实。

复核标准：
- confirmed：复现步骤、命令、成功判定和实际输出彼此一致，实际输出能证明所述漏洞已复现。即使存在表述瑕疵，只要核心证据成立即可确认。
- needs_more_evidence：缺少关键步骤、成功判定不清、输出不足以证明漏洞，或存在必须补验的矛盾。
- not_reproducible：实际输出明确显示复现失败、命令未执行成功，或与声称的成功判定相矛盾。

请独立给出严重等级与 CVSS 基础向量（CVSS 4.0 或 3.x），可以高于或低于提交值，但必须有证据依据；不要因为提交者写了高等级就默认接受。只输出一个 JSON 对象，不要代码围栏或其它文字：
{"verdict":"confirmed|needs_more_evidence|not_reproducible","severity":"critical|high|medium|low","cvss":{"score":0,"vector":"CVSS:..."},"comment":"中文说明：关键依据、矛盾或缺失"}`

type findingAIReviewOutput struct {
	Verdict  string `json:"verdict"`
	Severity string `json:"severity"`
	CVSS     struct {
		Score  float64 `json:"score"`
		Vector string  `json:"vector"`
	} `json:"cvss"`
	Comment string `json:"comment"`
}

func findingReviewTruncate(s string, limit int) string {
	s = strings.TrimSpace(s)
	if limit <= 0 || len(s) <= limit {
		return s
	}
	const suffix = "\n...[已截断]"
	if limit <= len(suffix) {
		return s[:limit]
	}
	return s[:limit-len(suffix)] + suffix
}

func findingReviewTrafficSummary(bindings []db.FindingTrafficBinding) string {
	if len(bindings) == 0 {
		return "（没有绑定流量）"
	}
	var b strings.Builder
	for i, binding := range bindings {
		snapshot := binding.Snapshot
		fmt.Fprintf(&b, "%d. role=%s note=%s\n   %s %s → HTTP %d\n", i+1, binding.Role, binding.Note, snapshot.Method, snapshot.URL, snapshot.Status)
		if strings.TrimSpace(snapshot.ReqHead) != "" {
			fmt.Fprintf(&b, "   request head:\n%s\n", findingReviewTruncate(snapshot.ReqHead, 1200))
		}
		if strings.TrimSpace(snapshot.RespHead) != "" {
			fmt.Fprintf(&b, "   response head:\n%s\n", findingReviewTruncate(snapshot.RespHead, 1200))
		}
	}
	return b.String()
}

func findingReviewUserPrompt(f *db.DBFinding, traffic *db.FindingTraffic) string {
	var b strings.Builder
	originalSeverity := f.OriginalSeverity
	if originalSeverity == "" {
		originalSeverity = f.Severity
	}
	cvss := discoveryCVSS(f)
	originalCVSS := ""
	if f.OriginalCVSSVector != "" {
		originalCVSS = fmt.Sprintf("%.1f %s", f.OriginalCVSSScore, f.OriginalCVSSVector)
	}
	fmt.Fprintf(&b, "漏洞记录 #%d\n", f.ID)
	fmt.Fprintf(&b, "任务：%s\n", f.TaskName)
	fmt.Fprintf(&b, "名称：%s\n", f.Name)
	fmt.Fprintf(&b, "类型：%s\n", f.VulnClass)
	fmt.Fprintf(&b, "提交严重等级：%s（原始提交：%s）\n", f.Severity, originalSeverity)
	fmt.Fprintf(&b, "提交 CVSS：%s（原始提交：%s）\n", cvss, originalCVSS)
	fmt.Fprintf(&b, "摘要：\n%s\n\n", findingReviewTruncate(f.Summary, 3000))
	fmt.Fprintf(&b, "文字证据：\n%s\n\n", findingReviewTruncate(f.Evidence, 8000))
	fmt.Fprintf(&b, "结构化 POC：\n- filename: %s\n- script:\n%s\n- command:\n%s\n- success_criteria:\n%s\n- actual_output:\n%s\n\n",
		f.POCFilename, findingReviewTruncate(f.POCScript, 8000), findingReviewTruncate(f.POCCommand, 3000),
		findingReviewTruncate(f.POCSuccessCriteria, 3000), findingReviewTruncate(f.POCActualOutput, 8000))
	fmt.Fprintf(&b, "已绑定流量：\n%s\n\n", findingReviewTrafficSummary(trafficBindings(traffic)))
	fmt.Fprintf(&b, "其他 Agent 生成的详细报告（仅作待核对的主张，不是事实来源）：\n%s\n", findingReviewTruncate(f.Report, 6000))
	return b.String()
}

func discoveryCVSS(f *db.DBFinding) string {
	if f.CVSSVector == "" && f.CVSSScore == 0 {
		return "（未评分）"
	}
	return fmt.Sprintf("%.1f %s", f.CVSSScore, f.CVSSVector)
}

func trafficBindings(t *db.FindingTraffic) []db.FindingTrafficBinding {
	if t == nil {
		return nil
	}
	return t.Bindings
}

// findingReviewCompletion resolves the task's reporter role/provider chain
// first, then falls back to the global provider. It returns a completion
// function plus the model/source labels captured for the audit event.
func (s *Server) findingReviewCompletion(f *db.DBFinding) (func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error), string, string, bool) {
	if f.TaskID != nil {
		taskID := *f.TaskID
		if task, err := s.m.pg.GetTask(taskID); err == nil && task != nil {
			runtime := &taskLLMRuntime{s: s, taskID: strconv.FormatInt(taskID, 10), agentKey: "reporter"}
			if cfg, ok := runtime.activeCfg(); ok {
				return runtime.Complete, cfg.Model, "任务 reporter 角色或任务模型链", true
			}
		}
	}
	provider, cfg, source, ok := s.reportEvalProvider()
	if !ok {
		return nil, "", "", false
	}
	return provider.Complete, cfg.Model, source, true
}

// aiReviewFinding runs an independent read-only model review of the finding's
// submitted evidence and records its suggestion in the timeline. It never
// replaces the submitted severity/CVSS automatically.
func (s *Server) aiReviewFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil || f.DeletedAt != nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	if !f.POCComplete() {
		writeErr(w, http.StatusBadRequest, "该漏洞尚未提交完整的结构化 POC，无法进行独立复核；请先补充 script/command/success_criteria/actual_output。")
		return
	}
	complete, model, source, ok := s.findingReviewCompletion(f)
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "没有可用的模型配置，无法进行独立复核")
		return
	}
	traffic, err := s.m.pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "无法读取已绑定流量: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	temp := 0.0
	msg, _, _, err := complete(ctx, llm.CompletionRequest{
		System:      []string{findingReviewSystemPrompt},
		Messages:    []llm.Message{llm.UserText(findingReviewUserPrompt(f, traffic))},
		MaxTokens:   4096,
		Temperature: &temp,
		Thinking:    "disabled",
	})
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			writeErr(w, http.StatusGatewayTimeout, "独立复核模型请求超时")
			return
		}
		writeErr(w, http.StatusBadGateway, "独立复核模型调用失败: "+err.Error())
		return
	}
	text := findingReviewResponseText(msg)
	var out findingAIReviewOutput
	if err := decodeFindingReviewJSON(text, &out); err != nil {
		log.Printf("[finding-review] finding=%d model=%s 返回无法解析: %v raw=%q", id, model, err, findingReviewTruncate(text, 1000))
		writeErr(w, http.StatusBadGateway, "模型未返回可解析的复核 JSON")
		return
	}
	out.Verdict = strings.ToLower(strings.TrimSpace(out.Verdict))
	var reviewStatus string
	switch out.Verdict {
	case "confirmed":
		reviewStatus = db.FindingReviewAIConfirmed
	case "needs_more_evidence":
		reviewStatus = db.FindingReviewAINeedsMoreEvidence
	case "not_reproducible":
		reviewStatus = db.FindingReviewAINotReproducible
	default:
		writeErr(w, http.StatusBadGateway, "模型返回了未知复核结论，无法归档")
		return
	}
	severity := strings.ToLower(strings.TrimSpace(out.Severity))
	if !db.ValidSeverity(severity) {
		severity = ""
	}
	cvss := db.FindingCVSS{Score: out.CVSS.Score, Vector: out.CVSS.Vector}
	if normalized, err := db.NormalizeFindingCVSS(&cvss); err == nil {
		cvss = normalized
	} else {
		// Keep a usable suggestion only if both fields validate; an invalid
		// vector must not pollute the finding UI or a later operator action.
		cvss = db.FindingCVSS{}
	}
	comment := findingReviewTruncate(out.Comment, 6000)
	if comment == "" {
		comment = "模型未提供复核说明"
	}
	actor := strings.TrimSpace(model)
	if actor == "" {
		actor = "model"
	} else {
		actor = "model:" + actor
	}
	event := db.FindingReviewEvent{
		Source: "model", Action: "ai_review", Actor: actor, Verdict: out.Verdict,
		Severity: severity, CVSSScore: cvss.Score, CVSSVector: cvss.Vector, Comment: comment,
	}
	saved, err := s.m.pg.RecordFindingReviewEvent(r.Context(), id, event, reviewStatus)
	if err != nil {
		if errors.Is(err, db.ErrFindingNotFound) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"review": saved, "model": model, "provider_source": source,
	})
}

// findingReviewResponseText prefers the model's final content. Some
// reasoning-capable providers still return only a thinking block when the
// per-request thinking override is unsupported; in that case use that block
// instead of failing with an empty response. The result still goes through the
// same strict JSON decoder and verdict whitelist.
func findingReviewResponseText(msg llm.Message) string {
	if text := strings.TrimSpace(msg.Text()); text != "" {
		return text
	}
	var thinking strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking {
			thinking.WriteString(block.Thinking)
		}
	}
	return strings.TrimSpace(thinking.String())
}

// decodeFindingReviewJSON tolerates a model wrapping the object in prose or a
// code fence. It still requires exactly one parseable JSON object.
func decodeFindingReviewJSON(text string, out any) error {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```JSON")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(text, "```")
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end < start {
		return errors.New("no JSON object")
	}
	return json.Unmarshal([]byte(text[start:end+1]), out)
}

// reviewFinding records an operator confirmation/dispute/request-for-evidence.
// It never mutates the vulnerability severity or CVSS; those stay explicit
// operator edits so the submitted and reviewed values remain distinguishable.
func (s *Server) reviewFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	var body struct {
		Verdict string `json:"verdict"`
		Comment string `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	body.Verdict = strings.ToLower(strings.TrimSpace(body.Verdict))
	var reviewStatus string
	switch body.Verdict {
	case "confirmed":
		reviewStatus = db.FindingReviewOperatorConfirmed
	case "disputed":
		reviewStatus = db.FindingReviewOperatorDisputed
	case "needs_more_evidence":
		reviewStatus = db.FindingReviewOperatorNeedsMore
	default:
		writeErr(w, http.StatusBadRequest, "verdict 必须是 confirmed、disputed 或 needs_more_evidence")
		return
	}
	comment := strings.TrimSpace(body.Comment)
	if body.Verdict != "confirmed" && comment == "" {
		writeErr(w, http.StatusBadRequest, "disputed / needs_more_evidence 必须填写复核说明")
		return
	}
	if len(comment) > findingEvidenceUpdateMaxComment {
		comment = comment[:findingEvidenceUpdateMaxComment]
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil || f.DeletedAt != nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	event := db.FindingReviewEvent{
		Source: "operator", Action: "operator_review", Actor: findingEvidenceActor(r), Verdict: body.Verdict,
		Severity: f.Severity, CVSSScore: f.CVSSScore, CVSSVector: f.CVSSVector, Comment: comment,
	}
	saved, err := s.m.pg.RecordFindingReviewEvent(r.Context(), id, event, reviewStatus)
	if err != nil {
		if errors.Is(err, db.ErrFindingNotFound) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"review": saved, "review_status": reviewStatus})
}

// listTrashFindings returns the recycle-bin page.
func (s *Server) listTrashFindings(w http.ResponseWriter, r *http.Request) {
	page := atoiDefault(r.URL.Query().Get("page"), 1)
	if page <= 0 {
		page = 1
	}
	pageSize := atoiDefault(r.URL.Query().Get("pageSize"), 20)
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	fs, total, err := s.m.pg.ListTrashFindingsPage(page, pageSize)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	assets := s.resolveFindingAssets(fs)
	out := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		out = append(out, findingFromDB(f, assets))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": out, "total": total, "page": page, "page_size": pageSize,
	})
}

// restoreFinding restores a soft-deleted finding from the recycle bin.
func (s *Server) restoreFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	n, err := s.m.pg.RestoreFinding(r.Context(), id, findingEvidenceActor(r))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"restored": true, "id": id})
}

func findingTimeString(t *time.Time) string {
	if t == nil {
		return ""
	}
	return rfc3339(*t)
}
