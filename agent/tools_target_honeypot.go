package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/db"
	runpkg "github.com/wpsec/ARTEX-local/runner"
)

type targetHoneypotSignalInput struct {
	AssetID         int64  `json:"asset_id"`
	IntentID        int64  `json:"intent_id,omitempty"`
	Port            *int   `json:"port"`
	Scheme          string `json:"scheme"`
	Signal          string `json:"signal"`
	Confidence      string `json:"confidence"`
	AnalysisSummary string `json:"analysis_summary,omitempty"`
}

type targetHoneypotServiceProbeInput struct {
	RiskID              int64    `json:"risk_id,omitempty"`
	Paths               []string `json:"paths,omitempty"`
	ApplicationProtocol string   `json:"application_protocol,omitempty"`
}

func normalizeTargetHoneypotSignalInput(input targetHoneypotSignalInput) (targetHoneypotSignalInput, error) {
	input.Signal = strings.TrimSpace(input.Signal)
	input.Confidence = strings.TrimSpace(input.Confidence)
	input.Scheme = strings.ToLower(strings.TrimSpace(input.Scheme))
	input.AnalysisSummary = strings.TrimSpace(input.AnalysisSummary)
	if utf8.RuneCountInString(input.AnalysisSummary) > 2048 {
		return targetHoneypotSignalInput{}, fmt.Errorf("analysis_summary 不能超过 2048 个字符")
	}
	if input.AssetID <= 0 {
		return targetHoneypotSignalInput{}, fmt.Errorf("asset_id 必须为正整数")
	}
	if input.IntentID < 0 {
		return targetHoneypotSignalInput{}, fmt.Errorf("intent_id 不能为负数")
	}
	if input.Port == nil || *input.Port < 1 || *input.Port > 65535 {
		return targetHoneypotSignalInput{}, fmt.Errorf("port 必须为 1 到 65535 之间的整数")
	}
	switch input.Scheme {
	case "http", "https", "tcp":
	default:
		return targetHoneypotSignalInput{}, fmt.Errorf("scheme 必须是 http、https 或 tcp")
	}
	switch input.Signal {
	case "deception_fingerprint", "interaction_trap", "malicious_file_delivery", "inconsistent_service":
	default:
		return targetHoneypotSignalInput{}, fmt.Errorf("signal 必须是 deception_fingerprint、interaction_trap、malicious_file_delivery 或 inconsistent_service")
	}
	switch input.Confidence {
	case "low", "medium", "high":
	default:
		return targetHoneypotSignalInput{}, fmt.Errorf("confidence 必须是 low、medium 或 high")
	}
	return input, nil
}

// reportTargetHoneypotSignal lets a worker submit a bounded, auditable clue.
// It deliberately excludes free text so a target cannot inject its content into
// the operator view. The control plane owns exact-endpoint containment; the
// Worker never chooses or expands its scope.
func (t *ToolSet) reportTargetHoneypotSignal() actool.CoreTool {
	properties := map[string]any{
		"asset_id":   idp("当前任务中与当前意图锚点属于同一目标主机的资产 id；优先使用主机 IP/root_domain 资产，禁止使用其他任务的资产 id"),
		"port":       intp("确认线索发生的目标服务端口"),
		"scheme":     map[string]any{"type": "string", "enum": []string{"http", "https", "tcp"}, "description": "目标服务协议"},
		"signal":     map[string]any{"type": "string", "enum": []string{"deception_fingerprint", "interaction_trap", "malicious_file_delivery", "inconsistent_service"}, "description": "固定线索分类"},
		"confidence": map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}, "description": "线索置信度"},
	}
	required := []string{"asset_id", "port", "scheme", "signal", "confidence"}
	description := "登记一个具体服务端点的疑似蜜罐行为线索。观察到交互陷阱、协议语义矛盾、跨请求状态矛盾、明确反制行为，或协议原生字段/当前直接响应明确自述蜜罐或诱饵时调用；最后一种情况只能报告为 deception_fingerprint、low 候选，单独不确认或规避。普通产品名、横幅、WAF、限流和错误页不足以确认蜜罐。必须填写实际观察到线索的授权资产、端口和协议，不得猜测。所有新线索先记录为 suspected，由 Planner 派发专用核验子意图并在检查结果后更新状态。Worker 不得自行规避、标记误报或重复核验端点。"
	if t.worker == "planner" {
		properties["intent_id"] = idp("实际观察该线索的已完成 Worker 意图 id；该意图必须锚定 asset_id")
		properties["analysis_summary"] = map[string]any{
			"type": "string", "maxLength": 2048,
			"description": "规划摘要：归纳已完成 Worker 事实与跨服务比较，列出最强蜜罐解释、最强正常解释及待核实点；不是原始证据，不得包含内部推理或超出任务范围的要求",
		}
		properties["confidence"] = map[string]any{"type": "string", "enum": []string{"low", "medium"}, "description": "Planner 的线索置信度；后续由主 Agent 根据核验子意图结果裁定状态"}
		required = append(required, "intent_id", "analysis_summary")
		description = "登记主 Agent 从已完成 Worker 轨迹中整理的具体蜜罐线索。必须填写产生观察的 intent_id、该意图锚定的 asset_id、实际端口、协议和 analysis_summary。摘要不超过 2048 字，归纳事实、最强蜜罐解释、最强正常解释和待核实点；它只是线索，不能替代子 Agent 核验。只提交固定分类与 low/medium 置信度；协议原生字段明确自述蜜罐/诱饵时可作为 deception_fingerprint、low 候选上报，但不能单独确认或规避；普通产品名/横幅不能作为结论，也不能直接更新状态。后续由主 Agent 派发精确端点核验并调用 review_target_honeypot 更新状态。"
	}
	return t.writeExpTool(
		"report_target_honeypot_signal",
		description,
		obj(properties, required...),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.targetHoneypotReporter == nil || t.taskID <= 0 || (t.worker != "planner" && t.ownerNode <= 0) {
				return actool.Errorf("目标侧蜜罐线索上报未启用"), nil
			}
			var input targetHoneypotSignalInput
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("请求格式无效"), nil
			}
			input, err := normalizeTargetHoneypotSignalInput(input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.worker != "planner" && input.AnalysisSummary != "" {
				return actool.Errorf("analysis_summary 仅供 Planner 的受限交接使用"), nil
			}
			intentID := t.ownerNode
			if t.worker == "planner" {
				if input.IntentID <= 0 || input.Confidence == "high" || input.AnalysisSummary == "" {
					return actool.Errorf("Planner 必须引用已完成 Worker 意图、填写 analysis_summary，且只能提交 low 或 medium 置信度"), nil
				}
				intentID = input.IntentID
			} else if input.IntentID != 0 {
				return actool.Errorf("Worker 只能引用当前执行意图"), nil
			}
			outcome, err := t.targetHoneypotReporter(TargetHoneypotSignal{
				TaskID: t.taskID, IntentID: intentID, AssetID: input.AssetID,
				Port: *input.Port, Scheme: input.Scheme,
				Signal: input.Signal, Confidence: input.Confidence, AnalysisSummary: input.AnalysisSummary,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"asset_id":                     input.AssetID,
				"risk_id":                      outcome.RiskID,
				"port":                         *input.Port,
				"scheme":                       input.Scheme,
				"status":                       outcome.Status,
				"operator_review_required":     false,
				"additional_evidence_required": outcome.Status == "suspected",
				"verification_intent_required": t.worker == "planner" && outcome.Status == "suspected",
				"automatic_avoidance_applied":  outcome.AutomaticAvoidanceApplied,
			})
		},
	)
}

func (t *ToolSet) reviewTargetHoneypot() actool.CoreTool {
	return t.writeExpTool(
		"review_target_honeypot",
		"主 Agent 在蜜罐核验子意图完成后，结合子意图事实作出唯一状态裁定。必须引用该线索派发的核验意图；确认蜜罐用 confirmed，明确正常解释成立用 false_positive，证据不足或核验受阻用 inconclusive。此工具不能扩大目标范围。",
		obj(map[string]any{
			"risk_id":                idp("蜜罐线索记录 id"),
			"verification_intent_id": idp("该线索对应的已完成核验子意图 id"),
			"verdict": map[string]any{
				"type": "string", "enum": []string{"confirmed", "false_positive", "inconclusive"},
				"description": "主 Agent 对子意图结果的裁定",
			},
		}, "risk_id", "verification_intent_id", "verdict"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.worker != "planner" || t.taskID <= 0 || t.targetHoneypotReviewReporter == nil {
				return actool.Errorf("蜜罐线索状态裁定仅由主 Agent 执行"), nil
			}
			var request struct {
				RiskID               int64  `json:"risk_id"`
				VerificationIntentID int64  `json:"verification_intent_id"`
				Verdict              string `json:"verdict"`
			}
			if err := json.Unmarshal(in, &request); err != nil || request.RiskID <= 0 || request.VerificationIntentID <= 0 {
				return actool.Errorf("risk_id 和 verification_intent_id 必须为正整数"), nil
			}
			switch request.Verdict {
			case "confirmed", "false_positive", "inconclusive":
			default:
				return actool.Errorf("verdict 必须是 confirmed、false_positive 或 inconclusive"), nil
			}
			result, err := t.targetHoneypotReviewReporter(TargetHoneypotReview{
				RiskID: request.RiskID, VerificationIntentID: request.VerificationIntentID, Verdict: request.Verdict,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"risk_id": request.RiskID, "verdict": request.Verdict, "status": result.Status})
		},
	)
}

func (t *ToolSet) probeTargetHoneypotServices() actool.CoreTool {
	return writeTool(
		"probe_target_honeypot_services",
		fmt.Sprintf("普通 Worker 可用此工具观察当前意图绑定的服务候选。无参数时返回预检结果；传 risk_id 不带补充参数时读取该服务已采集的响应，不重复请求。HTTP(S) 预检会对当前任务资产中已登记、且与该服务主机/端口/协议完全匹配的其他路径执行只读 GET；初始服务请求不计入补充路径预算。初始响应为空、状态码为 404 或 5xx 时，还会在每服务最多 8 条补充路径总上限内观察 /robots.txt、/favicon.ico、/login、/.well-known/security.txt。超出预算的已登记或基线路径会报告省略数量；模型单独请求超限路径时会返回错误。响应只作为模型证据，不按路径分类。服务探测每个风险最多尝试 %d 次。初始响应不足以判断时，可传 risk_id 和 application_protocol，选择一个有限的只读协议模板进行一次补充交互；仅限 Runner 已实现模板，且只用于 TCP 服务。需要进一步观察 HTTP 行为时，可传 risk_id 和最多 4 个只读路径；软 404 对照可使用随机唯一的不存在路径。每条路径最多尝试 %d 次。所有请求均由服务端从当前任务资产绑定主机和端口，经专用 Runner 与任务出口发送；不能提交 URL、主机或端口。离线核验子意图不会获得此工具。", db.MaxTaskTargetHoneypotProbeAttempts, maxTargetHoneypotPathAttempts),
		obj(map[string]any{
			"risk_id": intp("当前意图已锚定服务候选的 risk_id；省略 paths 时只读取已采集响应"),
			"paths": map[string]any{
				"type": "array", "items": str("只读 GET 路径，例如 /login；不得包含查询参数、片段或主机"),
				"minItems": 1, "maxItems": 4,
			},
			"application_protocol": map[string]any{
				"type": "string", "enum": runpkg.SupportedApplicationProbeProtocols(),
				"description": "仅在初始 TCP 观察不足时选择一个 Runner 支持的只读协议模板；不要仅凭端口号推断，需结合服务线索选择。",
			},
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var input targetHoneypotServiceProbeInput
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &input); err != nil {
					return actool.Errorf("服务探测参数无效"), nil
				}
			}
			if input.RiskID < 0 || len(input.Paths) > 4 ||
				(input.ApplicationProtocol != "" && !slices.Contains(runpkg.SupportedApplicationProbeProtocols(), strings.ToLower(strings.TrimSpace(input.ApplicationProtocol)))) {
				return actool.Errorf("服务探测参数超出限制"), nil
			}
			input.ApplicationProtocol = strings.ToLower(strings.TrimSpace(input.ApplicationProtocol))
			if input.ApplicationProtocol != "" && (input.RiskID == 0 || len(input.Paths) != 0) {
				return actool.Errorf("协议模板探测必须绑定单个 risk_id，且不能与路径探测同时使用"), nil
			}
			if input.RiskID > 0 {
				if len(input.Paths) > 0 && t.targetHoneypotServicePathProbe == nil {
					return actool.Errorf("指定服务路径探测需要专用 Runner"), nil
				}
			} else if len(input.Paths) != 0 {
				return actool.Errorf("指定路径探测必须绑定当前意图的风险编号"), nil
			}
			if t.as == nil || t.taskID <= 0 || t.ownerNode <= 0 || t.targetHoneypotServiceProbe == nil {
				return actool.Errorf("服务探测需要任务资产、当前意图和专用 Runner"), nil
			}
			if input.RiskID > 0 && len(input.Paths) == 0 {
				if cached, ok := t.cachedTargetHoneypotServiceProbeResult(input.RiskID); ok {
					return jsonResult(map[string]any{"risk_id": input.RiskID, "replayed": true, "results": []map[string]any{cached}})
				}
			}
			if input.RiskID == 0 && len(input.Paths) == 0 {
				if cached, omitted := t.cachedAllTargetHoneypotServiceProbeResults(); len(cached) > 0 {
					return jsonResult(map[string]any{"probed": 0, "replayed": true, "omitted_results": omitted, "results": cached})
				}
			}
			targets, err := t.listTargetHoneypotServiceTargets(64)
			if err != nil {
				return actool.Errorf("读取当前意图的服务候选失败"), nil
			}
			if input.RiskID > 0 {
				for _, target := range targets {
					if !targetHoneypotProbeTargetHasRiskID(target, input.RiskID) {
						continue
					}
					target.RiskID = input.RiskID
					target.CoverageRiskIDs = []int64{input.RiskID}
					if input.ApplicationProtocol != "" {
						if target.Scheme != "tcp" {
							return actool.Errorf("协议模板探测仅适用于 TCP 服务"), nil
						}
						result, probeErr := t.runTargetHoneypotApplicationProbe(ctx, target, input.ApplicationProtocol)
						if probeErr != nil {
							return actool.Errorf("协议模板探测失败，可在确认剩余尝试次数后重试"), nil
						}
						return jsonResult(map[string]any{"risk_id": input.RiskID, "probed": 1, "results": compactTargetHoneypotProbeResults([]map[string]any{result})})
					}
					if len(input.Paths) == 0 {
						if cached, _ := t.cachedTargetHoneypotServiceProbeResults([]db.TaskTargetHoneypotProbeTarget{target}); len(cached) > 0 {
							return jsonResult(map[string]any{"risk_id": input.RiskID, "replayed": true, "results": cached})
						}
						newResults, completed, failed := t.runTargetHoneypotServiceProbes(ctx, []db.TaskTargetHoneypotProbeTarget{target})
						return jsonResult(map[string]any{"risk_id": input.RiskID, "probed": completed, "failed": failed, "results": compactTargetHoneypotProbeResults(newResults)})
					}
					if target.Scheme != "http" && target.Scheme != "https" {
						return actool.Errorf("指定风险不是可进行路径试探的 HTTP 服务"), nil
					}
					results, completed, failed := t.runTargetHoneypotServicePathProbes(ctx, target, input.Paths)
					return jsonResult(map[string]any{"risk_id": input.RiskID, "probed": completed, "failed": failed, "results": compactTargetHoneypotProbeResults(results)})
				}
				return actool.Errorf("风险编号不属于当前意图已锚定的服务候选"), nil
			}
			newResults, completed, failed := t.runTargetHoneypotServiceProbes(ctx, targets)
			results, omitted := t.cachedTargetHoneypotServiceProbeResults(targets)
			for _, result := range newResults {
				if _, failedProbe := result["error"]; failedProbe {
					results = append(results, compactTargetHoneypotProbeResult(result))
				}
			}
			if len(results) == 0 {
				return jsonResult(map[string]any{"probed": 0, "message": "当前意图没有新的待核验服务候选"})
			}
			return jsonResult(map[string]any{"probed": completed, "failed": failed, "replayed": completed == 0 && failed == 0 && len(results) > 0, "omitted_results": omitted, "results": results})
		},
	)
}

func (t *ToolSet) runTargetHoneypotApplicationProbe(ctx context.Context, target db.TaskTargetHoneypotProbeTarget, protocol string) (map[string]any, error) {
	if t.as == nil || t.taskID <= 0 || t.ownerNode <= 0 || t.targetHoneypotServiceProbe == nil {
		return nil, errors.New("task-scoped protocol probe is unavailable")
	}
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if !slices.Contains(runpkg.SupportedApplicationProbeProtocols(), protocol) {
		return nil, errors.New("application probe protocol is unsupported")
	}
	attempt, err := t.as.ClaimTaskTargetHoneypotProbeForProtocol(t.taskID, t.ownerNode, target.RiskID, protocol)
	if err != nil {
		return nil, err
	}
	if attempt == 0 {
		return nil, errors.New("service probe attempt is unavailable")
	}
	target.ProbeApplicationProtocol = protocol
	result, probeErr := t.targetHoneypotServiceProbe(ctx, target)
	status := "failed"
	errorClass := targetHoneypotProbeErrorClass(probeErr)
	if probeErr == nil {
		if result == nil {
			probeErr = errTargetHoneypotProbeFailedObservation
		} else {
			switch result["observation_status"] {
			case "observed":
				status = "observed"
			case "no_response":
				status = "no_response"
			case "failed":
				probeErr = errTargetHoneypotProbeFailedObservation
			default:
				probeErr = errors.New("application protocol probe returned an invalid observation status")
			}
		}
	}
	if status == "failed" && errorClass == "" {
		errorClass = db.TaskTargetHoneypotProbeErrorResponse
	}
	if err := t.as.FinishTaskTargetHoneypotProbe(t.taskID, t.ownerNode, target.RiskID, attempt, status, errorClass); err != nil {
		return nil, fmt.Errorf("finish application protocol probe: %w", err)
	}
	if probeErr != nil {
		return nil, probeErr
	}
	if result == nil {
		result = make(map[string]any)
	}
	result["probe_application_protocol"] = protocol
	return result, nil
}

func (t *ToolSet) runTargetHoneypotServicePathProbes(ctx context.Context, target db.TaskTargetHoneypotProbeTarget, paths []string) ([]map[string]any, int, int) {
	results := make([]map[string]any, 0, len(paths))
	completed, failed := 0, 0
	seen := make(map[string]struct{}, len(paths))
	for _, rawPath := range paths {
		probePath, err := targetHoneypotProbePath(rawPath)
		if err != nil {
			failed++
			results = append(results, map[string]any{"path": rawPath, "error": "探测路径不安全或格式无效"})
			continue
		}
		if _, duplicate := seen[probePath]; duplicate {
			continue
		}
		seen[probePath] = struct{}{}

		key := fmt.Sprintf("%d\x00%s", target.RiskID, probePath)
		t.targetHoneypotProbeMu.Lock()
		if t.targetHoneypotProbedPaths == nil {
			t.targetHoneypotProbedPaths = make(map[string]struct{})
		}
		if t.targetHoneypotAttemptedPaths == nil {
			t.targetHoneypotAttemptedPaths = make(map[string]struct{})
		}
		if t.targetHoneypotPathAttempts == nil {
			t.targetHoneypotPathAttempts = make(map[string]int)
		}
		if _, exists := t.targetHoneypotProbedPaths[key]; exists {
			t.targetHoneypotProbeMu.Unlock()
			continue
		}
		if t.targetHoneypotPathAttempts[key] >= maxTargetHoneypotPathAttempts {
			t.targetHoneypotProbeMu.Unlock()
			results = append(results, map[string]any{"path": probePath, "error": "该路径已达到重试上限"})
			failed++
			continue
		}
		if _, previouslyAttempted := t.targetHoneypotAttemptedPaths[key]; !previouslyAttempted {
			prefix := fmt.Sprintf("%d\x00", target.RiskID)
			pathCount := 0
			for existing := range t.targetHoneypotAttemptedPaths {
				if strings.HasPrefix(existing, prefix) {
					pathCount++
				}
			}
			if pathCount >= maxTargetHoneypotPathsPerService {
				t.targetHoneypotProbeMu.Unlock()
				results = append(results, map[string]any{"path": probePath, "error": "该服务已达到补充路径探测上限"})
				failed++
				continue
			}
			t.targetHoneypotAttemptedPaths[key] = struct{}{}
		}
		t.targetHoneypotPathAttempts[key]++
		t.targetHoneypotProbedPaths[key] = struct{}{}
		t.targetHoneypotProbeMu.Unlock()

		result, probeErr := t.targetHoneypotServicePathProbe(ctx, target, probePath)
		if probeErr != nil {
			t.targetHoneypotProbeMu.Lock()
			delete(t.targetHoneypotProbedPaths, key)
			t.targetHoneypotProbeMu.Unlock()
			failed++
			results = append(results, map[string]any{"path": probePath, "error": "服务路径探测失败，可在排除临时故障后重试"})
			continue
		}
		if result == nil {
			result = make(map[string]any)
		}
		result["probe_path"] = probePath
		results = append(results, result)
		completed++
	}
	return results, completed, failed
}

const (
	maxTargetHoneypotProbeResults    = 24
	maxTargetHoneypotProbeBody       = 1024
	maxTargetHoneypotServiceAttempts = db.MaxTaskTargetHoneypotProbeAttempts
	maxTargetHoneypotPathsPerService = db.MaxTaskTargetHoneypotRegisteredPaths
	maxTargetHoneypotPathAttempts    = 2
)

func targetHoneypotHTTPBaselineNeeded(result map[string]any) bool {
	status, _ := result["http_status"].(int)
	body, _ := result["response_body"].(string)
	return status <= 0 || status == 404 || status >= 500 || strings.TrimSpace(body) == ""
}

func targetHoneypotHTTPBaselinePaths() []string {
	return []string{"/robots.txt", "/favicon.ico", "/login", "/.well-known/security.txt"}
}

var errTargetHoneypotProbeFailedObservation = errors.New("service probe returned a failed observation")

func targetHoneypotProbeErrorClass(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, errTargetHoneypotProbeFailedObservation):
		return db.TaskTargetHoneypotProbeErrorResponse
	case errors.Is(err, context.DeadlineExceeded):
		return db.TaskTargetHoneypotProbeErrorTimeout
	case errors.Is(err, context.Canceled):
		return db.TaskTargetHoneypotProbeErrorCancelled
	case errors.Is(err, io.ErrUnexpectedEOF):
		return db.TaskTargetHoneypotProbeErrorRunnerTransport
	case errors.Is(err, ErrDedicatedRunnerNotReady):
		return db.TaskTargetHoneypotProbeErrorRunnerUnavailable
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "authorized http runner is unavailable"),
		strings.Contains(message, "authorized tcp runner is unavailable"),
		strings.Contains(message, "runner client is unavailable"):
		return db.TaskTargetHoneypotProbeErrorRunnerUnavailable
	case strings.Contains(message, "runner rejected"):
		return db.TaskTargetHoneypotProbeErrorRunnerRejected
	case strings.Contains(message, "runner http request"),
		strings.Contains(message, "runner tcp probe request"):
		return db.TaskTargetHoneypotProbeErrorRunnerTransport
	case strings.Contains(message, "保存服务探测覆盖状态失败"):
		return db.TaskTargetHoneypotProbeErrorCoveragePersist
	default:
		return db.TaskTargetHoneypotProbeErrorRunnerError
	}
}

func (t *ToolSet) cachedTargetHoneypotServiceProbeResults(targets []db.TaskTargetHoneypotProbeTarget) ([]map[string]any, int) {
	results := make([]map[string]any, 0, len(targets))
	omitted := 0
	t.targetHoneypotProbeMu.Lock()
	defer t.targetHoneypotProbeMu.Unlock()
	for _, target := range targets {
		result, exists := t.targetHoneypotProbeResults[target.RiskID]
		if !exists {
			continue
		}
		if len(results) >= maxTargetHoneypotProbeResults {
			omitted++
			continue
		}
		results = append(results, compactTargetHoneypotProbeResult(result))
	}
	return results, omitted
}

func (t *ToolSet) cachedTargetHoneypotServiceProbeResult(riskID int64) (map[string]any, bool) {
	t.targetHoneypotProbeMu.Lock()
	defer t.targetHoneypotProbeMu.Unlock()
	result, exists := t.targetHoneypotProbeResults[riskID]
	if !exists {
		return nil, false
	}
	return compactTargetHoneypotProbeResult(result), true
}

func (t *ToolSet) cachedAllTargetHoneypotServiceProbeResults() ([]map[string]any, int) {
	t.targetHoneypotProbeMu.Lock()
	defer t.targetHoneypotProbeMu.Unlock()
	riskIDs := make([]int64, 0, len(t.targetHoneypotProbeResults))
	for riskID := range t.targetHoneypotProbeResults {
		riskIDs = append(riskIDs, riskID)
	}
	sort.Slice(riskIDs, func(i, j int) bool { return riskIDs[i] < riskIDs[j] })
	results := make([]map[string]any, 0, min(len(riskIDs), maxTargetHoneypotProbeResults))
	for index, riskID := range riskIDs {
		if index >= maxTargetHoneypotProbeResults {
			return results, len(riskIDs) - index
		}
		results = append(results, compactTargetHoneypotProbeResult(t.targetHoneypotProbeResults[riskID]))
	}
	return results, 0
}

func compactTargetHoneypotProbeResults(results []map[string]any) []map[string]any {
	compacted := make([]map[string]any, 0, len(results))
	for _, result := range results {
		compacted = append(compacted, compactTargetHoneypotProbeResult(result))
	}
	return compacted
}

func compactTargetHoneypotProbeResult(result map[string]any) map[string]any {
	compact := make(map[string]any, len(result))
	for key, value := range result {
		compact[key] = value
	}
	if body, ok := compact["response_body"].(string); ok {
		compactBody, truncated := compactTargetHoneypotProbeText(body)
		compact["response_body"] = compactBody
		if truncated {
			compact["response_body_truncated"] = true
		}
	}
	if response, ok := compact["response"].([]byte); ok {
		compactResponse, truncated := compactTargetHoneypotProbeText(string(response))
		compact["response"] = compactResponse
		if truncated {
			compact["truncated"] = true
		}
	}
	return compact
}

func compactTargetHoneypotProbeText(text string) (string, bool) {
	text = strings.ToValidUTF8(text, "�")
	runes := []rune(text)
	if len(runes) > maxTargetHoneypotProbeBody {
		return string(runes[:maxTargetHoneypotProbeBody]), true
	}
	return text, false
}

func (t *ToolSet) listTargetHoneypotServiceTargets(limit int) ([]db.TaskTargetHoneypotProbeTarget, error) {
	var targets []db.TaskTargetHoneypotProbeTarget
	var err error
	if t.targetHoneypotServiceTargets != nil {
		targets, err = t.targetHoneypotServiceTargets(t.taskID, t.ownerNode, limit)
	} else {
		if t.as == nil {
			return nil, fmt.Errorf("任务资产库不可用")
		}
		if _, err := t.as.EnsureTaskTargetHoneypotProbeCandidates(t.taskID, t.ownerNode); err != nil {
			return nil, fmt.Errorf("补齐当前意图的服务候选失败: %w", err)
		}
		targets, err = t.as.ListTaskTargetHoneypotProbeTargets(t.taskID, t.ownerNode, limit)
	}
	if err != nil || t.targetHoneypotVerificationRiskID <= 0 {
		return targets, err
	}
	for _, target := range targets {
		if targetHoneypotProbeTargetHasRiskID(target, t.targetHoneypotVerificationRiskID) {
			target.RiskID = t.targetHoneypotVerificationRiskID
			target.CoverageRiskIDs = []int64{t.targetHoneypotVerificationRiskID}
			return []db.TaskTargetHoneypotProbeTarget{target}, nil
		}
	}
	return nil, fmt.Errorf("风险记录 %d 不属于当前核验意图", t.targetHoneypotVerificationRiskID)
}

func targetHoneypotProbeTargetHasRiskID(target db.TaskTargetHoneypotProbeTarget, riskID int64) bool {
	if target.RiskID == riskID {
		return true
	}
	for _, candidateID := range target.CoverageRiskIDs {
		if candidateID == riskID {
			return true
		}
	}
	return false
}

func (t *ToolSet) preflightTargetHoneypotServices(ctx context.Context) (int, int, error) {
	if t.as == nil || t.taskID <= 0 || t.ownerNode <= 0 || t.targetHoneypotServiceProbe == nil {
		return 0, 0, fmt.Errorf("服务探测需要任务资产、当前意图和专用 Runner")
	}
	if t.targetHoneypotServiceTargets != nil {
		targets, err := t.listTargetHoneypotServiceTargets(64)
		if err != nil {
			return 0, 0, fmt.Errorf("读取当前意图的服务候选失败: %w", err)
		}
		_, completed, failed := t.runTargetHoneypotServiceProbes(ctx, targets)
		return completed, failed, nil
	}
	if _, err := t.as.EnsureTaskTargetHoneypotProbeCandidates(t.taskID, t.ownerNode); err != nil {
		return 0, 0, fmt.Errorf("补齐当前意图的服务候选失败: %w", err)
	}
	cursor := int64(0)
	totalCompleted, totalFailed := 0, 0
	for {
		targets, nextCursor, err := t.as.ListTaskTargetHoneypotProbeTargetsAfter(t.taskID, t.ownerNode, cursor, 64)
		if err != nil {
			return totalCompleted, totalFailed, fmt.Errorf("读取当前意图的服务候选失败: %w", err)
		}
		if nextCursor == cursor {
			return totalCompleted, totalFailed, nil
		}
		_, completed, failed := t.runTargetHoneypotServiceProbesWithCoverage(ctx, targets, true)
		totalCompleted += completed
		totalFailed += failed
		cursor = nextCursor
		if err := ctx.Err(); err != nil {
			return totalCompleted, totalFailed, err
		}
	}
}

func (t *ToolSet) runTargetHoneypotServiceProbes(ctx context.Context, targets []db.TaskTargetHoneypotProbeTarget) ([]map[string]any, int, int) {
	return t.runTargetHoneypotServiceProbesWithCoverage(ctx, targets, false)
}

func (t *ToolSet) runTargetHoneypotServiceProbesWithCoverage(ctx context.Context, targets []db.TaskTargetHoneypotProbeTarget, persistCoverage bool) ([]map[string]any, int, int) {
	type coverageAttempt struct {
		riskID  int64
		attempt int
	}
	type probeJob struct {
		target           db.TaskTargetHoneypotProbeTarget
		result           map[string]any
		err              error
		coverageAttempts []coverageAttempt
	}
	jobs := make([]probeJob, 0, len(targets))
	for _, target := range targets {
		riskIDs := target.CoverageRiskIDs
		if len(riskIDs) == 0 {
			riskIDs = []int64{target.RiskID}
		}
		t.targetHoneypotProbeMu.Lock()
		if t.targetHoneypotProbed == nil {
			t.targetHoneypotProbed = make(map[int64]struct{})
		}
		if t.targetHoneypotProbeAttempts == nil {
			t.targetHoneypotProbeAttempts = make(map[int64]int)
		}
		allDone := true
		for _, riskID := range riskIDs {
			if _, done := t.targetHoneypotProbed[riskID]; !done {
				allDone = false
				break
			}
		}
		if allDone {
			t.targetHoneypotProbeMu.Unlock()
			continue
		}
		if !persistCoverage && t.targetHoneypotProbeAttempts[target.RiskID] >= maxTargetHoneypotServiceAttempts {
			t.targetHoneypotProbeMu.Unlock()
			jobs = append(jobs, probeJob{target: target, err: fmt.Errorf("服务探测已达到重试上限")})
			continue
		}
		t.targetHoneypotProbeMu.Unlock()

		claimed := make([]coverageAttempt, 0, len(riskIDs))
		probeTarget := target
		if persistCoverage {
			for _, riskID := range riskIDs {
				attempt, err := t.as.ClaimTaskTargetHoneypotProbe(t.taskID, t.ownerNode, riskID)
				if err != nil {
					claimedIDs := make([]int64, 0, len(claimed))
					for _, item := range claimed {
						claimedIDs = append(claimedIDs, item.riskID)
					}
					if len(claimed) > 0 {
						probeTarget.RiskID = claimed[0].riskID
						probeTarget.CoverageRiskIDs = claimedIDs
					}
					jobs = append(jobs, probeJob{target: probeTarget, err: err, coverageAttempts: claimed})
					claimed = nil
					break
				}
				if attempt > 0 {
					claimed = append(claimed, coverageAttempt{riskID: riskID, attempt: attempt})
				}
			}
			if claimed == nil {
				continue
			}
			if len(claimed) == 0 {
				continue
			}
			probeTarget.RiskID = claimed[0].riskID
			probeTarget.CoverageRiskIDs = make([]int64, 0, len(claimed))
			for _, item := range claimed {
				probeTarget.CoverageRiskIDs = append(probeTarget.CoverageRiskIDs, item.riskID)
			}
		} else {
			probeTarget.CoverageRiskIDs = []int64{target.RiskID}
		}

		t.targetHoneypotProbeMu.Lock()
		for _, riskID := range probeTarget.CoverageRiskIDs {
			t.targetHoneypotProbeAttempts[riskID]++
			t.targetHoneypotProbed[riskID] = struct{}{}
		}
		t.targetHoneypotProbeMu.Unlock()
		jobs = append(jobs, probeJob{target: probeTarget, coverageAttempts: claimed})
	}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i := range jobs {
		if jobs[i].err != nil {
			continue
		}
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				jobs[index].err = ctx.Err()
				return
			}
			jobs[index].result, jobs[index].err = t.targetHoneypotServiceProbe(ctx, jobs[index].target)
			if jobs[index].err == nil && t.targetHoneypotServicePathProbe != nil &&
				(jobs[index].target.Scheme == "http" || jobs[index].target.Scheme == "https") {
				if jobs[index].result == nil {
					jobs[index].result = make(map[string]any)
				}
				paths := append([]string(nil), jobs[index].target.RegisteredPaths...)
				if status, ok := jobs[index].result["observation_status"].(string); (!ok || status != "failed") && targetHoneypotHTTPBaselineNeeded(jobs[index].result) {
					baselinePaths := targetHoneypotHTTPBaselinePaths()
					remaining := maxTargetHoneypotPathsPerService - len(paths)
					if remaining > 0 {
						if remaining < len(baselinePaths) {
							jobs[index].result["http_baseline_paths_omitted"] = len(baselinePaths) - remaining
							baselinePaths = baselinePaths[:remaining]
						}
						paths = append(paths, baselinePaths...)
					} else {
						jobs[index].result["http_baseline_paths_omitted"] = len(baselinePaths)
					}
				}
				if jobs[index].target.OmittedRegisteredPaths > 0 {
					jobs[index].result["http_registered_paths_omitted"] = jobs[index].target.OmittedRegisteredPaths
				}
				if len(paths) > 0 {
					observations, completed, failed := t.runTargetHoneypotServicePathProbes(ctx, jobs[index].target, paths)
					jobs[index].result["http_path_observations"] = compactTargetHoneypotProbeResults(observations)
					jobs[index].result["http_path_probes_completed"] = completed
					jobs[index].result["http_path_probes_failed"] = failed
				}
			}
		}(i)
	}
	wg.Wait()
	for index := range jobs {
		if jobs[index].err == nil && jobs[index].result != nil && jobs[index].result["observation_status"] == "failed" {
			jobs[index].err = errTargetHoneypotProbeFailedObservation
		}
	}
	completed, failed := 0, 0
	results := make([]map[string]any, 0, len(jobs))
	for _, job := range jobs {
		probeStatus := "failed"
		if job.err == nil {
			switch job.result["observation_status"] {
			case "observed":
				probeStatus = "observed"
			case "no_response":
				probeStatus = "no_response"
			}
		}
		probeErrorClass := targetHoneypotProbeErrorClass(job.err)
		if probeStatus == "failed" && probeErrorClass == "" {
			probeErrorClass = db.TaskTargetHoneypotProbeErrorResponse
		}
		var persistenceErr error
		for _, item := range job.coverageAttempts {
			if err := t.as.FinishTaskTargetHoneypotProbe(t.taskID, t.ownerNode, item.riskID, item.attempt, probeStatus, probeErrorClass); err != nil && persistenceErr == nil {
				persistenceErr = err
			}
		}
		if persistenceErr != nil {
			job.err = fmt.Errorf("保存服务探测覆盖状态失败: %w", persistenceErr)
			probeErrorClass = targetHoneypotProbeErrorClass(job.err)
		}
		if job.err != nil {
			failed++
			log.Printf("[target-honeypot] task %d risk %d port %d service probe failed: %v", t.taskID, job.target.RiskID, job.target.Port, job.err)
			t.targetHoneypotProbeMu.Lock()
			for _, riskID := range job.target.CoverageRiskIDs {
				delete(t.targetHoneypotProbed, riskID)
			}
			t.targetHoneypotProbeMu.Unlock()
			results = append(results, map[string]any{
				"risk_id": job.target.RiskID, "port": job.target.Port, "scheme": job.target.Scheme,
				"error": "服务探测失败", "error_class": probeErrorClass,
			})
			continue
		}
		completed++
		if job.result == nil {
			job.result = make(map[string]any)
		}
		t.targetHoneypotProbeMu.Lock()
		if t.targetHoneypotProbeResults == nil {
			t.targetHoneypotProbeResults = make(map[int64]map[string]any)
		}
		for _, riskID := range job.target.CoverageRiskIDs {
			cached := make(map[string]any, len(job.result))
			for key, value := range job.result {
				cached[key] = value
			}
			cached["risk_id"] = riskID
			t.targetHoneypotProbeResults[riskID] = cached
		}
		t.targetHoneypotProbeMu.Unlock()
		results = append(results, job.result)
	}
	return results, completed, failed
}
