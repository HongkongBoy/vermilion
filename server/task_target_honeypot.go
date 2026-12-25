package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/notify"
	"github.com/wpsec/ARTEX-local/runner"
)

type taskTargetHoneypotReq struct {
	AssetID    int64  `json:"asset_id"`
	Port       int    `json:"port"`
	Scheme     string `json:"scheme"`
	IntentID   int64  `json:"intent_id,omitempty"`
	Signal     string `json:"signal"`
	Confidence string `json:"confidence"`
}

type taskTargetHoneypotOperatorReviewReq struct {
	Verdict string `json:"verdict"`
}

type taskTargetHoneypotDTO struct {
	*db.TaskTargetHoneypot
	AssetLabel             string                               `json:"asset_label"`
	ReviewAudit            *db.TaskTargetHoneypotReviewAudit    `json:"review_audit,omitempty"`
	OperatorReview         *db.TaskTargetHoneypotOperatorReview `json:"operator_review,omitempty"`
	LLMAssessment          *db.TaskTargetHoneypotLLMAssessment  `json:"llm_assessment,omitempty"`
	LLMAssessmentRetryable bool                                 `json:"llm_assessment_retryable"`
}

func targetHoneypotLLMAssessmentRetryable(enabled bool, risk *db.TaskTargetHoneypot, assessment *db.TaskTargetHoneypotLLMAssessment) bool {
	return enabled && risk != nil && risk.Status == db.TaskTargetHoneypotStatusSuspected && assessment != nil &&
		assessment.State == db.TaskTargetHoneypotLLMAssessmentFailed && assessment.Attempt < db.MaxTaskTargetHoneypotLLMAssessmentAttempts
}

// targetHoneypotSignalReporter records Worker signals and applies a task-local
// stop-loss only after direct strong evidence or independently corroborated
// evidence, without pausing the whole task.
func (s *Server) targetHoneypotSignalReporter(task *Task) agent.TargetHoneypotReporter {
	return s.targetHoneypotSignalReporterWithSource(task, "worker", false)
}

func (s *Server) targetHoneypotSignalReporterWithSource(task *Task, source string, preserveHighConfidence bool) agent.TargetHoneypotReporter {
	if task == nil || !task.AntiHoneypotEnabled || s.m.pg == nil {
		return nil
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		log.Printf("[target-honeypot] 无法为任务 %q 配置自动线索上报: %v", task.ID, err)
		return nil
	}
	return func(signal agent.TargetHoneypotSignal) (agent.TargetHoneypotReportResult, error) {
		if signal.Signal == "service_observation" {
			candidate, created, err := s.m.pg.RecordTaskTargetHoneypotCandidate(db.TaskTargetHoneypotInput{
				TaskID: taskID, AssetID: signal.AssetID, IntentID: signal.IntentID,
				Port: signal.Port, Scheme: signal.Scheme, ApplicationProtocol: signal.ApplicationProtocol,
				Source: source, Signal: signal.Signal, Confidence: signal.Confidence,
			})
			if err != nil {
				return agent.TargetHoneypotReportResult{}, err
			}
			if candidate == nil {
				return agent.TargetHoneypotReportResult{}, errors.New("服务观察未生成蜜罐探测候选")
			}
			if created {
				task.Notify()
				featureSignal := targetHoneypotFeatureSignalForRisk(signal, candidate)
				if err := s.persistTargetHoneypotFeatureSnapshot(taskID, candidate.ID, source, featureSignal, nil); err != nil {
					log.Printf("[target-honeypot-features] task %d risk %d 保存特征快照失败: %v", taskID, candidate.ID, err)
				}
			}
			return agent.TargetHoneypotReportResult{RiskID: candidate.ID, Status: candidate.Status}, nil
		}
		return s.recordTargetHoneypotSignal(task, taskID, source, preserveHighConfidence, signal, nil)
	}
}

type targetHoneypotAssessmentEvidence struct {
	TargetURL                    string
	ObservedRedirectDestinations []string
	RequestMethod                string
	RequestHeaders               map[string]string
	RequestBody                  string
	ResponseStatus               int
	ResponseHeaders              map[string][]string
	ResponseHeadersTruncated     bool
	ResponseBody                 []byte
	ResponseBodyTruncated        bool
	HTTPProbeAttempted           bool
	HTTPProbeFailed              bool
	HTTPAllowInvalidTLSCert      bool
	TCPProbeAvailable            bool
	TCPProbeKind                 string
	TCPProbeApplicationProtocol  string
	TCPApplicationRequestSent    *bool
	TCPProbeResponse             []byte
	TCPProbeTruncated            bool
	TCPResponsePhase             string
	TCPResponseTermination       string
	TCPProbeTiming               *runner.ProbeTiming
	TCPProbeError                string
	TCPProbeTLS                  *targetHoneypotTLSObservation
	Asset                        *targetHoneypotAssetContext
	RelatedServices              []targetHoneypotLLMRelatedService
	RelatedFacts                 []targetHoneypotLLMRelatedFact
	RelatedActivity              []targetHoneypotLLMRelatedActivity
}

type targetHoneypotFactLock struct {
	mu   sync.Mutex
	refs int
}

// Serialize each task's refresh so a stale fact snapshot cannot become its latest assessment.
func (s *Server) lockTargetHoneypotFactReassessment(taskID int64) func() {
	s.targetHoneypotFactLocksMu.Lock()
	if s.targetHoneypotFactLocks == nil {
		s.targetHoneypotFactLocks = make(map[int64]*targetHoneypotFactLock)
	}
	lock := s.targetHoneypotFactLocks[taskID]
	if lock == nil {
		lock = &targetHoneypotFactLock{}
		s.targetHoneypotFactLocks[taskID] = lock
	}
	lock.refs++
	s.targetHoneypotFactLocksMu.Unlock()

	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		s.targetHoneypotFactLocksMu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(s.targetHoneypotFactLocks, taskID)
		}
		s.targetHoneypotFactLocksMu.Unlock()
	}
}

func (s *Server) targetHoneypotFactReporter(task *Task) agent.TargetHoneypotFactReporter {
	if s == nil || task == nil || !task.AntiHoneypotEnabled || s.m == nil || s.m.pg == nil {
		return nil
	}
	return func([]agent.TargetHoneypotFact) error { return nil }
}

func (s *Server) targetHoneypotPlannerAnalysisReporter(task *Task) agent.TargetHoneypotPlannerAnalysisReporter {
	if s == nil || task == nil || !task.AntiHoneypotEnabled || s.m == nil || s.m.pg == nil {
		return nil
	}
	return func(analysis agent.TargetHoneypotPlannerAnalysis) error {
		taskID, err := parseTaskID(task.ID)
		if err != nil || taskID <= 0 {
			return errors.New("蜜罐 Planner 分析交接缺少有效任务")
		}
		return s.ensureTargetHoneypotCandidatesAfterPlannerIntents(task, taskID, analysis.IntentIDs)
	}
}

func (s *Server) ensureTargetHoneypotCandidatesAfterPlannerIntents(task *Task, taskID int64, intentIDs []int64) error {
	if s == nil || task == nil || !task.AntiHoneypotEnabled || task.Store == nil || s.m == nil || taskID <= 0 {
		return errors.New("蜜罐线索发现交接上下文不可用")
	}
	seen := make(map[int64]struct{}, len(intentIDs))
	var firstErr error
	for _, intentID := range intentIDs {
		if intentID <= 0 {
			continue
		}
		if _, exists := seen[intentID]; exists {
			continue
		}
		seen[intentID] = struct{}{}
		node, err := task.Store.GetNode(intentID)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("读取线索发现意图 %d 失败: %w", intentID, err)
			}
			continue
		}
		if node == nil || node.Kind != db.KindIntent || !targetHoneypotIntentCompleted(node.State) {
			continue
		}
		created, err := s.m.Assets().EnsureTaskTargetHoneypotProbeCandidates(taskID, intentID)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("为已完成意图 %d 登记待核验端点失败: %w", intentID, err)
			}
			continue
		}
		if created > 0 {
			task.Notify()
		}
	}
	return firstErr
}

func (s *Server) targetHoneypotReviewReporter(task *Task) agent.TargetHoneypotReviewReporter {
	if s == nil || task == nil || !task.AntiHoneypotEnabled || task.Store == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil || taskID <= 0 {
		log.Printf("[target-honeypot] 无法为任务 %q 配置主 Agent 裁定: %v", task.ID, err)
		return nil
	}
	return func(review agent.TargetHoneypotReview) (agent.TargetHoneypotReportResult, error) {
		if review.RiskID <= 0 || review.VerificationIntentID <= 0 {
			return agent.TargetHoneypotReportResult{}, errors.New("蜜罐裁定缺少线索或核验意图")
		}
		risk, err := s.m.pg.TaskTargetHoneypotByID(taskID, review.RiskID)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		if risk.Status != db.TaskTargetHoneypotStatusSuspected {
			return agent.TargetHoneypotReportResult{RiskID: risk.ID, Status: risk.Status}, nil
		}
		node, err := task.Store.GetNode(review.VerificationIntentID)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, fmt.Errorf("读取蜜罐核验子意图失败: %w", err)
		}
		if node == nil || node.Kind != db.KindIntent || node.Origin != "planner" || node.State != "done" {
			return agent.TargetHoneypotReportResult{}, errors.New("蜜罐核验子意图必须已正常完成")
		}
		var payload struct {
			RiskID   int64   `json:"target_honeypot_risk_id"`
			AssetIDs []int64 `json:"asset_ids"`
		}
		if err := json.Unmarshal(node.Payload, &payload); err != nil || payload.RiskID != risk.ID || len(payload.AssetIDs) != 1 || payload.AssetIDs[0] != risk.AssetID {
			return agent.TargetHoneypotReportResult{}, errors.New("核验子意图与线索端点不匹配")
		}
		allowed, err := task.Store.TargetHoneypotVerificationAllowed(risk.ID, risk.AssetID)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, fmt.Errorf("校验蜜罐核验范围失败: %w", err)
		}
		if !allowed || risk.Port == nil || (*risk.Port < 1 || *risk.Port > 65535) {
			return agent.TargetHoneypotReportResult{}, errors.New("蜜罐线索缺少可核验的精确端点")
		}
		candidates, err := task.Store.ListSuspectedTargetHoneypots(1000)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, fmt.Errorf("校验核验意图关联关系失败: %w", err)
		}
		linkedIntent := false
		for _, candidate := range candidates {
			if candidate.RiskID == risk.ID && candidate.VerificationIntentID != nil && *candidate.VerificationIntentID == node.ID {
				linkedIntent = true
				break
			}
		}
		if !linkedIntent {
			return agent.TargetHoneypotReportResult{}, errors.New("该意图不是线索当前关联的核验子意图")
		}
		factIDs, err := task.Store.FactsYielded(node.ID)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, fmt.Errorf("读取蜜罐核验子意图事实失败: %w", err)
		}
		if len(factIDs) == 0 {
			return agent.TargetHoneypotReportResult{}, errors.New("蜜罐核验子意图尚未提交核验事实")
		}

		switch review.Verdict {
		case "confirmed":
			result, err := s.m.pg.AvoidTaskTargetHoneypotAfterPlannerReview(taskID, risk.ID)
			if err != nil {
				return agent.TargetHoneypotReportResult{}, err
			}
			task.Notify()
			return targetHoneypotReportResult(result), nil
		case "false_positive":
			updated, err := s.m.pg.ResolveTaskTargetHoneypot(taskID, risk.ID)
			if err != nil {
				return agent.TargetHoneypotReportResult{}, err
			}
			task.Notify()
			return agent.TargetHoneypotReportResult{RiskID: updated.ID, Status: updated.Status}, nil
		case "inconclusive":
			return agent.TargetHoneypotReportResult{RiskID: risk.ID, Status: risk.Status}, nil
		default:
			return agent.TargetHoneypotReportResult{}, errors.New("蜜罐裁定类型无效")
		}
	}
}

func (s *Server) reassessTargetHoneypotsAfterPlannerAnalysis(task *Task, taskID int64, analysis agent.TargetHoneypotPlannerAnalysis) error {
	if s == nil || task == nil || !task.AntiHoneypotEnabled || task.Store == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return errors.New("蜜罐 Planner 分析重评估上下文不可用")
	}
	summary := strings.TrimSpace(analysis.Summary)
	if summary == "" || utf8.RuneCountInString(summary) > 2048 {
		return errors.New("蜜罐 Planner 分析摘要无效")
	}
	intentIDs := make(map[int64]struct{}, len(analysis.IntentIDs))
	var firstErr error
	for _, intentID := range analysis.IntentIDs {
		if intentID <= 0 {
			continue
		}
		if _, exists := intentIDs[intentID]; exists {
			continue
		}
		node, err := task.Store.GetNode(intentID)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("load Planner analysis intent %d: %w", intentID, err)
			}
			continue
		}
		if node == nil || node.Kind != db.KindIntent || !targetHoneypotIntentCompleted(node.State) {
			continue
		}
		intentIDs[intentID] = struct{}{}
		created, err := s.m.Assets().EnsureTaskTargetHoneypotProbeCandidates(taskID, intentID)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("ensure candidates for completed Planner intent %d: %w", intentID, err)
			}
			continue
		}
		if created > 0 {
			task.Notify()
		}
	}
	if len(intentIDs) == 0 {
		return firstErr
	}
	unlock := s.lockTargetHoneypotFactReassessment(taskID)
	defer unlock()

	risks, err := s.m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil {
		return fmt.Errorf("list Planner analysis candidates: %w", err)
	}
	riskIDs := make([]int64, 0, len(risks))
	for _, risk := range risks {
		if risk != nil && risk.Status == db.TaskTargetHoneypotStatusSuspected && risk.Port != nil && *risk.Port > 0 && targetHoneypotPlannerSummaryMentionsPort(summary, *risk.Port) {
			riskIDs = append(riskIDs, risk.ID)
		}
	}
	if len(riskIDs) == 0 {
		return nil
	}
	latest, err := s.m.pg.LatestTaskTargetHoneypotLLMAssessments(taskID, riskIDs)
	if err != nil {
		return fmt.Errorf("list Planner analysis assessments: %w", err)
	}

	for _, risk := range risks {
		if risk == nil || risk.Status != db.TaskTargetHoneypotStatusSuspected || risk.Port == nil || *risk.Port <= 0 ||
			!targetHoneypotPlannerSummaryMentionsPort(summary, *risk.Port) || latest[risk.ID] == nil {
			continue
		}
		assets, err := s.m.Assets().GetByIDs([]int64{risk.AssetID})
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("load Planner analysis candidate %d: %w", risk.ID, err)
			}
			continue
		}
		if len(assets) != 1 || !targetHoneypotAssetBelongsToTask(assets[0], taskID) {
			continue
		}
		var relatedAssets []db.TargetHoneypotRelatedAsset
		if host := targetHoneypotAssetHost(assets[0]); host != "" {
			relatedAssets, err = s.m.Assets().TargetHoneypotRelatedAssets(taskID, host, *risk.Port, risk.Scheme, assets[0].IP)
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("load Planner analysis endpoint context for candidate %d: %w", risk.ID, err)
				}
				continue
			}
		}
		facts, err := targetHoneypotRelatedFactsForIntents(task.Store, assets[0], relatedAssets, risk, intentIDs)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("load Planner analysis facts for candidate %d: %w", risk.ID, err)
			}
			continue
		}
		activities, err := targetHoneypotRelatedActivity(task.Store, assets[0], relatedAssets, risk)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("load Planner analysis activity for candidate %d: %w", risk.ID, err)
			}
			continue
		}
		triggerAssetIDs := make(map[int64]struct{})
		for _, fact := range facts {
			if _, fromCompletedIntent := intentIDs[fact.IntentID]; fromCompletedIntent && fact.IntentState == "done" && fact.AssetID > 0 {
				triggerAssetIDs[fact.AssetID] = struct{}{}
			}
		}
		triggerActivity := false
		for _, activity := range activities {
			if _, fromCompletedIntent := intentIDs[activity.IntentID]; fromCompletedIntent && activity.IntentState == "done" {
				triggerActivity = true
				break
			}
		}
		if !triggerActivity && (len(triggerAssetIDs) == 0 || !targetHoneypotFactTouchesCandidate(assets[0].ID, relatedAssets, triggerAssetIDs)) {
			continue
		}

		input, err := s.m.pg.TaskTargetHoneypotLLMAssessmentInput(taskID, latest[risk.ID].ID)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("load Planner analysis assessment input %d: %w", latest[risk.ID].ID, err)
			}
			continue
		}
		var previous targetHoneypotLLMSummary
		if err := json.Unmarshal(input, &previous); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("decode Planner analysis assessment input %d: %w", latest[risk.ID].ID, err)
			}
			continue
		}
		evidence, hasDirectEvidence, err := targetHoneypotAssessmentEvidenceFromSummary(previous)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("restore direct evidence for Planner candidate %d: %w", risk.ID, err)
			}
			continue
		}
		if !hasDirectEvidence {
			continue
		}
		evidence.RelatedFacts = facts
		evidence.RelatedActivity = activities
		s.queueTargetHoneypotLLMAssessment(task, risk, evidence)
	}
	return firstErr
}

func targetHoneypotIntentCompleted(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

func targetHoneypotPlannerSummaryMentionsPort(summary string, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	value := strconv.Itoa(port)
	for offset := 0; offset <= len(summary)-len(value); offset++ {
		if summary[offset:offset+len(value)] != value {
			continue
		}
		beforeDigit := offset > 0 && summary[offset-1] >= '0' && summary[offset-1] <= '9'
		after := offset + len(value)
		afterDigit := after < len(summary) && summary[after] >= '0' && summary[after] <= '9'
		if !beforeDigit && !afterDigit {
			return true
		}
	}
	return false
}

func (s *Server) reassessTargetHoneypotsAfterFacts(task *Task, taskID int64, facts []agent.TargetHoneypotFact) error {
	if s == nil || task == nil || !task.AntiHoneypotEnabled || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return errors.New("蜜罐事实重评估上下文不可用")
	}
	unlock := s.lockTargetHoneypotFactReassessment(taskID)
	defer unlock()

	factIDs := make(map[int64]struct{}, len(facts))
	assetIDs := make(map[int64]struct{})
	currentIntentIDs := make(map[int64]struct{})
	for _, fact := range facts {
		if fact.FactID <= 0 || fact.IntentID <= 0 {
			continue
		}
		factIDs[fact.FactID] = struct{}{}
		currentIntentIDs[fact.IntentID] = struct{}{}
		for _, assetID := range fact.AssetIDs {
			if assetID > 0 {
				assetIDs[assetID] = struct{}{}
			}
		}
	}
	if len(factIDs) == 0 {
		return nil
	}
	var firstErr error
	for intentID := range currentIntentIDs {
		if _, err := s.m.Assets().EnsureTaskTargetHoneypotProbeCandidates(taskID, intentID); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("ensure candidates for fact intent %d: %w", intentID, err)
		}
	}
	risks, err := s.m.pg.ListTaskTargetHoneypots(taskID)
	if err != nil {
		return fmt.Errorf("list task honeypot candidates: %w", err)
	}
	riskIDs := make([]int64, 0, len(risks))
	for _, risk := range risks {
		if risk != nil && risk.Status == db.TaskTargetHoneypotStatusSuspected && risk.Port != nil && *risk.Port > 0 {
			riskIDs = append(riskIDs, risk.ID)
		}
	}
	latest, err := s.m.pg.LatestTaskTargetHoneypotLLMAssessments(taskID, riskIDs)
	if err != nil {
		return fmt.Errorf("list latest honeypot assessments: %w", err)
	}
	for _, risk := range risks {
		if risk == nil || risk.Status != db.TaskTargetHoneypotStatusSuspected || risk.Port == nil || *risk.Port <= 0 || latest[risk.ID] == nil {
			continue
		}
		assets, err := s.m.Assets().GetByIDs([]int64{risk.AssetID})
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("load candidate asset %d: %w", risk.AssetID, err)
			}
			continue
		}
		if len(assets) != 1 || !targetHoneypotAssetBelongsToTask(assets[0], taskID) {
			continue
		}
		var relatedAssets []db.TargetHoneypotRelatedAsset
		if _, factAnchoredToCandidate := assetIDs[assets[0].ID]; !factAnchoredToCandidate {
			if host := targetHoneypotAssetHost(assets[0]); host != "" {
				relatedAssets, err = s.m.Assets().TargetHoneypotRelatedAssets(taskID, host, *risk.Port, risk.Scheme, assets[0].IP)
				if err != nil {
					if firstErr == nil {
						firstErr = fmt.Errorf("load related assets for candidate %d: %w", risk.ID, err)
					}
					continue
				}
			}
			if !targetHoneypotFactTouchesCandidate(assets[0].ID, relatedAssets, assetIDs) {
				continue
			}
		}
		currentFacts, err := targetHoneypotRelatedFactsForIntents(task.Store, assets[0], relatedAssets, risk, currentIntentIDs)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("load related facts for candidate %d: %w", risk.ID, err)
			}
			continue
		}
		if !targetHoneypotFactSetContainsNew(currentFacts, factIDs) {
			continue
		}
		input, err := s.m.pg.TaskTargetHoneypotLLMAssessmentInput(taskID, latest[risk.ID].ID)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("load previous assessment input %d: %w", latest[risk.ID].ID, err)
			}
			continue
		}
		var summary targetHoneypotLLMSummary
		if err := json.Unmarshal(input, &summary); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("decode previous assessment input %d: %w", latest[risk.ID].ID, err)
			}
			continue
		}
		evidence, hasDirectEvidence, err := targetHoneypotAssessmentEvidenceFromSummary(summary)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("restore direct evidence for candidate %d: %w", risk.ID, err)
			}
			continue
		}
		if !hasDirectEvidence {
			continue
		}
		// Preserve facts from the reporting intent; the ordinary queue path only
		// reloads facts from the candidate's original intent.
		evidence.RelatedFacts = currentFacts
		s.queueTargetHoneypotLLMAssessment(task, risk, evidence)
	}
	return firstErr
}

func targetHoneypotFactTouchesCandidate(primaryAssetID int64, related []db.TargetHoneypotRelatedAsset, factAssetIDs map[int64]struct{}) bool {
	if _, ok := factAssetIDs[primaryAssetID]; ok {
		return true
	}
	for _, asset := range related {
		if _, ok := factAssetIDs[asset.ID]; ok {
			return true
		}
	}
	return false
}

func targetHoneypotAssetBelongsToTask(asset *db.Asset, taskID int64) bool {
	if asset == nil || taskID <= 0 {
		return false
	}
	for _, associatedTaskID := range asset.TaskIDs {
		if associatedTaskID == taskID {
			return true
		}
	}
	return false
}

func targetHoneypotFactSetContainsNew(current []targetHoneypotLLMRelatedFact, newFactIDs map[int64]struct{}) bool {
	for _, fact := range current {
		if _, isNew := newFactIDs[fact.FactID]; isNew {
			return true
		}
	}
	return false
}

type targetHoneypotTLSObservation struct {
	Version           string   `json:"version"`
	CipherSuite       string   `json:"cipher_suite,omitempty"`
	ALPN              string   `json:"alpn,omitempty"`
	Subject           string   `json:"subject,omitempty"`
	Issuer            string   `json:"issuer,omitempty"`
	DNSNames          []string `json:"dns_names,omitempty"`
	NotBefore         string   `json:"not_before,omitempty"`
	NotAfter          string   `json:"not_after,omitempty"`
	SHA256Fingerprint string   `json:"sha256_fingerprint,omitempty"`
}

func (s *Server) recordTargetHoneypotSignal(task *Task, taskID int64, source string, preserveHighConfidence bool, signal agent.TargetHoneypotSignal, evidence *targetHoneypotAssessmentEvidence) (agent.TargetHoneypotReportResult, error) {
	if task == nil || taskID <= 0 || signal.TaskID != taskID || signal.IntentID <= 0 || signal.AssetID <= 0 {
		return agent.TargetHoneypotReportResult{}, errors.New("目标侧蜜罐线索上下文无效")
	}
	switch signal.Signal {
	case "deception_fingerprint", "interaction_trap", "malicious_file_delivery", "inconsistent_service", "service_observation":
	default:
		return agent.TargetHoneypotReportResult{}, errors.New("目标侧蜜罐线索分类无效")
	}
	switch signal.Confidence {
	case "low", "medium", "high":
	default:
		return agent.TargetHoneypotReportResult{}, errors.New("目标侧蜜罐线索置信度无效")
	}
	confidence := signal.Confidence
	if source != "detector" && !preserveHighConfidence && confidence == "high" {
		confidence = "medium"
	}
	signal.Confidence = confidence
	riskSignal := signal
	if source == "detector" {
		riskSignal = targetHoneypotDetectorRiskSignal(signal)
	}
	input := db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: riskSignal.AssetID, IntentID: riskSignal.IntentID,
		Port: riskSignal.Port, Scheme: riskSignal.Scheme, ApplicationProtocol: riskSignal.ApplicationProtocol,
		Source: source, Signal: riskSignal.Signal, Confidence: riskSignal.Confidence,
	}
	if input.Signal == "service_observation" && input.Confidence == "low" && (source == "worker" || source == "detector") {
		risk, created, err := s.m.pg.RecordTaskTargetHoneypotCandidate(input)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		if risk == nil {
			return agent.TargetHoneypotReportResult{}, errors.New("服务观察未生成蜜罐探测候选")
		}
		if created {
			task.Notify()
		}
		featureSignal := targetHoneypotFeatureSignalForRisk(signal, risk)
		if err := s.persistTargetHoneypotFeatureSnapshot(taskID, risk.ID, source, featureSignal, evidence); err != nil {
			log.Printf("[target-honeypot-features] task %d risk %d 保存特征快照失败: %v", taskID, risk.ID, err)
		}
		s.queueTargetHoneypotLLMAssessment(task, risk, evidence)
		return agent.TargetHoneypotReportResult{RiskID: risk.ID, Status: risk.Status}, nil
	}
	decision, recordErr := s.m.pg.RecordTaskTargetHoneypotWithDecision(input)
	if recordErr != nil {
		return agent.TargetHoneypotReportResult{}, recordErr
	}
	if decision.Changed {
		task.Notify()
	}
	featureSignal := targetHoneypotFeatureSignalForRisk(signal, decision.Risk)
	if err := s.persistTargetHoneypotFeatureSnapshot(taskID, decision.Risk.ID, source, featureSignal, evidence); err != nil {
		log.Printf("[target-honeypot-features] task %d risk %d 保存特征快照失败: %v", taskID, decision.Risk.ID, err)
	}
	// Planner signals are hypotheses, so they cannot independently trigger the model review.
	if source != "planner" {
		s.queueTargetHoneypotLLMAssessment(task, decision.Risk, evidence)
	}
	return agent.TargetHoneypotReportResult{RiskID: decision.Risk.ID, Status: db.TaskTargetHoneypotStatusSuspected}, nil
}

type targetHoneypotFactSource struct {
	AssetID         int64
	AssetURL        string
	Port            int
	Scheme          string
	ServiceType     string
	ServiceName     string
	ContextRelation string
}

func targetHoneypotRelatedFacts(store *db.ExplorationStore, primary *db.Asset, related []db.TargetHoneypotRelatedAsset, risk *db.TaskTargetHoneypot) ([]targetHoneypotLLMRelatedFact, error) {
	currentIntentIDs := make(map[int64]struct{}, 1)
	if risk != nil && risk.IntentID != nil && *risk.IntentID > 0 {
		currentIntentIDs[*risk.IntentID] = struct{}{}
	}
	return targetHoneypotRelatedFactsForIntents(store, primary, related, risk, currentIntentIDs)
}

func targetHoneypotRelatedFactsForIntents(store *db.ExplorationStore, primary *db.Asset, related []db.TargetHoneypotRelatedAsset, risk *db.TaskTargetHoneypot, currentIntentIDs map[int64]struct{}) ([]targetHoneypotLLMRelatedFact, error) {
	if store == nil || primary == nil || primary.ID <= 0 || risk == nil || risk.Port == nil || *risk.Port < 1 || *risk.Port > 65535 {
		return nil, nil
	}
	assetIPs := targetHoneypotAssetIPs(primary, related)
	assetIDs := []int64{primary.ID}
	if primary.Type == "ip" {
		assetIDs = assetIDs[:0]
	}
	primaryRelation := "same_asset"
	primaryPort, primaryScheme := *risk.Port, risk.Scheme
	if primary.Type == "ip" {
		primaryRelation = "same_host_asset"
		primaryPort, primaryScheme = 0, ""
	}
	sources := map[int64]targetHoneypotFactSource{
		primary.ID: {
			AssetID: primary.ID, AssetURL: targetHoneypotRelatedAssetURL(primary.URL),
			Port: primaryPort, Scheme: primaryScheme, ServiceType: primary.ServiceType,
			ServiceName: primary.ServiceName, ContextRelation: primaryRelation,
		},
	}
	for _, asset := range related {
		if asset.ID <= 0 || asset.ID == primary.ID {
			continue
		}
		if asset.Type == "ip" {
			assetIP := targetHoneypotNormalizedIP(asset.IP)
			if assetIP == "" || !targetHoneypotStringContains(assetIPs, assetIP) {
				continue
			}
			if _, exists := sources[asset.ID]; exists {
				continue
			}
			assetIDs = append(assetIDs, asset.ID)
			sources[asset.ID] = targetHoneypotFactSource{
				AssetID: asset.ID, Port: 0, Scheme: "", ContextRelation: "same_host_asset",
			}
			continue
		}
		if asset.Type != "service" && asset.Type != "endpoint" {
			continue
		}
		host := targetHoneypotRelatedAssetHost(asset)
		if !targetHoneypotRelatedAssetMatchesPrimary(primary, asset) || host == "" {
			continue
		}
		port, scheme := targetHoneypotRelatedAssetEndpoint(asset)
		if asset.Type == "endpoint" && (port != *risk.Port || scheme != risk.Scheme) {
			continue
		}
		if _, exists := sources[asset.ID]; exists {
			continue
		}
		relation := "same_host_service"
		if port == *risk.Port && scheme == risk.Scheme {
			relation = "same_endpoint_port"
		}
		assetIDs = append(assetIDs, asset.ID)
		sources[asset.ID] = targetHoneypotFactSource{
			AssetID: asset.ID, AssetURL: targetHoneypotRelatedAssetURL(asset.URL),
			Port: port, Scheme: scheme, ServiceType: asset.ServiceType,
			ServiceName: asset.ServiceName, ContextRelation: relation,
		}
	}
	if primary.Type == "ip" {
		assetIDs = append(assetIDs, primary.ID)
	}
	activeIntentIDs := make([]int64, 0, len(currentIntentIDs)+1)
	seenIntentIDs := make(map[int64]struct{}, len(currentIntentIDs)+1)
	for intentID := range currentIntentIDs {
		if intentID > 0 {
			activeIntentIDs = append(activeIntentIDs, intentID)
			seenIntentIDs[intentID] = struct{}{}
		}
	}
	if risk.IntentID != nil && *risk.IntentID > 0 {
		if _, exists := seenIntentIDs[*risk.IntentID]; !exists {
			activeIntentIDs = append(activeIntentIDs, *risk.IntentID)
		}
	}
	items, err := store.AssetFactsFromAssetsForIntents(assetIDs, targetHoneypotLLMRelatedFactLimit, activeIntentIDs)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}

	facts := make([]targetHoneypotLLMRelatedFact, 0, len(items))
	for _, item := range items {
		var payload struct {
			Summary    string `json:"summary"`
			Detail     string `json:"detail"`
			Evidence   string `json:"evidence"`
			Confidence string `json:"confidence"`
		}
		if err := json.Unmarshal(item.Payload, &payload); err != nil {
			return nil, err
		}
		if strings.TrimSpace(payload.Summary) == "" && strings.TrimSpace(payload.Detail) == "" && strings.TrimSpace(payload.Evidence) == "" {
			continue
		}
		confidence := strings.TrimSpace(payload.Confidence)
		if confidence != "observed" && confidence != "inferred" {
			confidence = ""
		}
		source, exists := sources[item.AssetID]
		if !exists {
			continue
		}
		fact := targetHoneypotLLMRelatedFact{
			AssetID: source.AssetID, AssetURL: source.AssetURL, Port: source.Port, Scheme: source.Scheme,
			ServiceType: source.ServiceType, ServiceName: source.ServiceName, ContextRelation: source.ContextRelation,
			FactID: item.FactID, IntentID: item.IntentID, IntentState: item.IntentState,
			Summary: payload.Summary, Detail: payload.Detail, Evidence: payload.Evidence, Confidence: confidence,
		}
		if fact.ContextRelation == "same_host_asset" && targetHoneypotFactExplicitlyMatchesEndpoint(fact, targetHoneypotEndpointHosts(primary, related), risk) {
			fact.ContextRelation = "same_endpoint_port"
			fact.Port = *risk.Port
			fact.Scheme = risk.Scheme
		}
		facts = append(facts, fact)
	}
	return facts, nil
}

func targetHoneypotRelatedActivity(store *db.ExplorationStore, primary *db.Asset, related []db.TargetHoneypotRelatedAsset, risk *db.TaskTargetHoneypot) ([]targetHoneypotLLMRelatedActivity, error) {
	if store == nil || primary == nil || primary.ID <= 0 || risk == nil || risk.Port == nil || *risk.Port < 1 || *risk.Port > 65535 {
		return nil, nil
	}
	assetIPs := targetHoneypotAssetIPs(primary, related)
	assetIDs := make([]int64, 0, len(related)+1)
	sources := make(map[int64]targetHoneypotFactSource, len(related)+1)
	if primary.Type != "ip" {
		assetIDs = append(assetIDs, primary.ID)
	}
	primaryRelation := "same_asset"
	primaryPort, primaryScheme := *risk.Port, risk.Scheme
	if primary.Type == "ip" {
		primaryRelation = "same_host_asset"
		primaryPort, primaryScheme = 0, ""
	}
	sources[primary.ID] = targetHoneypotFactSource{
		AssetID: primary.ID, AssetURL: targetHoneypotRelatedAssetURL(primary.URL),
		Port: primaryPort, Scheme: primaryScheme, ServiceType: primary.ServiceType,
		ServiceName: primary.ServiceName, ContextRelation: primaryRelation,
	}

	endpointHosts := targetHoneypotEndpointHosts(primary, related)
	patterns := make([]string, 0, len(endpointHosts)*3)
	for _, host := range endpointHosts {
		patterns = append(patterns, targetHoneypotEndpointActivityPatterns(host, *risk.Port, risk.Scheme)...)
	}
	for _, asset := range related {
		if asset.ID <= 0 || asset.ID == primary.ID {
			continue
		}
		if asset.Type == "ip" {
			assetIP := targetHoneypotNormalizedIP(asset.IP)
			if assetIP == "" || !targetHoneypotStringContains(assetIPs, assetIP) {
				continue
			}
			if _, exists := sources[asset.ID]; exists {
				continue
			}
			assetIDs = append(assetIDs, asset.ID)
			sources[asset.ID] = targetHoneypotFactSource{
				AssetID: asset.ID, ContextRelation: "same_host_asset",
			}
			continue
		}
		if asset.Type != "service" && asset.Type != "endpoint" {
			continue
		}
		host := targetHoneypotRelatedAssetHost(asset)
		if !targetHoneypotRelatedAssetMatchesPrimary(primary, asset) || host == "" {
			continue
		}
		port, scheme := targetHoneypotRelatedAssetEndpoint(asset)
		if asset.Type == "endpoint" && (port != *risk.Port || scheme != risk.Scheme) {
			continue
		}
		if _, exists := sources[asset.ID]; exists {
			continue
		}
		relation := "same_host_service"
		if port == *risk.Port && scheme == risk.Scheme {
			relation = "same_endpoint_port"
			assetIDs = append(assetIDs, asset.ID)
			for _, endpointHost := range endpointHosts {
				patterns = append(patterns, targetHoneypotEndpointActivityPatterns(endpointHost, port, scheme)...)
			}
		}
		sources[asset.ID] = targetHoneypotFactSource{
			AssetID: asset.ID, AssetURL: targetHoneypotRelatedAssetURL(asset.URL),
			Port: port, Scheme: scheme, ServiceType: asset.ServiceType,
			ServiceName: asset.ServiceName, ContextRelation: relation,
		}
	}
	if primary.Type == "ip" {
		assetIDs = append(assetIDs, primary.ID)
	}
	items, err := store.AssetActivitiesForEndpoint(assetIDs, patterns, 64)
	if err != nil {
		return nil, err
	}
	type activityCallKey struct {
		intentID  int64
		toolUseID string
	}
	type activityEndpointMatch struct {
		basis string
		host  string
	}
	matchedCalls := make(map[activityCallKey]activityEndpointMatch)
	for _, item := range items {
		if item.Kind != "tool_use" {
			continue
		}
		for _, host := range endpointHosts {
			basis, matches := targetHoneypotActivityEndpointMatch(item.Summary+"\n"+item.Detail, host, *risk.Port, risk.Scheme)
			if matches {
				matchedCalls[activityCallKey{intentID: item.IntentID, toolUseID: item.ToolUseID}] = activityEndpointMatch{basis: basis, host: host}
				break
			}
		}
	}
	activities := make([]targetHoneypotLLMRelatedActivity, 0, min(len(items), targetHoneypotLLMRelatedActivityLimit))
	for _, item := range items {
		match, matches := matchedCalls[activityCallKey{intentID: item.IntentID, toolUseID: item.ToolUseID}]
		source, exists := sources[item.AssetID]
		if !matches || !exists || len(activities) == targetHoneypotLLMRelatedActivityLimit {
			continue
		}
		activities = append(activities, targetHoneypotLLMRelatedActivity{
			AssetID: source.AssetID, AssetURL: source.AssetURL,
			MatchedEndpoint:    targetHoneypotEndpointActivityURL(match.host, *risk.Port, risk.Scheme),
			EndpointMatchBasis: match.basis,
			Port:               source.Port, Scheme: source.Scheme,
			ContextRelation: source.ContextRelation, ActivityID: item.ActivityID,
			IntentID: item.IntentID, IntentState: item.IntentState, ToolUseID: item.ToolUseID,
			Kind: item.Kind, Tool: item.Tool, IsError: item.IsError, Summary: item.Summary, Detail: item.Detail,
		})
	}
	return activities, nil
}

func targetHoneypotEndpointActivityURL(host string, port int, scheme string) string {
	host = strings.TrimSpace(host)
	if host == "" || port < 1 || port > 65535 || (scheme != "http" && scheme != "https" && scheme != "tcp") {
		return ""
	}
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(port))}).String()
}

func targetHoneypotActivityEndpointMatch(content, host string, port int, scheme string) (string, bool) {
	host = strings.TrimSpace(host)
	if host == "" || port < 1 || port > 65535 || (scheme != "http" && scheme != "https" && scheme != "tcp") {
		return "", false
	}
	content = strings.ToLower(content)
	hostPort := strings.ToLower(net.JoinHostPort(host, strconv.Itoa(port)))
	expected := scheme + "://" + hostPort
	if strings.Contains(content, expected) {
		return "scheme_host_port", true
	}
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		defaultHost := strings.ToLower(host)
		if parsedIP := net.ParseIP(host); parsedIP != nil && strings.Contains(host, ":") {
			defaultHost = "[" + defaultHost + "]"
		}
		defaultOrigin := scheme + "://" + defaultHost + "/"
		if strings.Contains(content, defaultOrigin) {
			return "scheme_host_port", true
		}
	}
	for _, otherScheme := range []string{"http", "https", "tcp"} {
		if otherScheme != scheme && strings.Contains(content, otherScheme+"://"+hostPort) {
			return "", false
		}
	}
	if strings.Contains(content, hostPort) {
		return "host_port", true
	}
	return "", false
}

func targetHoneypotEndpointActivityPatterns(host string, port int, scheme string) []string {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || port < 1 || port > 65535 {
		return nil
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	tokens := []string{hostPort, host + ":" + strconv.Itoa(port), scheme + "://" + hostPort}
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		defaultHost := host
		if parsedIP := net.ParseIP(host); parsedIP != nil && strings.Contains(host, ":") {
			defaultHost = "[" + host + "]"
		}
		tokens = append(tokens, scheme+"://"+defaultHost+"/", scheme+"://"+defaultHost+"?")
	}
	patterns := make([]string, 0, len(tokens))
	seen := make(map[string]struct{}, len(tokens))
	escapeLike := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	for _, token := range tokens {
		if _, exists := seen[token]; exists {
			continue
		}
		seen[token] = struct{}{}
		patterns = append(patterns, "%"+escapeLike.Replace(token)+"%")
	}
	return patterns
}

func targetHoneypotAssetHost(asset *db.Asset) string {
	if asset == nil {
		return ""
	}
	if parsed, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	if strings.TrimSpace(asset.Domain) != "" {
		return asset.Domain
	}
	return asset.IP
}

func targetHoneypotRelatedAssetHost(asset db.TargetHoneypotRelatedAsset) string {
	if parsed, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	if strings.TrimSpace(asset.Domain) != "" {
		return asset.Domain
	}
	return asset.IP
}

func targetHoneypotRelatedAssetEndpoint(asset db.TargetHoneypotRelatedAsset) (int, string) {
	port := asset.Port
	scheme := ""
	if parsed, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil {
		scheme = strings.ToLower(parsed.Scheme)
		if parsedPort := parsed.Port(); parsedPort != "" {
			if value, err := strconv.Atoi(parsedPort); err == nil {
				port = value
			}
		}
		if port == 0 {
			switch scheme {
			case "http":
				port = 80
			case "https":
				port = 443
			}
		}
	}
	if scheme == "" {
		switch strings.ToLower(strings.TrimSpace(asset.ServiceType)) {
		case "http":
			scheme = "http"
		case "https":
			scheme = "https"
		default:
			scheme = "tcp"
		}
	}
	return port, scheme
}

func targetHoneypotNormalizedIP(value string) string {
	parsed := net.ParseIP(strings.TrimSpace(value))
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func targetHoneypotAssetIPs(primary *db.Asset, related []db.TargetHoneypotRelatedAsset) []string {
	if primary == nil {
		return nil
	}
	primaryHost := targetHoneypotAssetHost(primary)
	primaryIP := targetHoneypotNormalizedIP(primary.IP)
	if primary.Type == "ip" && primaryIP == "" {
		primaryIP = targetHoneypotNormalizedIP(primaryHost)
	}
	ips := make([]string, 0, min(len(related)+1, 8))
	seen := make(map[string]struct{}, 8)
	add := func(value string) {
		ip := targetHoneypotNormalizedIP(value)
		if ip == "" {
			return
		}
		if _, exists := seen[ip]; exists {
			return
		}
		seen[ip] = struct{}{}
		if len(ips) < 8 {
			ips = append(ips, ip)
		}
	}
	add(primary.IP)
	if primary.Type == "ip" {
		add(primaryHost)
	}
	for _, asset := range related {
		if asset.Type == "ip" {
			add(asset.IP)
			continue
		}
		if asset.Type != "service" && asset.Type != "endpoint" {
			continue
		}
		if targetHoneypotHostsMatch(primaryHost, targetHoneypotRelatedAssetHost(asset)) ||
			(primaryIP != "" && primaryIP == targetHoneypotNormalizedIP(asset.IP)) {
			add(asset.IP)
		}
	}
	return ips
}

func targetHoneypotEndpointHosts(primary *db.Asset, related []db.TargetHoneypotRelatedAsset) []string {
	if primary == nil {
		return nil
	}
	hosts := []string{targetHoneypotAssetHost(primary)}
	hosts = append(hosts, targetHoneypotAssetIPs(primary, related)...)
	result := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		host = strings.TrimSpace(strings.TrimSuffix(host, "."))
		if host == "" {
			continue
		}
		key := strings.ToLower(host)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, host)
	}
	return result
}

func targetHoneypotRelatedAssetMatchesPrimary(primary *db.Asset, asset db.TargetHoneypotRelatedAsset) bool {
	return primary != nil && targetHoneypotHostsMatch(targetHoneypotAssetHost(primary), targetHoneypotRelatedAssetHost(asset))
}

func targetHoneypotStringContains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func targetHoneypotFactExplicitlyMatchesEndpoint(fact targetHoneypotLLMRelatedFact, hosts []string, risk *db.TaskTargetHoneypot) bool {
	if risk == nil || risk.Port == nil || *risk.Port < 1 || *risk.Port > 65535 {
		return false
	}
	content := fact.Summary + "\n" + fact.Detail + "\n" + fact.Evidence
	for _, host := range hosts {
		basis, matched := targetHoneypotActivityEndpointMatch(content, host, *risk.Port, risk.Scheme)
		if matched && basis == "scheme_host_port" {
			return true
		}
	}
	return false
}

// corroboratedTargetHoneypotInput records the control-plane conclusion, rather
// than attributing the automatic stop-loss to either contributing observation.
func corroboratedTargetHoneypotInput(input db.TaskTargetHoneypotInput) db.TaskTargetHoneypotInput {
	input.IntentID = 0
	input.Source = "aggregator"
	input.Signal = "corroborated_behavior"
	input.Confidence = "medium"
	return input
}

func targetHoneypotReportResult(result *db.TaskTargetHoneypotIsolation) agent.TargetHoneypotReportResult {
	if result == nil || result.Risk == nil {
		return agent.TargetHoneypotReportResult{}
	}
	return agent.TargetHoneypotReportResult{
		RiskID:                    result.Risk.ID,
		Status:                    result.Risk.Status,
		AutomaticAvoidanceApplied: result.AvoidanceApplied,
	}
}

func corroboratesTargetHoneypotSignal(previous *db.TaskTargetHoneypot, current db.TaskTargetHoneypotInput) bool {
	return db.CorroboratesTaskTargetHoneypotSignal(previous, current)
}

func targetHoneypotDetectorRiskSignal(signal agent.TargetHoneypotSignal) agent.TargetHoneypotSignal {
	signal.Signal = "service_observation"
	signal.Confidence = "low"
	return signal
}

// targetHoneypotHTTPDetectionReporter attaches the unmodified HTTP exchange only
// after resolving the request to an already anchored task asset.
func (s *Server) targetHoneypotHTTPDetectionReporter(task *Task) agent.TargetHoneypotHTTPDetectionReporter {
	if task == nil || !task.AntiHoneypotEnabled || s.m.pg == nil {
		return nil
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		log.Printf("[target-honeypot] 无法为任务 %q 配置 Runner HTTP 检测: %v", task.ID, err)
		return nil
	}
	return func(detection agent.TargetHoneypotHTTPDetection) (agent.TargetHoneypotReportResult, error) {
		if detection.TaskID != taskID || detection.IntentID <= 0 {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner HTTP 蜜罐检测上下文无效")
		}
		assetID, matched, err := s.m.Assets().MatchIntentTargetURL(taskID, detection.IntentID, detection.TargetURL)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		if !matched {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner HTTP 蜜罐信号未匹配到当前 Intent 已锚定资产")
		}
		evidence := &targetHoneypotAssessmentEvidence{
			TargetURL: detection.TargetURL, RequestMethod: detection.RequestMethod,
			RequestHeaders: detection.RequestHeaders, RequestBody: detection.RequestBody,
			ResponseStatus: detection.ResponseStatus, ResponseHeaders: detection.ResponseHeaders,
			ResponseBody: detection.ResponseBody, ResponseBodyTruncated: detection.ResponseBodyTruncated,
			HTTPProbeAttempted: detection.HTTPProbeAttempted, HTTPProbeFailed: detection.HTTPProbeFailed,
			HTTPAllowInvalidTLSCert: detection.HTTPAllowInvalidTLSCert,
		}
		if detection.TCPProbe != nil {
			evidence.TCPProbeAvailable = true
			evidence.TCPProbeKind = detection.TCPProbe.Kind
			evidence.TCPApplicationRequestSent = detection.TCPProbe.ApplicationRequestSent
			evidence.TCPProbeResponse = append([]byte(nil), detection.TCPProbe.Data...)
			evidence.TCPProbeTruncated = detection.TCPProbe.Truncated
			evidence.TCPResponsePhase = detection.TCPProbe.ResponsePhase
			evidence.TCPResponseTermination = detection.TCPProbe.ResponseTermination
			evidence.TCPProbeTiming = detection.TCPProbe.Timing
			evidence.TCPProbeError = detection.TCPProbe.Error
			if detection.TCPProbe.TLS != nil {
				evidence.TCPProbeTLS = &targetHoneypotTLSObservation{
					Version: detection.TCPProbe.TLS.Version, CipherSuite: detection.TCPProbe.TLS.CipherSuite,
					ALPN: detection.TCPProbe.TLS.ALPN, Subject: detection.TCPProbe.TLS.Subject,
					Issuer: detection.TCPProbe.TLS.Issuer, DNSNames: append([]string(nil), detection.TCPProbe.TLS.DNSNames...),
					NotBefore: detection.TCPProbe.TLS.NotBefore, NotAfter: detection.TCPProbe.TLS.NotAfter,
					SHA256Fingerprint: detection.TCPProbe.TLS.SHA256Fingerprint,
				}
			}
		}
		port, err := targetHoneypotPort(detection.TargetURL)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		targetURL, err := url.Parse(detection.TargetURL)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		return s.recordTargetHoneypotSignal(task, taskID, "detector", true, agent.TargetHoneypotSignal{
			TaskID: taskID, IntentID: detection.IntentID, AssetID: assetID,
			Port: port, Scheme: strings.ToLower(targetURL.Scheme),
			Signal: detection.Signal, Confidence: detection.Confidence,
		}, evidence)
	}
}

func (s *Server) targetHoneypotTCPDetectionReporter(task *Task) agent.TargetHoneypotTCPDetectionReporter {
	if task == nil || !task.AntiHoneypotEnabled || s.m.pg == nil {
		return nil
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		log.Printf("[target-honeypot] 无法为任务 %q 配置 Runner TCP 探测: %v", task.ID, err)
		return nil
	}
	return func(detection agent.TargetHoneypotTCPDetection) (agent.TargetHoneypotReportResult, error) {
		if detection.TaskID != taskID || detection.IntentID <= 0 || detection.RiskID <= 0 || detection.Port < 1 || detection.Port > 65535 {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner TCP 蜜罐检测上下文无效")
		}
		if (detection.ResponseTermination != "" && !validTargetHoneypotTCPResponseTermination(detection.ResponseTermination)) ||
			(detection.ResponsePhase != "" && (detection.ResponseTermination == "" ||
				!targetHoneypotTCPResponsePhaseConsistent(detection.ResponsePhase, detection.ApplicationRequestSent))) {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner TCP 响应阶段或结束状态无效")
		}
		target, matched, err := s.m.Assets().TaskTargetHoneypotProbeTargetForActiveAttempt(taskID, detection.IntentID, detection.RiskID)
		if err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		if !matched {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner TCP 蜜罐信号未匹配到当前 Intent 的运行中候选服务")
		}
		scheme := strings.ToLower(strings.TrimSpace(detection.Scheme))
		if scheme == "" {
			scheme = "tcp"
		}
		if target.Host != detection.Host || target.Port != detection.Port || target.Scheme != scheme {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner TCP 蜜罐信号未匹配到当前 Intent 已锚定候选服务")
		}
		if detection.ProbeApplicationProtocol != target.ProbeApplicationProtocol {
			return agent.TargetHoneypotReportResult{}, errors.New("Runner TCP 蜜罐信号与当前探测模板不一致")
		}
		if err := validateTargetHoneypotTCPHTTPExchange(detection, target); err != nil {
			return agent.TargetHoneypotReportResult{}, err
		}
		evidence := &targetHoneypotAssessmentEvidence{
			TCPProbeAvailable: detection.ProbeKind != "" || len(detection.Response) > 0 || detection.TLS != nil,
			TCPProbeKind:      detection.ProbeKind, TCPApplicationRequestSent: detection.ApplicationRequestSent,
			TCPProbeApplicationProtocol: detection.ProbeApplicationProtocol,
			TCPProbeResponse:            append([]byte(nil), detection.Response...),
			TCPProbeTruncated:           detection.Truncated, TCPResponsePhase: detection.ResponsePhase,
			TCPResponseTermination: detection.ResponseTermination,
			TCPProbeTiming:         detection.ProbeTiming,
			TCPProbeError:          detection.ProbeError,
			HTTPProbeAttempted:     detection.HTTPProbeAttempted, HTTPProbeFailed: detection.HTTPProbeFailed,
			HTTPAllowInvalidTLSCert: detection.HTTPAllowInvalidTLSCert,
		}
		if detection.HTTPURL != "" || detection.HTTPMethod != "" || len(detection.HTTPRequestHeaders) > 0 || detection.HTTPStatus != 0 || len(detection.HTTPHeaders) > 0 || len(detection.HTTPBody) > 0 {
			evidence.TargetURL = detection.HTTPURL
			evidence.RequestMethod = detection.HTTPMethod
			evidence.RequestHeaders = detection.HTTPRequestHeaders
			evidence.ResponseStatus = detection.HTTPStatus
			evidence.ResponseHeaders = detection.HTTPHeaders
			evidence.ResponseBody = append([]byte(nil), detection.HTTPBody...)
			evidence.ResponseBodyTruncated = detection.HTTPBodyTruncated
		}
		if detection.TLS != nil {
			evidence.TCPProbeTLS = &targetHoneypotTLSObservation{
				Version: detection.TLS.Version, CipherSuite: detection.TLS.CipherSuite,
				ALPN: detection.TLS.ALPN, Subject: detection.TLS.Subject, Issuer: detection.TLS.Issuer,
				DNSNames:  append([]string(nil), detection.TLS.DNSNames...),
				NotBefore: detection.TLS.NotBefore, NotAfter: detection.TLS.NotAfter,
				SHA256Fingerprint: detection.TLS.SHA256Fingerprint,
			}
		}
		if detection.HTTPDetectionSignal != "" || detection.HTTPDetectionConfidence != "" {
			return s.recordTargetHoneypotSignal(task, taskID, "detector", true, agent.TargetHoneypotSignal{
				TaskID: taskID, IntentID: detection.IntentID, AssetID: target.AssetID,
				Port: target.Port, Scheme: target.Scheme, ApplicationProtocol: target.ApplicationProtocol,
				Signal: detection.HTTPDetectionSignal, Confidence: detection.HTTPDetectionConfidence,
			}, evidence)
		}
		return s.recordTargetHoneypotSignal(task, taskID, "detector", true, agent.TargetHoneypotSignal{
			TaskID: taskID, IntentID: detection.IntentID, AssetID: target.AssetID,
			Port: target.Port, Scheme: scheme, ApplicationProtocol: target.ApplicationProtocol,
			Signal: "service_observation", Confidence: "low",
		}, evidence)
	}
}

func targetHoneypotPort(rawURL string) (int, error) {
	target, err := url.Parse(rawURL)
	if err != nil {
		return 0, err
	}
	port := target.Port()
	if port == "" {
		switch strings.ToLower(target.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return 0, errors.New("Runner HTTP 蜜罐检测协议无效")
		}
	}
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		return 0, errors.New("Runner HTTP 蜜罐检测端口无效")
	}
	return value, nil
}

func targetHoneypotHostsMatch(left, right string) bool {
	left = strings.TrimSuffix(strings.TrimSpace(left), ".")
	right = strings.TrimSuffix(strings.TrimSpace(right), ".")
	leftIP, rightIP := net.ParseIP(left), net.ParseIP(right)
	if leftIP != nil || rightIP != nil {
		return leftIP != nil && rightIP != nil && leftIP.Equal(rightIP)
	}
	return strings.EqualFold(left, right)
}

func validateTargetHoneypotTCPHTTPExchange(detection agent.TargetHoneypotTCPDetection, target db.TaskTargetHoneypotProbeTarget) error {
	hasHTTPExchange := detection.HTTPURL != "" || detection.HTTPMethod != "" || len(detection.HTTPRequestHeaders) > 0 || detection.HTTPStatus != 0 || len(detection.HTTPHeaders) > 0 || len(detection.HTTPBody) > 0
	if detection.HTTPProbeFailed && (!detection.HTTPProbeAttempted || hasHTTPExchange) ||
		detection.HTTPAllowInvalidTLSCert && (!detection.HTTPProbeAttempted || !hasHTTPExchange) ||
		hasHTTPExchange && !detection.HTTPProbeAttempted ||
		(detection.HTTPDetectionSignal != "" || detection.HTTPDetectionConfidence != "") &&
			(!hasHTTPExchange || detection.HTTPProbeFailed || detection.HTTPDetectionSignal == "" || detection.HTTPDetectionConfidence == "") {
		return errors.New("Runner TCP 蜜罐 HTTP 试探状态无效")
	}
	if !hasHTTPExchange {
		return nil
	}
	expectedPath := "/"
	if target.TargetURL != "" {
		anchoredURL, err := url.Parse(target.TargetURL)
		if err != nil || anchoredURL == nil || anchoredURL.User != nil || anchoredURL.RawQuery != "" || anchoredURL.Fragment != "" ||
			(anchoredURL.Scheme != "http" && anchoredURL.Scheme != "https") {
			return errors.New("Runner 蜜罐预检授权端点无效")
		}
		anchoredPort, err := targetHoneypotPort(target.TargetURL)
		if err != nil || anchoredPort != target.Port || !targetHoneypotHostsMatch(anchoredURL.Hostname(), target.Host) || anchoredURL.Scheme != target.Scheme {
			return errors.New("Runner 蜜罐预检授权端点与候选服务不一致")
		}
		if path := anchoredURL.EscapedPath(); path != "" {
			expectedPath = path
		}
	}
	parsedURL, err := url.Parse(detection.HTTPURL)
	if err != nil || parsedURL == nil || parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" ||
		(parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.EscapedPath() != expectedPath || detection.HTTPMethod != http.MethodGet ||
		detection.HTTPStatus < 100 || detection.HTTPStatus > 599 {
		return errors.New("Runner TCP 蜜罐 HTTP 试探上下文无效")
	}
	httpPort, err := targetHoneypotPort(detection.HTTPURL)
	if err != nil || httpPort != target.Port || !targetHoneypotHostsMatch(parsedURL.Hostname(), target.Host) {
		return errors.New("Runner TCP 蜜罐 HTTP 试探未匹配到同一授权端点")
	}
	if detection.HTTPAllowInvalidTLSCert && parsedURL.Scheme != "https" {
		return errors.New("Runner TCP 蜜罐 HTTP 试探证书策略无效")
	}
	if (target.Scheme == "http" || target.Scheme == "https") && parsedURL.Scheme != target.Scheme {
		return errors.New("Runner HTTP 蜜罐预检协议与已锚定服务不一致")
	}
	return nil
}

// avoidTaskTargetHoneypot applies a durable task-local stop-loss to one service endpoint.
func (s *Server) avoidTaskTargetHoneypot(task *Task, taskID int64, pg *db.DB, input db.TaskTargetHoneypotInput, classification string) (*db.TaskTargetHoneypotIsolation, error) {
	if task == nil || pg == nil {
		return nil, errors.New("目标侧蜜罐规避上下文无效")
	}
	result, err := pg.RecordAndAvoidTaskTargetHoneypot(input)
	if err != nil {
		return nil, err
	}
	if result == nil || result.Risk == nil {
		return nil, errors.New("目标侧蜜罐规避未返回风险记录")
	}
	if result.AvoidanceApplied {
		if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_avoided", Severity: "warning", Detail: "classification=" + classification,
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 写入规避审计事件失败: %v", taskID, err)
		}
		s.skipFindingNotificationsForTargetHoneypot(taskID, input)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := pg.AddNotificationEvent(ctx, notify.EventTaskHoneypotDetected, 0, notify.Snapshot{
			Kind:              notify.EventTaskHoneypotDetected,
			TaskID:            taskID,
			Name:              "已识别目标蜜罐并规避",
			VulnClass:         "目标蜜罐规避",
			Severity:          "critical",
			Summary:           taskTargetHoneypotNotificationSummary([]taskTargetHoneypotNotificationContext{{Protocol: result.Risk.ApplicationProtocol, Scheme: result.Risk.Scheme, Confidence: result.Risk.Confidence, Status: result.Risk.Status}}),
			AssetIDs:          []int64{input.AssetID},
			HoneypotEndpoints: taskTargetHoneypotNotificationEndpoints(pg, []taskTargetHoneypotNotificationTarget{{AssetID: input.AssetID, Port: input.Port, Scheme: input.Scheme}}),
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 登记蜜罐通知失败: %v", taskID, err)
		}
	}
	task.Notify()
	return result, nil
}

func (s *Server) applyTargetHoneypotLLMOutcome(taskID int64, assessment string, result *db.TaskTargetHoneypotIsolation) {
	if s == nil || s.m == nil || taskID <= 0 {
		return
	}
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		log.Printf("[honeypot-llm] task %d outcome could not notify the task runtime", taskID)
		return
	}
	defer task.Notify()
	if result == nil || result.Risk == nil || result.Risk.Port == nil || !result.Risk.BlockRuleIDValid() {
		return
	}
	risk := result.Risk
	isolated := assessment == "confirmed_honeypot" && risk.Status == db.TaskTargetHoneypotStatusIsolated
	avoided := assessment == "suspected" && risk.Status == db.TaskTargetHoneypotStatusAvoided
	if !isolated && !avoided {
		return
	}
	pg := s.m.pg
	if pg == nil {
		log.Printf("[honeypot-llm] task %d contained endpoint has no database handle", taskID)
		return
	}
	input := db.TaskTargetHoneypotInput{
		TaskID: taskID, AssetID: risk.AssetID, Port: *risk.Port, Scheme: risk.Scheme,
	}
	eventType, eventSeverity, classification := "target_honeypot_avoided", "warning", "llm_high_confidence"
	notificationName, vulnClass := "LLM 高置信疑似蜜罐已自动规避", "目标蜜罐规避"
	if isolated {
		eventType, eventSeverity, classification = "target_honeypot_isolated", "critical", "llm_confirmed"
		notificationName, vulnClass = "LLM 已确认蜜罐并隔离服务端点", "目标蜜罐隔离"
	}
	if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, Source: "target_asset", EventType: eventType, Severity: eventSeverity,
		Detail: "classification=" + classification,
	}); err != nil {
		log.Printf("[honeypot-llm] task %d failed to record containment event: %v", taskID, err)
	}
	s.skipFindingNotificationsForTargetHoneypot(taskID, input)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := pg.AddNotificationEvent(ctx, notify.EventTaskHoneypotDetected, 0, notify.Snapshot{
		Kind:              notify.EventTaskHoneypotDetected,
		TaskID:            taskID,
		Name:              notificationName,
		VulnClass:         vulnClass,
		Severity:          "critical",
		Summary:           taskTargetHoneypotNotificationSummary([]taskTargetHoneypotNotificationContext{{Protocol: risk.ApplicationProtocol, Scheme: risk.Scheme, Confidence: "high", Status: risk.Status}}),
		AssetIDs:          []int64{risk.AssetID},
		HoneypotEndpoints: taskTargetHoneypotNotificationEndpoints(pg, []taskTargetHoneypotNotificationTarget{{AssetID: risk.AssetID, Port: *risk.Port, Scheme: risk.Scheme}}),
	}); err != nil {
		log.Printf("[honeypot-llm] task %d failed to record containment notification: %v", taskID, err)
	}
}

func (s *Server) skipFindingNotificationsForTargetHoneypot(taskID int64, input db.TaskTargetHoneypotInput) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.m.pg.SkipFindingNotificationsForTargetHoneypot(ctx, taskID, input.AssetID, input.Port, input.Scheme); err != nil {
		log.Printf("[honeypot-avoidance] task %d 取消活动蜜罐端点漏洞通知失败: %v", taskID, err)
	}
}

func (s *Server) avoidTaskTargetHoneypotAssetBehaviorCluster(task *Task, taskID int64, pg *db.DB, input db.TaskTargetHoneypotInput) (bool, bool, error) {
	if task == nil || pg == nil {
		return false, false, errors.New("目标侧蜜罐行为聚集规避上下文无效")
	}
	results, triggered, err := pg.AvoidTaskTargetHoneypotAssetBehaviorCluster(taskID, input.AssetID)
	if err != nil || !triggered {
		return false, false, err
	}
	applied := false
	assetIDs := make([]int64, 0, len(results))
	seenAssetIDs := make(map[int64]struct{}, len(results))
	for _, result := range results {
		if result == nil || result.Risk == nil || !result.AvoidanceApplied || result.Risk.Port == nil {
			continue
		}
		applied = true
		if _, exists := seenAssetIDs[result.Risk.AssetID]; !exists {
			seenAssetIDs[result.Risk.AssetID] = struct{}{}
			assetIDs = append(assetIDs, result.Risk.AssetID)
		}
		if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_avoided", Severity: "warning", Detail: "classification=asset_behavior_cluster",
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 写入跨服务规避审计事件失败: %v", taskID, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := pg.SkipFindingNotificationsForTargetHoneypot(ctx, taskID, result.Risk.AssetID, *result.Risk.Port, result.Risk.Scheme); err != nil {
			log.Printf("[honeypot-avoidance] task %d 取消跨服务蜜罐漏洞通知失败: %v", taskID, err)
		}
		cancel()
	}
	if applied {
		endpoints := make([]taskTargetHoneypotNotificationTarget, 0, len(results))
		contexts := make([]taskTargetHoneypotNotificationContext, 0, len(results))
		for _, result := range results {
			if result == nil || result.Risk == nil || !result.AvoidanceApplied || result.Risk.Port == nil {
				continue
			}
			contexts = append(contexts, taskTargetHoneypotNotificationContext{
				Protocol:   result.Risk.ApplicationProtocol,
				Scheme:     result.Risk.Scheme,
				Confidence: result.Risk.Confidence,
				Status:     result.Risk.Status,
			})
			endpoints = append(endpoints, taskTargetHoneypotNotificationTarget{
				AssetID: result.Risk.AssetID,
				Port:    *result.Risk.Port,
				Scheme:  result.Risk.Scheme,
			})
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := pg.AddNotificationEvent(ctx, notify.EventTaskHoneypotDetected, 0, notify.Snapshot{
			Kind:              notify.EventTaskHoneypotDetected,
			TaskID:            taskID,
			Name:              "已识别多服务蜜罐并自动规避",
			VulnClass:         "目标蜜罐规避",
			Severity:          "critical",
			Summary:           taskTargetHoneypotNotificationSummary(contexts),
			AssetIDs:          assetIDs,
			HoneypotEndpoints: taskTargetHoneypotNotificationEndpoints(pg, endpoints),
		}); err != nil {
			log.Printf("[honeypot-avoidance] task %d 登记跨服务蜜罐通知失败: %v", taskID, err)
		}
		cancel()
		task.Notify()
	}
	return true, applied, nil
}

func (s *Server) targetHoneypotTask(w http.ResponseWriter, r *http.Request) (*Task, int64, *db.DB, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, 0, nil, false
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return nil, 0, nil, false
	}
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return nil, 0, nil, false
	}
	return task, taskID, pg, true
}

func writeTaskTargetHoneypotError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrTaskTargetHoneypotInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrTaskTargetHoneypotNotFound):
		writeErr(w, http.StatusNotFound, "目标资产风险记录不存在")
	default:
		log.Printf("[target-honeypot] risk write failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "目标资产风险操作失败")
	}
}

func writeTaskTargetHoneypotReadError(w http.ResponseWriter, err error, stage string) {
	switch {
	case errors.Is(err, db.ErrTaskTargetHoneypotInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrTaskTargetHoneypotNotFound):
		writeErr(w, http.StatusNotFound, "目标资产风险记录不存在")
	default:
		writeErr(w, http.StatusInternalServerError, "蜜罐记录读取失败（"+stage+"）")
	}
}

func taskTargetHoneypotAssetLabel(asset *db.Asset) string {
	if asset == nil {
		return ""
	}
	if strings.TrimSpace(asset.URL) != "" {
		if parsed, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil && parsed.Hostname() != "" {
			return parsed.Hostname()
		}
	}
	for _, value := range []string{asset.Domain, asset.IP, asset.RootDomain, asset.AppName, asset.BundleID, asset.ServiceName} {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return assetLabel(asset)
}

type taskTargetHoneypotNotificationTarget struct {
	AssetID int64
	Port    int
	Scheme  string
}

type taskTargetHoneypotNotificationContext struct {
	Protocol   string
	Scheme     string
	Confidence string
	Status     string
}

func taskTargetHoneypotNotificationSummary(contexts []taskTargetHoneypotNotificationContext) string {
	services := make([]string, 0, len(contexts))
	seenServices := make(map[string]struct{}, len(contexts))
	highInteraction, lowInteraction := false, false
	isolated, avoided := false, false
	for _, item := range contexts {
		service := taskTargetHoneypotServiceLabel(item.Protocol, item.Scheme)
		if _, exists := seenServices[service]; !exists {
			seenServices[service] = struct{}{}
			services = append(services, service)
		}
		if item.Confidence == "high" {
			highInteraction = true
		} else {
			lowInteraction = true
		}
		if item.Status == db.TaskTargetHoneypotStatusIsolated {
			isolated = true
		} else {
			avoided = true
		}
	}
	if len(services) == 0 {
		services = append(services, "未知服务")
	}
	interaction := "低交互"
	if highInteraction && lowInteraction {
		interaction = "高、低交互"
	} else if highInteraction {
		interaction = "高交互"
	}
	action := "规避"
	if isolated && avoided {
		action = "隔离并规避"
	} else if isolated {
		action = "隔离"
	}
	return fmt.Sprintf("根据蜜罐线索，证实该资产为 %s 蜜罐服务，%s，已%s。",
		strings.Join(services, "、"), interaction, action)
}

func taskTargetHoneypotServiceLabel(protocol, scheme string) string {
	labels := map[string]string{
		"amqp": "AMQP", "dns": "DNS", "ftp": "FTP", "http": "HTTP", "https": "HTTPS",
		"kafka": "Kafka", "ldap": "LDAP", "memcached": "Memcached", "mongodb": "MongoDB",
		"mssql": "MSSQL", "mqtt": "MQTT", "mysql": "MySQL", "postgresql": "PostgreSQL",
		"redis": "Redis", "smtp": "SMTP", "ssh": "SSH", "tcp": "TCP", "telnet": "Telnet",
	}
	if label := labels[strings.ToLower(strings.TrimSpace(protocol))]; label != "" {
		return label
	}
	if label := labels[strings.ToLower(strings.TrimSpace(scheme))]; label != "" {
		return label
	}
	return "未知服务"
}

// taskTargetHoneypotNotificationEndpoints 只由已落入任务范围的资产与规避规则
// 拼出展示地址；不使用探测响应、请求头或模型原始输出，避免通知成为数据泄露面。
func taskTargetHoneypotNotificationEndpoints(pg *db.DB, targets []taskTargetHoneypotNotificationTarget) []string {
	if pg == nil || len(targets) == 0 {
		return nil
	}
	assetIDs := make([]int64, 0, len(targets))
	seenIDs := make(map[int64]struct{}, len(targets))
	for _, target := range targets {
		if target.AssetID > 0 {
			if _, seen := seenIDs[target.AssetID]; !seen {
				seenIDs[target.AssetID] = struct{}{}
				assetIDs = append(assetIDs, target.AssetID)
			}
		}
	}
	assets, err := pg.Assets().GetByIDs(assetIDs)
	if err != nil {
		log.Printf("[honeypot-avoidance] 解析蜜罐通知资产失败: %v", err)
		return nil
	}
	byID := make(map[int64]*db.Asset, len(assets))
	for _, asset := range assets {
		byID[asset.ID] = asset
	}
	endpoints := make([]string, 0, len(targets))
	seenEndpoints := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if target.Port < 1 || target.Port > 65535 {
			continue
		}
		scheme := strings.ToLower(strings.TrimSpace(target.Scheme))
		if scheme != "http" && scheme != "https" && scheme != "tcp" {
			continue
		}
		host := taskTargetHoneypotNotificationHost(byID[target.AssetID])
		if parsedIP := net.ParseIP(host); parsedIP != nil {
			host = parsedIP.String()
		} else {
			host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		}
		if host == "" {
			continue
		}
		endpoint := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(target.Port))
		if _, seen := seenEndpoints[endpoint]; !seen {
			seenEndpoints[endpoint] = struct{}{}
			endpoints = append(endpoints, endpoint)
		}
	}
	return endpoints
}

func taskTargetHoneypotNotificationHost(asset *db.Asset) string {
	if asset == nil {
		return ""
	}
	if parsed, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil {
		if host := strings.TrimSpace(parsed.Hostname()); host != "" {
			return host
		}
	}
	if domain := strings.TrimSpace(asset.Domain); domain != "" {
		return domain
	}
	return strings.TrimSpace(asset.IP)
}

// taskTargetHoneypots exposes task-private target-side assessments. It is separate
// from task security events because a suspicious target is not evidence that the
// local execution environment has been compromised.
func (s *Server) taskTargetHoneypots(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	page, size, offset, err := taskCollectionPage(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	assetIDs, err := taskCollectionAssetIDs(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	search, err := taskCollectionSearch(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	view := r.URL.Query().Get("view")
	if view != "" && view != "active" && view != "handled" {
		writeErr(w, http.StatusBadRequest, "蜜罐记录视图无效")
		return
	}
	filter := r.URL.Query().Get("filter")
	includeSummary := r.URL.Query().Get("include_summary") == "1"
	var summary *db.TaskTargetHoneypotSummary
	var reviews map[int64]db.TaskTargetHoneypotReviewAudit
	var matchingIDs []int64
	if includeSummary || filter != "" || view == "active" {
		auditFilter := filter
		if auditFilter == "" && view == "active" {
			auditFilter = "suspicious"
		}
		totals, audit, matches, err := pg.TaskTargetHoneypotAuditFiltered(taskID, auditFilter)
		if err != nil {
			log.Printf("[target-honeypot] task %d audit query failed: %v", taskID, err)
			writeTaskTargetHoneypotReadError(w, err, "统计")
			return
		}
		reviews, matchingIDs = audit, matches
		if includeSummary {
			summary = &totals
		}
	}
	risks, total, allTotal, err := pg.ListTaskTargetHoneypotsFilteredPage(taskID, assetIDs, offset, size, view, search, matchingIDs)
	if err != nil {
		log.Printf("[target-honeypot] task %d risk page query failed: %v", taskID, err)
		writeTaskTargetHoneypotReadError(w, err, "线索列表")
		return
	}
	if risks == nil {
		risks = []*db.TaskTargetHoneypot{}
	}
	riskAssetIDs := make([]int64, 0, len(risks))
	for _, risk := range risks {
		riskAssetIDs = append(riskAssetIDs, risk.AssetID)
	}
	assets, err := s.m.Assets().GetByIDsInScope(taskID, riskAssetIDs)
	if err != nil {
		log.Printf("[target-honeypot] task %d scoped asset lookup failed: %v", taskID, err)
		writeTaskTargetHoneypotReadError(w, err, "资产信息")
		return
	}
	riskIDs := make([]int64, 0, len(risks))
	for _, risk := range risks {
		if risk != nil {
			riskIDs = append(riskIDs, risk.ID)
		}
	}
	assessments, err := pg.LatestTaskTargetHoneypotLLMAssessments(taskID, riskIDs)
	if err != nil {
		log.Printf("[target-honeypot] task %d LLM assessment lookup failed: %v", taskID, err)
		writeTaskTargetHoneypotReadError(w, err, "评估记录")
		return
	}
	operatorReviews, err := pg.LatestTaskTargetHoneypotOperatorReviews(taskID, riskIDs)
	if err != nil {
		log.Printf("[target-honeypot] task %d operator review lookup failed: %v", taskID, err)
		writeTaskTargetHoneypotReadError(w, err, "人工判定")
		return
	}
	assetLabels := make(map[int64]string, len(assets))
	for _, asset := range assets {
		assetLabels[asset.ID] = taskTargetHoneypotAssetLabel(asset)
	}
	var tokenUsage []db.TaskTargetHoneypotTokenUsage
	var evaluationSummary *db.TaskTargetHoneypotEvaluationSummary
	if includeSummary {
		tokenUsage, err = pg.TaskTargetHoneypotTokenTotals(taskID)
		if err != nil {
			log.Printf("[target-honeypot] task %d token total lookup failed: %v", taskID, err)
			writeTaskTargetHoneypotReadError(w, err, "Token 用量")
			return
		}
		evaluation, evaluationErr := pg.TaskTargetHoneypotEvaluation(taskID)
		if evaluationErr != nil {
			log.Printf("[target-honeypot] task %d evaluation summary lookup failed: %v", taskID, evaluationErr)
			writeTaskTargetHoneypotReadError(w, evaluationErr, "人工标注评测")
			return
		}
		evaluationSummary = &evaluation
	}
	items := make([]taskTargetHoneypotDTO, 0, len(risks))
	for _, risk := range risks {
		item := taskTargetHoneypotDTO{
			TaskTargetHoneypot: risk,
			AssetLabel:         assetLabels[risk.AssetID],
		}
		if audit, ok := reviews[risk.ID]; ok {
			item.ReviewAudit = &audit
		}
		item.LLMAssessment = assessments[risk.ID]
		if operatorReview, ok := operatorReviews[risk.ID]; ok {
			item.OperatorReview = &operatorReview
		}
		item.LLMAssessmentRetryable = targetHoneypotLLMAssessmentRetryable(task.AntiHoneypotEnabled, risk, item.LLMAssessment)
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"honeypot_avoidance_enabled": task.AntiHoneypotEnabled,
		"enabled":                    task.AntiHoneypotEnabled, // 兼容旧客户端
		"items":                      items,
		"page":                       page,
		"size":                       size,
		"total":                      total,
		"total_all":                  allTotal,
		"endpoint_summary":           summary,
		"evaluation_summary":         evaluationSummary,
		"token_usage":                tokenUsage,
	})
}

// retryTaskTargetHoneypotLLMAssessment replays a failed assessment under the
// current prompt contract without returning task-private HTTP evidence to clients.
func (s *Server) retryTaskTargetHoneypotLLMAssessment(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	if !task.AntiHoneypotEnabled {
		writeErr(w, http.StatusConflict, "该任务未启用蜜罐识别与规避，不能重试 LLM 评估")
		return
	}
	riskID, ok := pathInt(r, "riskID")
	if !ok || riskID <= 0 {
		writeErr(w, http.StatusBadRequest, "风险记录 id 无效")
		return
	}
	assessments, err := pg.LatestTaskTargetHoneypotLLMAssessments(taskID, []int64{riskID})
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	previous := assessments[riskID]
	if previous == nil {
		writeTaskTargetHoneypotError(w, db.ErrTaskTargetHoneypotNotFound)
		return
	}
	risk, err := pg.TaskTargetHoneypotByID(taskID, riskID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	if !targetHoneypotLLMAssessmentRetryable(task.AntiHoneypotEnabled, risk, previous) {
		writeErr(w, http.StatusConflict, "该蜜罐线索当前没有可重试的失败 LLM 评估")
		return
	}
	payload, err := pg.TaskTargetHoneypotLLMAssessmentInput(taskID, previous.ID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	summary, summaryHash, payload, err := targetHoneypotLLMSummaryFromPayload(payload)
	if err != nil {
		log.Printf("[target-honeypot-llm] retry assessment task=%d risk=%d has invalid stored input", taskID, riskID)
		writeErr(w, http.StatusInternalServerError, "蜜罐 LLM 评估记录无效")
		return
	}
	record, created, err := pg.RetryFailedTaskTargetHoneypotLLMAssessment(previous.ID, db.TaskTargetHoneypotLLMAssessmentInput{
		RiskID: riskID, TaskID: taskID, SummaryHash: summaryHash,
		RuleVersion: targetHoneypotLLMRuleVersion, PromptVersion: targetHoneypotLLMPromptVersion, AssessmentInput: payload,
	})
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	if !created || record == nil {
		writeErr(w, http.StatusConflict, "该蜜罐线索没有可重试的失败评估，或已达到重试上限")
		return
	}
	if !s.scheduleTargetHoneypotLLMAssessment(record, summary, payload) {
		writeErr(w, http.StatusServiceUnavailable, "服务正在关闭，无法启动 LLM 评估")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"assessment": record})
}

// reportTaskTargetHoneypot accepts a fixed-category signal and requires an exact
// service endpoint. Callers cannot provide raw target data or arbitrary rules.
func (s *Server) reportTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	if !task.AntiHoneypotEnabled {
		writeErr(w, http.StatusConflict, "该任务未启用蜜罐识别与规避，不能登记目标侧蜜罐风险")
		return
	}
	var req taskTargetHoneypotReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	input := db.TaskTargetHoneypotInput{
		TaskID:     taskID,
		AssetID:    req.AssetID,
		Port:       req.Port,
		Scheme:     req.Scheme,
		IntentID:   req.IntentID,
		Source:     "operator",
		Signal:     req.Signal,
		Confidence: req.Confidence,
	}
	if input.Signal == "service_observation" {
		writeErr(w, http.StatusBadRequest, "普通服务观察只保留在资产库存，不登记为蜜罐线索")
		return
	}
	if input.Signal != "operator_review" {
		decision, err := pg.RecordTaskTargetHoneypotWithDecision(input)
		if err != nil {
			writeTaskTargetHoneypotError(w, err)
			return
		}
		if decision.Changed {
			task.Notify()
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"risk":             decision.Risk,
			"blocked_intents":  []int64{},
			"stopping_intents": []int64{},
		})
		return
	}
	result, err := s.avoidTaskTargetHoneypot(task, taskID, pg, input, "operator_review")
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"risk":             result.Risk,
		"blocked_intents":  []int64{},
		"stopping_intents": []int64{},
	})
}

// reviewTaskTargetHoneypot stores a separate operator label for future
// cross-task learning. It deliberately leaves the live risk and access policy untouched.
func (s *Server) reviewTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	_, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	riskID, ok := pathInt(r, "riskID")
	if !ok || riskID <= 0 {
		writeErr(w, http.StatusBadRequest, "风险记录 id 无效")
		return
	}
	var req taskTargetHoneypotOperatorReviewReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	review, err := pg.RecordTaskTargetHoneypotOperatorReview(taskID, riskID, req.Verdict)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, review)
}

// isolateTaskTargetHoneypot confirms the operator review and persists an exact
// task-local service endpoint rule.
func (s *Server) isolateTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	if !task.AntiHoneypotEnabled {
		writeErr(w, http.StatusConflict, "该任务未启用蜜罐识别与规避，不能隔离目标服务")
		return
	}
	riskID, ok := pathInt(r, "riskID")
	if !ok || riskID <= 0 {
		writeErr(w, http.StatusBadRequest, "风险记录 id 无效")
		return
	}
	result, err := pg.IsolateTaskTargetHoneypot(taskID, riskID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_isolated", Severity: "warning", Detail: "classification=operator_confirmed",
	}); err != nil {
		log.Printf("[honeypot-avoidance] task %d 写入分类审计事件失败: %v", taskID, err)
	}
	taskTargetHoneypotLLMAssessmentFeedback(s, taskID, riskID, db.TaskTargetHoneypotLLMAssessmentAccepted)
	task.Notify()
	writeJSON(w, http.StatusOK, map[string]any{
		"risk":             result.Risk,
		"blocked_intents":  []int64{},
		"stopping_intents": []int64{},
	})
}

// resolveTaskTargetHoneypot turns off only the endpoint rule linked to this risk.
func (s *Server) resolveTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	_, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	riskID, ok := pathInt(r, "riskID")
	if !ok || riskID <= 0 {
		writeErr(w, http.StatusBadRequest, "风险记录 id 无效")
		return
	}
	previous, err := pg.TaskTargetHoneypotByID(taskID, riskID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	risk, err := pg.ResolveTaskTargetHoneypot(taskID, riskID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	if previous.Status == db.TaskTargetHoneypotStatusSuspected {
		taskTargetHoneypotLLMAssessmentFeedback(s, taskID, riskID, db.TaskTargetHoneypotLLMAssessmentRejected)
	}
	writeJSON(w, http.StatusOK, risk)
}

func (s *Server) restoreTaskTargetHoneypot(w http.ResponseWriter, r *http.Request) {
	task, taskID, pg, ok := s.targetHoneypotTask(w, r)
	if !ok {
		return
	}
	riskID, ok := pathInt(r, "riskID")
	if !ok || riskID <= 0 {
		writeErr(w, http.StatusBadRequest, "风险记录 id 无效")
		return
	}
	risk, err := pg.RestoreTaskTargetHoneypot(taskID, riskID)
	if err != nil {
		writeTaskTargetHoneypotError(w, err)
		return
	}
	if _, err := pg.AppendTaskSecurityEvent(db.TaskSecurityEventInput{
		TaskID: taskID, Source: "target_asset", EventType: "target_honeypot_restored", Severity: "info", Detail: "classification=operator_reopened_for_review",
	}); err != nil {
		log.Printf("[honeypot-avoidance] task %d 写入恢复复核审计事件失败: %v", taskID, err)
	}
	// Restoring an endpoint reopens review; it does not establish a normal label.
	task.Notify()
	writeJSON(w, http.StatusOK, risk)
}
