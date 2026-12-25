package server

import (
	"fmt"
	"sort"
	"strings"

	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/honeypotrules"
	"github.com/wpsec/ARTEX-local/report"
)

func (s *Server) taskHoneypotReportData(taskID int64) ([]report.HoneypotSignal, []report.HoneypotCapture, error) {
	if s == nil || s.m == nil || s.m.PG() == nil || taskID <= 0 {
		return nil, nil, fmt.Errorf("任务蜜罐报告上下文无效")
	}
	pg := s.m.PG()
	risks, err := pg.ListTaskTargetHoneypotsForReport(taskID)
	if err != nil {
		return nil, nil, err
	}
	riskIDs := make([]int64, 0, len(risks))
	assetIDs := make([]int64, 0, len(risks))
	seenAssetIDs := make(map[int64]struct{}, len(risks))
	for _, risk := range risks {
		if risk != nil {
			riskIDs = append(riskIDs, risk.ID)
			if _, exists := seenAssetIDs[risk.AssetID]; !exists {
				seenAssetIDs[risk.AssetID] = struct{}{}
				assetIDs = append(assetIDs, risk.AssetID)
			}
		}
	}
	assets, err := s.m.Assets().GetByIDsInScope(taskID, assetIDs)
	if err != nil {
		return nil, nil, err
	}
	assetByID := make(map[int64]*db.Asset, len(assets))
	for _, asset := range assets {
		if asset != nil {
			assetByID[asset.ID] = asset
		}
	}
	assessments, err := pg.LatestTaskTargetHoneypotLLMAssessments(taskID, riskIDs)
	if err != nil {
		return nil, nil, err
	}

	signals := make([]report.HoneypotSignal, 0, len(risks))
	for _, risk := range risks {
		if risk == nil || risk.Port == nil {
			continue
		}
		assessment := assessments[risk.ID]
		probeErrorClass := ""
		if risk.ProbeErrorClass != "" {
			probeErrorClass = safeHoneypotReportLabel(risk.ProbeErrorClass)
		}
		assessmentState, assessmentResult, assessmentFailureClass := "", "", ""
		if assessment != nil {
			assessmentState = assessment.State
			if assessment.State == "displayed" {
				assessmentResult = assessment.Assessment
			}
			if assessment.FailureClass != "" {
				assessmentFailureClass = safeHoneypotReportLabel(assessment.FailureClass)
			}
		}
		host := targetHoneypotAssetHost(assetByID[risk.AssetID])
		signals = append(signals, report.HoneypotSignal{
			RiskID: risk.ID,
			Label:  targetHoneypotReportLabel(risk, assessment), Endpoint: fmt.Sprintf("资产 #%d · %s/%d", risk.AssetID, risk.Scheme, *risk.Port),
			EndpointKey: targetHoneypotReportEndpointKey(host, risk.Scheme, *risk.Port, risk.AssetID),
			Signal:      targetHoneypotSignalLabel(risk.Signal), Source: safeHoneypotReportLabel(risk.Source),
			Confidence: safeHoneypotReportLabel(risk.Confidence), Status: targetHoneypotStatusLabel(risk.Status),
			ProbeStatus: risk.ProbeStatus, ProbeAttempts: risk.ProbeAttempts,
			ProbeErrorClass:        probeErrorClass,
			AssessmentState:        assessmentState,
			Assessment:             assessmentResult,
			AssessmentFailureClass: assessmentFailureClass,
			Reason:                 targetHoneypotReason(risk, assessment), UpdatedAt: risk.UpdatedAt,
		})
	}
	signals = deduplicateTaskHoneypotReportSignals(signals)
	sort.SliceStable(signals, func(i, j int) bool {
		if reportHoneypotLabelPriority(signals[i].Label) != reportHoneypotLabelPriority(signals[j].Label) {
			return reportHoneypotLabelPriority(signals[i].Label) > reportHoneypotLabelPriority(signals[j].Label)
		}
		return signals[i].Endpoint < signals[j].Endpoint
	})

	captures, err := s.taskHoneypotCaptureReportData(taskID)
	return signals, captures, err
}

func targetHoneypotReportEndpointKey(host, scheme string, port int, assetID int64) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return fmt.Sprintf("asset:%d|%s|%d", assetID, strings.ToLower(strings.TrimSpace(scheme)), port)
	}
	return fmt.Sprintf("host:%s|%s|%d", host, strings.ToLower(strings.TrimSpace(scheme)), port)
}

func targetHoneypotReportLabel(risk *db.TaskTargetHoneypot, assessment *db.TaskTargetHoneypotLLMAssessment) string {
	if risk == nil {
		return "【待复核】"
	}
	if risk.Status == db.TaskTargetHoneypotStatusResolved {
		if risk.BlockRuleIDValid() {
			return "【曾规避蜜罐】"
		}
		if assessment != nil && assessment.Assessment == "normal" {
			return "【正常服务解释】"
		}
		if risk.Signal != "service_observation" || risk.Confidence == "high" ||
			(assessment != nil && (assessment.Assessment == "suspected" || assessment.Assessment == "confirmed_honeypot")) {
			return "【已解除蜜罐线索】"
		}
		return "【人工解除】"
	}
	if assessment != nil && assessment.Assessment == "normal" && risk.Status == db.TaskTargetHoneypotStatusSuspected && risk.Confidence != "low" {
		return "【正常服务解释】"
	}
	if risk.Status == db.TaskTargetHoneypotStatusAvoided || risk.Status == db.TaskTargetHoneypotStatusIsolated ||
		(assessment != nil && assessment.Assessment == "confirmed_honeypot") {
		return "【蜜罐】"
	}
	if risk.Status == db.TaskTargetHoneypotStatusSuspected {
		return "【疑似蜜罐】"
	}
	if risk.Signal != "service_observation" || risk.Confidence == "high" ||
		(assessment != nil && assessment.Assessment == "suspected") {
		return "【疑似蜜罐】"
	}
	if assessment != nil && assessment.State == "failed" {
		if risk.ProbeStatus == "failed" {
			return "【采集失败】"
		}
		return "【评估失败】"
	}
	if assessment != nil && (assessment.Assessment == "inconclusive" || assessment.Assessment == "needs_verification") {
		return "【证据不足】"
	}
	switch risk.ProbeStatus {
	case "failed":
		return "【采集失败】"
	case "pending":
		return "【待核验】"
	case "running":
		return "【核验中】"
	default:
		return "【弱线索】"
	}
}

func reportHoneypotLabelPriority(label string) int {
	switch label {
	case "【蜜罐】":
		return 8
	case "【曾规避蜜罐】":
		return 7
	case "【疑似蜜罐】":
		return 6
	case "【已解除蜜罐线索】":
		return 5
	case "【证据不足】":
		return 4
	case "【弱线索】":
		return 3
	case "【待核验】", "【核验中】":
		return 2
	case "【正常服务解释】", "【人工解除】":
		return 1
	case "【采集失败】", "【评估失败】":
		return 0
	default:
		return 0
	}
}

func reportHoneypotConfidencePriority(confidence string) int {
	switch confidence {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func reportHoneypotProbePriority(status string) int {
	switch status {
	case "observed":
		return 4
	case "running":
		return 3
	case "pending":
		return 2
	case "failed":
		return 1
	case "no_response":
		return 0
	case "not_applicable":
		return -1
	default:
		return -2
	}
}

func deduplicateTaskHoneypotReportSignals(signals []report.HoneypotSignal) []report.HoneypotSignal {
	entries := make([]report.HoneypotSignal, 0, len(signals))
	indexes := make(map[string]int, len(signals))
	labels := make(map[string]map[string]struct{}, len(signals))
	sources := make(map[string]map[string]struct{}, len(signals))
	assessmentFailureClasses := make(map[string]map[string]struct{}, len(signals))
	for _, candidate := range signals {
		key := candidate.EndpointKey
		if key == "" {
			key = candidate.Endpoint
		}
		index, exists := indexes[key]
		if !exists {
			indexes[key] = len(entries)
			labels[key] = map[string]struct{}{candidate.Signal: {}}
			sources[key] = map[string]struct{}{candidate.Source: {}}
			assessmentFailureClasses[key] = make(map[string]struct{})
			if candidate.AssessmentFailureClass != "" {
				assessmentFailureClasses[key][candidate.AssessmentFailureClass] = struct{}{}
			}
			entries = append(entries, candidate)
			continue
		}
		current := entries[index]
		records := current.Records
		if len(records) == 0 {
			records = []report.HoneypotSignal{current}
		}
		records = append(records, candidate)
		labels[key][candidate.Signal] = struct{}{}
		sources[key][candidate.Source] = struct{}{}
		if candidate.AssessmentFailureClass != "" {
			assessmentFailureClasses[key][candidate.AssessmentFailureClass] = struct{}{}
		}
		mergedSignals := sortedReportLabels(labels[key])
		mergedSources := sortedReportLabels(sources[key])
		assessmentState := current.AssessmentState
		if reportHoneypotAssessmentPriority(candidate.AssessmentState) > reportHoneypotAssessmentPriority(assessmentState) {
			assessmentState = candidate.AssessmentState
		}
		better := reportHoneypotLabelPriority(candidate.Label) > reportHoneypotLabelPriority(current.Label) ||
			(reportHoneypotLabelPriority(candidate.Label) == reportHoneypotLabelPriority(current.Label) &&
				reportHoneypotConfidencePriority(candidate.Confidence) > reportHoneypotConfidencePriority(current.Confidence)) ||
			(reportHoneypotLabelPriority(candidate.Label) == reportHoneypotLabelPriority(current.Label) &&
				reportHoneypotConfidencePriority(candidate.Confidence) == reportHoneypotConfidencePriority(current.Confidence) &&
				candidate.UpdatedAt.After(current.UpdatedAt))
		probeStatus, probeErrorClass := current.ProbeStatus, current.ProbeErrorClass
		if reportHoneypotProbePriority(candidate.ProbeStatus) > reportHoneypotProbePriority(current.ProbeStatus) {
			probeStatus, probeErrorClass = candidate.ProbeStatus, candidate.ProbeErrorClass
		} else if probeErrorClass == "" {
			probeErrorClass = candidate.ProbeErrorClass
		}
		probeAttempts := current.ProbeAttempts
		if candidate.ProbeAttempts > probeAttempts {
			probeAttempts = candidate.ProbeAttempts
		}
		if probeStatus != "failed" {
			probeErrorClass = ""
		}
		updatedAt := current.UpdatedAt
		if candidate.UpdatedAt.After(updatedAt) {
			updatedAt = candidate.UpdatedAt
		}
		if better {
			current = candidate
		}
		current.Records = records
		current.Signal = strings.Join(mergedSignals, "；")
		current.Source = strings.Join(mergedSources, "、")
		current.AssessmentState = assessmentState
		current.AssessmentFailureClass = strings.Join(sortedReportLabels(assessmentFailureClasses[key]), "、")
		current.ProbeStatus = probeStatus
		current.ProbeErrorClass = probeErrorClass
		current.ProbeAttempts = probeAttempts
		current.UpdatedAt = updatedAt
		entries[index] = current
	}
	return entries
}

func reportHoneypotAssessmentPriority(state string) int {
	switch state {
	case "displayed":
		return 2
	case "failed":
		return 1
	default:
		return 0
	}
}

func sortedReportLabels(values map[string]struct{}) []string {
	labels := make([]string, 0, len(values))
	for label := range values {
		if label != "" && label != "未知" {
			labels = append(labels, label)
		}
	}
	sort.Strings(labels)
	return labels
}

func targetHoneypotSignalLabel(signal string) string {
	switch signal {
	case "operator_review":
		return "人工复核标记"
	case "deception_fingerprint":
		return "命中诱饵指纹"
	case "interaction_trap":
		return "触发蜜罐交互陷阱"
	case "malicious_file_delivery":
		return "发生恶意文件投递"
	case "inconsistent_service":
		return "服务行为偏离预期"
	case "corroborated_behavior":
		return "多个服务呈现关联蜜罐行为"
	case "service_observation":
		return "候选端点原始服务观测"
	default:
		return "未分类蜜罐线索"
	}
}

func targetHoneypotStatusLabel(status string) string {
	switch status {
	case db.TaskTargetHoneypotStatusAvoided:
		return "已规避"
	case db.TaskTargetHoneypotStatusIsolated:
		return "已隔离"
	case db.TaskTargetHoneypotStatusResolved:
		return "已解释并解除"
	case db.TaskTargetHoneypotStatusSuspected:
		return "待复核"
	default:
		return "待复核"
	}
}

func targetHoneypotReason(risk *db.TaskTargetHoneypot, assessment *db.TaskTargetHoneypotLLMAssessment) string {
	if risk.Status == db.TaskTargetHoneypotStatusResolved {
		if risk.BlockRuleIDValid() {
			return "该端点曾触发蜜罐规避规则，后续由操作员解除；报告仍按已识别记录"
		}
		if assessment != nil && assessment.Assessment == "normal" {
			return "LLM 评估倾向正常服务；此项保留用于端点覆盖统计"
		}
		return "该线索已由操作员解除；解除状态本身不能证明端点正常"
	}
	if assessment != nil && assessment.Assessment == "normal" && risk.Status == db.TaskTargetHoneypotStatusSuspected && risk.Confidence != "low" {
		return "LLM 评估认为该特征可由正常服务行为解释；此项保留用于端点覆盖统计"
	}
	if risk.Status == db.TaskTargetHoneypotStatusAvoided || risk.Status == db.TaskTargetHoneypotStatusIsolated {
		return "蜜罐规避或隔离已生效"
	}
	if assessment != nil && assessment.State == "failed" {
		if assessment.FailureClass == db.TaskTargetHoneypotLLMFailureInterrupted {
			return "ARTEX 进程中断时评估尚未完成；结果不代表正常服务，可重试"
		}
		if risk.Signal == "service_observation" {
			switch risk.ProbeStatus {
			case "observed":
				return "服务响应已采集，但蜜罐评估失败；不能据此判断正常服务或蜜罐"
			case "failed":
				return "服务采集与蜜罐评估均失败；不能据此判断正常服务或蜜罐"
			case "no_response":
				return "未收到响应，评估失败，无法判断服务性质"
			default:
				return "评估失败，现有记录无法确认是否收到响应"
			}
		}
		return "已有蜜罐线索保留，但 LLM 评估失败，需要复核"
	}
	if risk.Signal == "service_observation" && assessment == nil {
		switch risk.ProbeStatus {
		case "no_response":
			return "未收到响应，无法判断服务性质"
		case "not_applicable":
			return "此记录不适用采集状态，无法据此判断服务性质"
		case "failed":
			return "专用服务核验采集失败；保留此线索，不能据此判断正常服务或蜜罐"
		case "pending":
			return "普通服务候选等待核验；尚无足够证据判断正常服务或蜜罐"
		case "running":
			return "普通服务候选正在核验；尚未形成蜜罐判定"
		case "observed":
			if risk.Confidence == "high" {
				return "普通服务观察达到高置信度疑似门槛；仍需复核"
			}
			return "仅记录到普通服务行为；证据不足以区分正常服务与蜜罐"
		default:
			return "采集状态未知，无法判断服务性质"
		}
	}
	if assessment == nil {
		return "尚无足以解释该特征的正常服务行为记录"
	}
	switch assessment.Assessment {
	case "confirmed_honeypot":
		return "LLM 评估确认蜜罐证据，且没有充分的正常行为解释"
	case "normal":
		if risk.Confidence == "low" {
			return "保留低置信度弱线索；当前评估倾向正常服务解释，仍待人工复核"
		}
		return "LLM 评估认为该特征可由正常服务行为解释"
	case "needs_verification":
		return "现有证据需要独立核验"
	case "inconclusive":
		return "评估无结论，当前证据不足以区分蜜罐与正常服务"
	case "suspected":
		return "引擎综合端点响应与关联行为后判断为疑似蜜罐，建议继续核验"
	default:
		return "尚无足以解释该特征的正常服务行为记录"
	}
}

func safeHoneypotReportLabel(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "未知"
	}
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._-", r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		return "未知"
	}
	return b.String()
}

type honeypotCaptureKey struct {
	category string
	ruleID   string
	host     string
	port     int
}

type honeypotCaptureAccumulator struct {
	report.HoneypotCapture
	paths      map[string]int
	workers    map[string]*report.HoneypotCaptureWorker
	activities map[int64]struct{}
}

func (s *Server) taskHoneypotCaptureReportData(taskID int64) ([]report.HoneypotCapture, error) {
	const pageSize = 100
	grouped := make(map[honeypotCaptureKey]*honeypotCaptureAccumulator)
	for offset := 0; ; offset += pageSize {
		events, total, err := s.m.PG().ListTaskSecurityEventsSearchPage(taskID, offset, pageSize, false, "")
		if err != nil {
			return nil, err
		}
		for _, event := range events {
			if event == nil || (event.Category != "honeypot_rule" && event.Category != "target_induced_external") || event.TargetHost == "" || event.TargetPort < 1 {
				continue
			}
			matches, err := s.m.PG().TaskEgressActivityMatches(taskID, event.TargetHost, event.TargetPort, event.CreatedAt)
			if err != nil {
				return nil, err
			}
			intentID := int64(0)
			if event.IntentID != nil {
				intentID = *event.IntentID
			}
			if event.Category == "honeypot_rule" {
				direct, ok := db.DirectTaskEgressWorkerRequest(matches, event.CreatedAt, intentID)
				if !ok || event.TargetPath == "" || direct.Path != event.TargetPath {
					continue
				}
				if intentID == 0 {
					intentID = direct.NodeID
				}
				induced, err := s.m.PG().TaskEgressDestinationInducedByTargetResponse(taskID, intentID, direct.Worker, event.TargetHost, event.TargetPort, event.TargetPath, direct.TargetFingerprint, event.CreatedAt)
				if err != nil {
					return nil, err
				}
				if !induced {
					continue
				}
			}
			key := honeypotCaptureKey{category: event.Category, ruleID: event.RuleID, host: event.TargetHost, port: event.TargetPort}
			capture := grouped[key]
			if capture == nil {
				ruleReason := event.Reason
				label := "【蜜罐捕获】"
				if event.Category == "target_induced_external" {
					label = "【目标诱导外连】"
					ruleReason = "已阻止蜜罐目标诱导访问该外部服务"
				} else if rule, ok := honeypotrules.Lookup(event.RuleID); ok {
					ruleReason = rule.Reason
				}
				capture = &honeypotCaptureAccumulator{
					HoneypotCapture: report.HoneypotCapture{Label: label, RuleID: event.RuleID, Reason: ruleReason, Host: event.TargetHost, Port: event.TargetPort},
					paths:           make(map[string]int), workers: make(map[string]*report.HoneypotCaptureWorker), activities: make(map[int64]struct{}),
				}
				grouped[key] = capture
			}
			occurrences := event.Occurrence
			if occurrences < 1 {
				occurrences = 1
			}
			capture.EventCount += occurrences
			if capture.FirstSeen.IsZero() || event.CreatedAt.Before(capture.FirstSeen) {
				capture.FirstSeen = event.CreatedAt
			}
			if event.CreatedAt.After(capture.LastSeen) {
				capture.LastSeen = event.CreatedAt
			}
			if event.TargetPath != "" {
				capture.paths[event.TargetPath] += occurrences
			}
			if event.TargetHost == "" || event.TargetPort == 0 {
				continue
			}
			seenForEvent := make(map[int64]struct{}, len(matches))
			for _, match := range matches {
				if _, duplicate := seenForEvent[match.ActivityID]; duplicate {
					continue
				}
				seenForEvent[match.ActivityID] = struct{}{}
				if _, duplicate := capture.activities[match.ActivityID]; !duplicate {
					capture.activities[match.ActivityID] = struct{}{}
					worker, tool := safeHoneypotReportLabel(match.Worker), safeHoneypotReportLabel(match.Tool)
					workerKey := worker + ":" + tool
					if capture.workers[workerKey] == nil {
						capture.workers[workerKey] = &report.HoneypotCaptureWorker{Worker: worker, Tool: tool}
					}
					capture.workers[workerKey].Calls++
					if event.TargetPath == "" && match.Path != "" {
						capture.paths[match.Path]++
					}
				}
			}
		}
		if int64(offset+len(events)) >= total || len(events) == 0 {
			break
		}
	}

	out := make([]report.HoneypotCapture, 0, len(grouped))
	for _, capture := range grouped {
		for path, occurrences := range capture.paths {
			capture.Paths = append(capture.Paths, report.HoneypotCapturePath{Path: path, Occurrences: occurrences})
		}
		sort.Slice(capture.Paths, func(i, j int) bool { return capture.Paths[i].Path < capture.Paths[j].Path })
		for _, worker := range capture.workers {
			capture.WorkersAndTools = append(capture.WorkersAndTools, *worker)
		}
		sort.Slice(capture.WorkersAndTools, func(i, j int) bool {
			if capture.WorkersAndTools[i].Worker != capture.WorkersAndTools[j].Worker {
				return capture.WorkersAndTools[i].Worker < capture.WorkersAndTools[j].Worker
			}
			return capture.WorkersAndTools[i].Tool < capture.WorkersAndTools[j].Tool
		})
		capture.ActivityCount = len(capture.activities)
		out = append(out, capture.HoneypotCapture)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out, nil
}
