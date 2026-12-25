package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

type TaskTargetHoneypotReviewAudit struct {
	Verdict              string    `json:"verdict"`
	VerificationIntentID int64     `json:"verification_intent_id"`
	ReviewedAt           time.Time `json:"reviewed_at"`
}

type TaskTargetHoneypotSummary struct {
	Observed     int `json:"observed"`
	Candidates   int `json:"candidates"`
	Suspicious   int `json:"suspicious"`
	Pending      int `json:"pending"`
	Inconclusive int `json:"inconclusive"`
	Confirmed    int `json:"confirmed"`
	Avoided      int `json:"avoided"`
	Isolated     int `json:"isolated"`
	Resolved     int `json:"resolved"`
	Unmapped     int `json:"unmapped_records"`
	OutOfScope   int `json:"out_of_scope_records"`
}

type taskTargetHoneypotServiceClassification struct {
	candidate    bool
	suspicious   bool
	pending      bool
	inconclusive bool
}

func classifyTaskTargetHoneypotService(assessment, assessmentState string, reviewInconclusive bool) taskTargetHoneypotServiceClassification {
	if assessmentState == TaskTargetHoneypotLLMAssessmentDisplayed {
		switch assessment {
		case "suspected":
			return taskTargetHoneypotServiceClassification{suspicious: true}
		case "inconclusive", "needs_verification":
			return taskTargetHoneypotServiceClassification{inconclusive: true}
		}
	}
	if reviewInconclusive {
		return taskTargetHoneypotServiceClassification{inconclusive: true}
	}
	if assessmentState == TaskTargetHoneypotLLMAssessmentShadow || assessmentState == TaskTargetHoneypotLLMAssessmentFailed {
		return taskTargetHoneypotServiceClassification{pending: true}
	}
	return taskTargetHoneypotServiceClassification{candidate: true, pending: true}
}

type TaskTargetHoneypotEvaluationSummary struct {
	LabeledEndpoints     int `json:"labeled_endpoints"`
	PositiveLabels       int `json:"positive_labels"`
	NegativeLabels       int `json:"negative_labels"`
	HoneypotsDetected    int `json:"honeypots_detected"`
	PositiveAsNormal     int `json:"positive_as_normal"`
	NormalFalseAlarms    int `json:"normal_false_alarms"`
	NormalCorrect        int `json:"normal_correct"`
	PositiveAbstentions  int `json:"positive_abstentions"`
	NegativeAbstentions  int `json:"negative_abstentions"`
	PositiveUnassessed   int `json:"positive_unassessed"`
	NegativeUnassessed   int `json:"negative_unassessed"`
	InconclusiveLabels   int `json:"inconclusive_labels"`
	OutOfScopeLabels     int `json:"out_of_scope_labels"`
	UnmappedLabelRecords int `json:"unmapped_label_records"`
}

type TaskTargetHoneypotTokenUsage struct {
	Group            string `json:"group"`
	InputTokens      int64  `json:"input_tokens"`
	OutputTokens     int64  `json:"output_tokens"`
	CacheReadTokens  int64  `json:"cache_read_tokens"`
	CacheWriteTokens int64  `json:"cache_write_tokens"`
}

// TaskTargetHoneypotTokenTotals accounts for each persisted model result once.
// Planner results can cover several decisions, so their usage stays shared.
func (d *DB) TaskTargetHoneypotTokenTotals(taskID int64) ([]TaskTargetHoneypotTokenUsage, error) {
	rows, err := d.Query(`
		SELECT CASE
			WHEN a.worker='planner' THEN 'planner_shared'
			WHEN intent.origin='planner' AND intent.payload ? 'target_honeypot_risk_id' THEN 'verification'
			WHEN intent.id IS NOT NULL THEN 'other_intents'
			ELSE 'unattributed'
		END,
		COALESCE(SUM(a.input_tokens),0), COALESCE(SUM(a.output_tokens),0),
		COALESCE(SUM(a.cache_read_tokens),0), COALESCE(SUM(a.cache_write_tokens),0)
		FROM tasks task
		JOIN activity a ON a.exploration_id=task.exploration_id AND a.kind='result'
		LEFT JOIN exploration_nodes intent ON intent.id=a.node_id AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		WHERE task.id=$1 AND task.deleted_at IS NULL
		GROUP BY 1 ORDER BY 1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	usages := make([]TaskTargetHoneypotTokenUsage, 0, 4)
	for rows.Next() {
		var usage TaskTargetHoneypotTokenUsage
		if err := rows.Scan(&usage.Group, &usage.InputTokens, &usage.OutputTokens, &usage.CacheReadTokens, &usage.CacheWriteTokens); err != nil {
			return nil, err
		}
		usages = append(usages, usage)
	}
	return usages, rows.Err()
}

// TaskTargetHoneypotAudit reads the task-wide operator summary without changing
// risk records, review dispatch, or containment decisions.
func (d *DB) TaskTargetHoneypotAudit(taskID int64) (TaskTargetHoneypotSummary, map[int64]TaskTargetHoneypotReviewAudit, error) {
	summary, reviews, _, err := d.TaskTargetHoneypotAuditFiltered(taskID, "")
	return summary, reviews, err
}

// TaskTargetHoneypotEvaluation summarizes model results against the latest
// endpoint-level human labels. Abstentions and missing results stay visible so
// they cannot disappear from the positive-label detection denominator.
func (d *DB) TaskTargetHoneypotEvaluation(taskID int64) (TaskTargetHoneypotEvaluationSummary, error) {
	var summary TaskTargetHoneypotEvaluationSummary
	if taskID <= 0 {
		return summary, fmt.Errorf("%w: invalid honeypot evaluation task", ErrTaskTargetHoneypotInvalid)
	}
	portPolicy, err := d.TaskPortPolicy(taskID)
	if err != nil {
		return summary, err
	}
	rows, err := d.Query(`
		WITH latest_review AS (
			SELECT DISTINCT ON (review.asset_id, review.target_port, review.target_scheme)
				review.id, review.task_id, review.asset_id, review.target_port, review.target_scheme,
				review.verdict, review.reviewed_at
			FROM task_target_honeypot_operator_reviews review
				WHERE review.task_id=$1
			ORDER BY review.asset_id, review.target_port, review.target_scheme,
				review.reviewed_at DESC, review.id DESC
		)
		SELECT review.id, review.asset_id, review.target_port, review.target_scheme, review.verdict,
			review.reviewed_at, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,''),
			COALESCE(model.assessment,'')
		FROM latest_review review
		LEFT JOIN assets asset ON asset.id=review.asset_id AND review.task_id=ANY(asset.task_ids)
		LEFT JOIN LATERAL (
			SELECT CASE
				WHEN assessment.completed_at IS NOT NULL
				 AND assessment.completed_at<=review.reviewed_at
				 AND assessment.state IN ('displayed','accepted','rejected')
				THEN assessment.assessment
				ELSE ''
			END AS assessment
			FROM task_target_honeypot_llm_assessments assessment
			JOIN task_target_honeypots risk ON risk.id=assessment.risk_id AND risk.task_id=assessment.task_id
			WHERE assessment.task_id=review.task_id AND risk.asset_id=review.asset_id
			  AND risk.target_port=review.target_port AND risk.target_scheme=review.target_scheme
			  AND assessment.created_at<=review.reviewed_at
			ORDER BY assessment.created_at DESC, assessment.id DESC
			LIMIT 1
		) model ON TRUE
		ORDER BY review.reviewed_at DESC, review.id DESC`, taskID)
	if err != nil {
		return summary, err
	}
	defer rows.Close()

	type endpoint struct {
		host, scheme string
		port         int64
	}
	seen := make(map[endpoint]struct{})
	for rows.Next() {
		var reviewID, assetID int64
		var port sql.NullInt64
		var scheme, verdict, assetURL, domain, ip, assessment string
		var reviewedAt time.Time
		if err := rows.Scan(&reviewID, &assetID, &port, &scheme, &verdict, &reviewedAt, &assetURL, &domain, &ip, &assessment); err != nil {
			return summary, err
		}
		if !port.Valid || port.Int64 < 1 || port.Int64 > 65535 {
			summary.UnmappedLabelRecords++
			continue
		}
		host := targetHoneypotAssetHostKey(assetURL, domain, ip)
		if host == "" {
			summary.UnmappedLabelRecords++
			continue
		}
		key := endpoint{host: host, scheme: scheme, port: port.Int64}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		if portPolicy.Explicit() && !portPolicy.Allows(int(port.Int64)) {
			summary.OutOfScopeLabels++
			continue
		}
		switch verdict {
		case TaskTargetHoneypotOperatorReviewInconclusive:
			summary.InconclusiveLabels++
			continue
		case TaskTargetHoneypotOperatorReviewConfirmed:
			summary.PositiveLabels++
		case TaskTargetHoneypotOperatorReviewFalsePositive:
			summary.NegativeLabels++
		default:
			summary.UnmappedLabelRecords++
			continue
		}
		positive := verdict == TaskTargetHoneypotOperatorReviewConfirmed
		switch assessment {
		case "suspected", "confirmed_honeypot":
			if positive {
				summary.HoneypotsDetected++
			} else {
				summary.NormalFalseAlarms++
			}
		case "normal":
			if positive {
				summary.PositiveAsNormal++
			} else {
				summary.NormalCorrect++
			}
		case "needs_verification", "inconclusive":
			if positive {
				summary.PositiveAbstentions++
			} else {
				summary.NegativeAbstentions++
			}
		default:
			if positive {
				summary.PositiveUnassessed++
			} else {
				summary.NegativeUnassessed++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return summary, err
	}
	summary.LabeledEndpoints = summary.PositiveLabels + summary.NegativeLabels
	return summary, nil
}

// TaskTargetHoneypotAuditFiltered uses the same endpoint rules for counts and filters.
func (d *DB) TaskTargetHoneypotAuditFiltered(taskID int64, filter string) (TaskTargetHoneypotSummary, map[int64]TaskTargetHoneypotReviewAudit, []int64, error) {
	var summary TaskTargetHoneypotSummary
	var matchingIDs []int64
	switch filter {
	case "":
	case "observed", "candidates", "pending", "inconclusive", "suspicious", "confirmed", "avoided", "isolated", "resolved", "unmapped_records":
		matchingIDs = []int64{}
	default:
		return summary, nil, nil, ErrTaskTargetHoneypotInvalid
	}
	reviews, err := d.taskTargetHoneypotReviewAudits(taskID)
	if err != nil {
		return summary, nil, nil, err
	}
	portPolicy, err := d.TaskPortPolicy(taskID)
	if err != nil {
		return summary, nil, nil, err
	}
	rows, err := d.Query(`
		SELECT risk.id, risk.target_port, risk.target_scheme, risk.signal,
		       risk.status, risk.verified_at IS NOT NULL, risk.updated_at,
			       COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,''),
			       COALESCE(llm.assessment,''), COALESCE(llm.state,'')
		FROM task_target_honeypots risk
		LEFT JOIN assets asset ON asset.id=risk.asset_id AND risk.task_id=ANY(asset.task_ids)
			LEFT JOIN LATERAL (
				SELECT assessment, state FROM task_target_honeypot_llm_assessments
				WHERE task_id=risk.task_id AND risk_id=risk.id
				ORDER BY created_at DESC, id DESC LIMIT 1
			) llm ON TRUE
			WHERE risk.task_id=$1`, taskID)
	if err != nil {
		return summary, nil, nil, err
	}
	defer rows.Close()

	type endpoint struct {
		host, scheme string
		port         int64
	}
	type endpointStatus struct {
		candidate, suspicious, pending, inconclusive, confirmed, avoided, isolated, resolved bool
		candidateIDs                                                                         []int64
	}
	endpoints := make(map[endpoint]endpointStatus)
	endpointByRiskID := make(map[int64]endpoint)
	for rows.Next() {
		var id int64
		var port sql.NullInt64
		var scheme, signal, status, assetURL, domain, ip, llmAssessment, llmState string
		var verified bool
		var updatedAt time.Time
		if err := rows.Scan(&id, &port, &scheme, &signal, &status, &verified, &updatedAt, &assetURL, &domain, &ip, &llmAssessment, &llmState); err != nil {
			return summary, nil, nil, err
		}
		if portPolicy.Explicit() && (!port.Valid || !portPolicy.Allows(int(port.Int64))) {
			summary.OutOfScope++
			continue
		}
		review, reviewed := reviews[id]
		if reviewed && status == TaskTargetHoneypotStatusSuspected && review.ReviewedAt.Before(updatedAt) {
			delete(reviews, id)
			reviewed = false
		}
		host := targetHoneypotAssetHostKey(assetURL, domain, ip)
		if host == "" || !port.Valid || port.Int64 < 1 || port.Int64 > 65535 || scheme == "unknown" {
			summary.Unmapped++
			if filter == "unmapped_records" {
				matchingIDs = append(matchingIDs, id)
			}
			continue
		}
		key := endpoint{host: host, scheme: scheme, port: port.Int64}
		endpointByRiskID[id] = key
		state := endpoints[key]
		matches := filter == "observed" || (filter == "confirmed" && verified)
		switch status {
		case TaskTargetHoneypotStatusSuspected:
			if signal == "service_observation" {
				classification := classifyTaskTargetHoneypotService(
					llmAssessment, llmState, reviewed && review.Verdict == "inconclusive",
				)
				state.candidate = state.candidate || classification.candidate
				state.suspicious = state.suspicious || classification.suspicious
				state.pending = state.pending || classification.pending
				state.inconclusive = state.inconclusive || classification.inconclusive
				matches = matches || (filter == "suspicious" && classification.suspicious) ||
					(filter == "pending" && classification.pending) ||
					(filter == "inconclusive" && classification.inconclusive)
				if filter == "candidates" && classification.candidate {
					state.candidateIDs = append(state.candidateIDs, id)
				}
			} else {
				state.suspicious = true
				matches = matches || filter == "suspicious"
				state.pending = true
				matches = matches || filter == "pending"
			}
		case TaskTargetHoneypotStatusAvoided:
			state.avoided = true
			matches = matches || filter == "avoided"
		case TaskTargetHoneypotStatusIsolated:
			state.isolated = true
			matches = matches || filter == "isolated"
		case TaskTargetHoneypotStatusResolved:
			state.resolved = true
			matches = matches || filter == "resolved"
		}
		if matches {
			matchingIDs = append(matchingIDs, id)
		}
		state.confirmed = state.confirmed || verified
		endpoints[key] = state
	}
	if err := rows.Err(); err != nil {
		return summary, nil, nil, err
	}
	summary.Observed = len(endpoints)
	for _, state := range endpoints {
		if state.candidate && !state.suspicious {
			summary.Candidates++
			matchingIDs = append(matchingIDs, state.candidateIDs...)
		}
		if state.suspicious {
			summary.Suspicious++
		}
		if state.pending {
			summary.Pending++
		}
		if state.inconclusive && !state.suspicious {
			summary.Inconclusive++
		}
		if state.confirmed {
			summary.Confirmed++
		}
		if state.avoided {
			summary.Avoided++
		}
		if state.isolated {
			summary.Isolated++
		}
		if state.resolved {
			summary.Resolved++
		}
	}
	if filter == "inconclusive" {
		filtered := matchingIDs[:0]
		for _, id := range matchingIDs {
			key, mapped := endpointByRiskID[id]
			if !mapped || !endpoints[key].suspicious {
				filtered = append(filtered, id)
			}
		}
		matchingIDs = filtered
	}
	return summary, reviews, matchingIDs, nil
}

func (d *DB) taskTargetHoneypotReviewAudits(taskID int64) (map[int64]TaskTargetHoneypotReviewAudit, error) {
	// Pair the saved outcome with its own input because older outcomes omit the
	// verification intent. A tool error or an unpaired event is not a review.
	rows, err := d.Query(`
		SELECT call.detail, result.detail, result.created_at
		FROM tasks task
		JOIN activity result ON result.exploration_id=task.exploration_id
		JOIN LATERAL (
			SELECT event.detail FROM activity event
			WHERE event.exploration_id=result.exploration_id AND event.tool_use_id=result.tool_use_id
			  AND event.kind='tool_use' AND event.worker='planner' AND event.tool=result.tool
			  AND event.id < result.id
			ORDER BY event.id DESC LIMIT 1
		) call ON TRUE
		WHERE task.id=$1 AND task.deleted_at IS NULL
		  AND result.kind='tool_result' AND result.worker='planner' AND result.tool='review_target_honeypot'
		  AND NOT result.is_error AND result.tool_use_id <> ''
		ORDER BY result.created_at, result.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reviews := make(map[int64]TaskTargetHoneypotReviewAudit)
	for rows.Next() {
		var call, result []byte
		var audit TaskTargetHoneypotReviewAudit
		if err := rows.Scan(&call, &result, &audit.ReviewedAt); err != nil {
			return nil, err
		}
		var input struct {
			RiskID               int64  `json:"risk_id"`
			VerificationIntentID int64  `json:"verification_intent_id"`
			Verdict              string `json:"verdict"`
		}
		var output struct {
			RiskID  int64  `json:"risk_id"`
			Verdict string `json:"verdict"`
			Status  string `json:"status"`
		}
		if json.Unmarshal(call, &input) != nil || json.Unmarshal(result, &output) != nil ||
			input.RiskID <= 0 || input.RiskID != output.RiskID || input.VerificationIntentID <= 0 || input.Verdict != output.Verdict {
			continue
		}
		if !validTaskHoneypotReviewResult(output.Verdict, output.Status) {
			continue
		}
		audit.Verdict = output.Verdict
		audit.VerificationIntentID = input.VerificationIntentID
		reviews[output.RiskID] = audit
	}
	return reviews, rows.Err()
}

func validTaskHoneypotReviewResult(verdict, status string) bool {
	switch verdict {
	case "confirmed":
		return status == TaskTargetHoneypotStatusAvoided
	case "false_positive":
		return status == TaskTargetHoneypotStatusResolved
	case "inconclusive":
		return status == TaskTargetHoneypotStatusSuspected
	default:
		return false
	}
}
