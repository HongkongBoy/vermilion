package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	TaskTargetHoneypotLLMAssessmentShadow      = "shadow"
	TaskTargetHoneypotLLMAssessmentDisplayed   = "displayed"
	TaskTargetHoneypotLLMAssessmentAccepted    = "accepted"
	TaskTargetHoneypotLLMAssessmentRejected    = "rejected"
	TaskTargetHoneypotLLMAssessmentExpired     = "expired"
	TaskTargetHoneypotLLMAssessmentFailed      = "failed"
	TaskTargetHoneypotLLMFailureInterrupted    = "interrupted"
	MaxTaskTargetHoneypotLLMAssessmentAttempts = 3
	MaxTaskTargetHoneypotLLMLatencyMS          = 300000
)

const (
	TaskTargetHoneypotLLMFailureReasonEmptyOrOversized           = "empty_or_oversized"
	TaskTargetHoneypotLLMFailureReasonInvalidJSON                = "invalid_json"
	TaskTargetHoneypotLLMFailureReasonAmbiguousJSON              = "ambiguous_json"
	TaskTargetHoneypotLLMFailureReasonInvalidFields              = "invalid_fields"
	TaskTargetHoneypotLLMFailureReasonInvalidEnums               = "invalid_enums"
	TaskTargetHoneypotLLMFailureReasonInvalidSignalReferences    = "invalid_signal_references"
	TaskTargetHoneypotLLMFailureReasonInconsistentDecision       = "inconsistent_decision"
	TaskTargetHoneypotLLMFailureReasonInsufficientDirectEvidence = "insufficient_direct_evidence"
	TaskTargetHoneypotLLMFailureReasonUnclassifiedOutput         = "unclassified_output"
)

// TaskTargetHoneypotLLMAssessment exposes the bounded result while keeping the
// original model input in a separate task-scoped database column.
type TaskTargetHoneypotLLMAssessment struct {
	ID                      int64     `json:"id"`
	RiskID                  int64     `json:"risk_id"`
	TaskID                  int64     `json:"task_id"`
	Assessment              string    `json:"assessment,omitempty"`
	Confidence              string    `json:"confidence,omitempty"`
	SupportingSignalIDs     []string  `json:"supporting_signal_ids"`
	CounterSignalIDs        []string  `json:"counter_signal_ids"`
	RecommendedVerification string    `json:"recommended_verification,omitempty"`
	ReasonCode              string    `json:"reason_code,omitempty"`
	AdversarialAnalysis     string    `json:"adversarial_analysis,omitempty"`
	SummaryHash             string    `json:"summary_hash"`
	RuleVersion             string    `json:"rule_version"`
	PromptVersion           string    `json:"prompt_version"`
	ModelID                 string    `json:"model_id,omitempty"`
	State                   string    `json:"state"`
	Attempt                 int       `json:"attempt"`
	LatencyMS               int       `json:"latency_ms,omitempty"`
	FailureClass            string    `json:"failure_class,omitempty"`
	FailureReasonCode       string    `json:"failure_reason_code,omitempty"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

type TaskTargetHoneypotLLMAssessmentInput struct {
	RiskID          int64
	TaskID          int64
	SummaryHash     string
	RuleVersion     string
	PromptVersion   string
	AssessmentInput []byte
}

type TaskTargetHoneypotLLMAssessmentHistoryItem struct {
	ID              int64
	CreatedAt       time.Time
	AssessmentInput []byte
}

type TaskTargetHoneypotLLMAssessmentRetryCandidate struct {
	ID      int64
	RiskID  int64
	TaskID  int64
	Attempt int
}

type TaskTargetHoneypotRelatedAssessmentHistoryItem struct {
	RiskID              int64
	Port                int
	Scheme              string
	ApplicationProtocol string
	ServiceType         string
	ServiceName         string
	AssessmentID        int64
	CreatedAt           time.Time
	Input               []byte
}

const maxTaskTargetHoneypotLLMAssessmentHistoryLimit = 32
const maxTaskTargetHoneypotRelatedAssessmentAssetIDs = 265
const maxTaskTargetHoneypotReviewedCasesPerTask = 8

// MaxTaskTargetHoneypotReviewedCaseHostKeys bounds alias filtering per assessment.
const MaxTaskTargetHoneypotReviewedCaseHostKeys = 64

type TaskTargetHoneypotReviewedCase struct {
	SourceTaskID     int64
	RiskID           int64
	State            string
	AssessmentInput  []byte
	FeatureSnapshots []byte
	CreatedAt        time.Time
}

const (
	TaskTargetHoneypotOperatorReviewConfirmed     = "confirmed_honeypot"
	TaskTargetHoneypotOperatorReviewFalsePositive = "false_positive"
	TaskTargetHoneypotOperatorReviewInconclusive  = "inconclusive"
)

type TaskTargetHoneypotOperatorReview struct {
	Verdict    string    `json:"verdict"`
	ReviewedAt time.Time `json:"reviewed_at"`
}

type TaskTargetHoneypotLLMAssessmentResult struct {
	Assessment              string
	Confidence              string
	SupportingSignalIDs     []string
	CounterSignalIDs        []string
	DirectEvidenceQuotes    []TaskTargetHoneypotLLMDirectEvidenceQuote
	RecommendedVerification string
	ReasonCode              string
	AdversarialAnalysis     string
	ModelID                 string
	LatencyMS               int
}

type TaskTargetHoneypotLLMDirectEvidenceQuote struct {
	Source string
	Quote  string
}

const taskTargetHoneypotLLMAssessmentCols = `id, risk_id, task_id,
COALESCE(assessment,''), COALESCE(confidence,''), supporting_signal_ids, counter_signal_ids,
	COALESCE(recommended_verification,''), COALESCE(reason_code,''), COALESCE(adversarial_analysis,''), summary_hash, rule_version,
prompt_version, COALESCE(model_id,''), state, attempt, COALESCE(latency_ms,0), COALESCE(failure_class,''),
COALESCE(failure_reason_code,''),
created_at, updated_at`

func scanTaskTargetHoneypotLLMAssessment(row interface{ Scan(...any) error }) (*TaskTargetHoneypotLLMAssessment, error) {
	var assessment TaskTargetHoneypotLLMAssessment
	var supporting, counter []byte
	if err := row.Scan(
		&assessment.ID, &assessment.RiskID, &assessment.TaskID,
		&assessment.Assessment, &assessment.Confidence, &supporting, &counter,
		&assessment.RecommendedVerification, &assessment.ReasonCode, &assessment.AdversarialAnalysis, &assessment.SummaryHash,
		&assessment.RuleVersion, &assessment.PromptVersion, &assessment.ModelID, &assessment.State, &assessment.Attempt,
		&assessment.LatencyMS, &assessment.FailureClass, &assessment.FailureReasonCode,
		&assessment.CreatedAt, &assessment.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(supporting, &assessment.SupportingSignalIDs); err != nil {
		return nil, fmt.Errorf("decode supporting signal ids: %w", err)
	}
	if err := json.Unmarshal(counter, &assessment.CounterSignalIDs); err != nil {
		return nil, fmt.Errorf("decode counter signal ids: %w", err)
	}
	return &assessment, nil
}

func validTaskTargetHoneypotLLMAssessmentState(value string) bool {
	switch value {
	case TaskTargetHoneypotLLMAssessmentShadow, TaskTargetHoneypotLLMAssessmentDisplayed,
		TaskTargetHoneypotLLMAssessmentAccepted, TaskTargetHoneypotLLMAssessmentRejected,
		TaskTargetHoneypotLLMAssessmentExpired, TaskTargetHoneypotLLMAssessmentFailed:
		return true
	default:
		return false
	}
}

func normalizeTaskTargetHoneypotLLMAssessmentInput(input TaskTargetHoneypotLLMAssessmentInput) (TaskTargetHoneypotLLMAssessmentInput, error) {
	input.SummaryHash = strings.TrimSpace(input.SummaryHash)
	input.RuleVersion = strings.TrimSpace(input.RuleVersion)
	input.PromptVersion = strings.TrimSpace(input.PromptVersion)
	var inputFields map[string]json.RawMessage
	if input.RiskID <= 0 || input.TaskID <= 0 || len(input.SummaryHash) != 64 || input.RuleVersion == "" || input.PromptVersion == "" ||
		len(input.AssessmentInput) == 0 || len(input.AssessmentInput) > 32<<20 || json.Unmarshal(input.AssessmentInput, &inputFields) != nil || inputFields == nil {
		return TaskTargetHoneypotLLMAssessmentInput{}, fmt.Errorf("%w: invalid LLM assessment input", ErrTaskTargetHoneypotInvalid)
	}
	for _, value := range input.SummaryHash {
		if !(value >= '0' && value <= '9') && !(value >= 'a' && value <= 'f') {
			return TaskTargetHoneypotLLMAssessmentInput{}, fmt.Errorf("%w: invalid LLM assessment summary hash", ErrTaskTargetHoneypotInvalid)
		}
	}
	return input, nil
}

// CreateTaskTargetHoneypotLLMAssessment stores the initial model input once per
// versioned evidence hash. Returning created=false avoids duplicate requests.
func (d *DB) CreateTaskTargetHoneypotLLMAssessment(input TaskTargetHoneypotLLMAssessmentInput) (*TaskTargetHoneypotLLMAssessment, bool, error) {
	input, err := normalizeTaskTargetHoneypotLLMAssessmentInput(input)
	if err != nil {
		return nil, false, err
	}
	assessment, err := scanTaskTargetHoneypotLLMAssessment(d.QueryRow(`
		INSERT INTO task_target_honeypot_llm_assessments(
			risk_id, task_id, summary_hash, rule_version, prompt_version, assessment_input, attempt, state
		)
			SELECT risk.id, risk.task_id, $3, $4, $5, $6::text, 1, 'shadow'
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		WHERE risk.id=$1 AND risk.task_id=$2 AND risk.status='suspected'
		ON CONFLICT (risk_id, summary_hash, attempt) DO NOTHING
		RETURNING `+taskTargetHoneypotLLMAssessmentCols, input.RiskID, input.TaskID,
		input.SummaryHash, input.RuleVersion, input.PromptVersion, string(input.AssessmentInput)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return assessment, true, nil
}

// RetryFailedTaskTargetHoneypotLLMAssessment appends a bounded attempt for the
// latest failed assessment while preserving the failed row for audit history.
func (d *DB) RetryFailedTaskTargetHoneypotLLMAssessment(previousID int64, input TaskTargetHoneypotLLMAssessmentInput) (*TaskTargetHoneypotLLMAssessment, bool, error) {
	input, err := normalizeTaskTargetHoneypotLLMAssessmentInput(input)
	if err != nil {
		return nil, false, err
	}
	if previousID <= 0 {
		return nil, false, fmt.Errorf("%w: invalid previous LLM assessment id", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('target-honeypot-llm-retry:' || $1::bigint::text || ':' || $2::text, 0))`, input.RiskID, input.SummaryHash); err != nil {
		return nil, false, err
	}
	var eligible bool
	if err := tx.QueryRow(`
		SELECT EXISTS (
			SELECT 1
			FROM task_target_honeypots risk
			JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
			JOIN task_target_honeypot_llm_assessments previous
			  ON previous.id=$3 AND previous.risk_id=risk.id AND previous.task_id=risk.task_id
			WHERE risk.id=$1 AND risk.task_id=$2 AND risk.status='suspected'
			  AND previous.state='failed'
			  AND previous.id=(
				SELECT latest.id FROM task_target_honeypot_llm_assessments latest
				WHERE latest.risk_id=risk.id ORDER BY latest.id DESC LIMIT 1
			  )
		)`, input.RiskID, input.TaskID, previousID).Scan(&eligible); err != nil {
		return nil, false, err
	}
	if !eligible {
		return nil, false, nil
	}
	var attempt int
	if err := tx.QueryRow(`
		SELECT COALESCE(MAX(attempt), 0) + 1
		FROM task_target_honeypot_llm_assessments
		WHERE risk_id=$1 AND summary_hash=$2`, input.RiskID, input.SummaryHash).Scan(&attempt); err != nil {
		return nil, false, err
	}
	if attempt > MaxTaskTargetHoneypotLLMAssessmentAttempts {
		return nil, false, nil
	}
	assessment, err := scanTaskTargetHoneypotLLMAssessment(tx.QueryRow(`
		INSERT INTO task_target_honeypot_llm_assessments(
			risk_id, task_id, summary_hash, rule_version, prompt_version, assessment_input, attempt, state
		)
			SELECT risk.id, risk.task_id, $3, $4, $5, $6::text, $7, 'shadow'
			FROM task_target_honeypots risk
			JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
			WHERE risk.id=$1 AND risk.task_id=$2 AND risk.status='suspected'
		ON CONFLICT (risk_id, summary_hash, attempt) DO NOTHING
		RETURNING `+taskTargetHoneypotLLMAssessmentCols,
		input.RiskID, input.TaskID, input.SummaryHash, input.RuleVersion, input.PromptVersion, string(input.AssessmentInput), attempt))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return assessment, true, nil
}

// TaskTargetHoneypotLLMAssessmentInput returns the exact task-owned input for
// an authorized offline replay. It is intentionally separate from list DTOs.
func (d *DB) TaskTargetHoneypotLLMAssessmentInput(taskID, assessmentID int64) ([]byte, error) {
	if taskID <= 0 || assessmentID <= 0 {
		return nil, fmt.Errorf("%w: invalid LLM assessment replay key", ErrTaskTargetHoneypotInvalid)
	}
	var input []byte
	err := d.QueryRow(`SELECT assessment_input FROM task_target_honeypot_llm_assessments WHERE task_id=$1 AND id=$2`, taskID, assessmentID).Scan(&input)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskTargetHoneypotNotFound
	}
	return input, err
}

// TaskTargetHoneypotLLMAssessmentHistory returns prior, task-local observations
// for one exact endpoint assessment. Callers reduce the inputs before replay.
func (d *DB) TaskTargetHoneypotLLMAssessmentHistory(taskID, riskID int64, limit int) ([]TaskTargetHoneypotLLMAssessmentHistoryItem, error) {
	if taskID <= 0 || riskID <= 0 || limit <= 0 || limit > maxTaskTargetHoneypotLLMAssessmentHistoryLimit {
		return nil, fmt.Errorf("%w: invalid LLM assessment history query", ErrTaskTargetHoneypotInvalid)
	}
	rows, err := d.Query(`
		SELECT assessment.id, assessment.created_at, assessment.assessment_input
		FROM task_target_honeypot_llm_assessments assessment
		JOIN task_target_honeypots risk
		  ON risk.id=assessment.risk_id AND risk.task_id=assessment.task_id
		JOIN tasks task ON task.id=assessment.task_id AND task.deleted_at IS NULL
		WHERE assessment.task_id=$1 AND assessment.risk_id=$2
		ORDER BY assessment.id DESC
		LIMIT $3`, taskID, riskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]TaskTargetHoneypotLLMAssessmentHistoryItem, 0, limit)
	for rows.Next() {
		var item TaskTargetHoneypotLLMAssessmentHistoryItem
		if err := rows.Scan(&item.ID, &item.CreatedAt, &item.AssessmentInput); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// TaskTargetHoneypotRelatedAssessmentHistory returns recent direct exchanges
// from other task-local endpoint risks whose assets were already resolved as
// same-host context by the caller. Rotating protocol groups prevents common
// services from consuming the entire model-input budget.
func (d *DB) TaskTargetHoneypotRelatedAssessmentHistory(taskID, riskID int64, assetIDs []int64, limit int) ([]TaskTargetHoneypotRelatedAssessmentHistoryItem, error) {
	if taskID <= 0 || riskID <= 0 || len(assetIDs) == 0 || len(assetIDs) > maxTaskTargetHoneypotRelatedAssessmentAssetIDs || limit <= 0 || limit > maxTaskTargetHoneypotLLMAssessmentHistoryLimit {
		return nil, fmt.Errorf("%w: invalid related LLM assessment history query", ErrTaskTargetHoneypotInvalid)
	}
	seen := make(map[int64]struct{}, len(assetIDs))
	for _, assetID := range assetIDs {
		if assetID <= 0 {
			return nil, fmt.Errorf("%w: invalid related asset id", ErrTaskTargetHoneypotInvalid)
		}
		if _, exists := seen[assetID]; exists {
			continue
		}
		seen[assetID] = struct{}{}
	}
	rows, err := d.Query(`
		WITH latest AS (
			SELECT DISTINCT ON (
				risk.target_port, risk.target_scheme,
				COALESCE(assessment.assessment_input::jsonb->>'application_protocol','')
			)
				risk.id AS risk_id, risk.target_port, risk.target_scheme,
				COALESCE(assessment.assessment_input::jsonb->>'application_protocol','') AS application_protocol,
				COALESCE(asset.service_type,'') AS service_type,
				COALESCE(asset.service_name,'') AS service_name,
				assessment.id AS assessment_id, assessment.created_at, assessment.assessment_input
			FROM task_target_honeypots risk
			JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
			JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
			JOIN task_target_honeypot_llm_assessments assessment
			  ON assessment.task_id=risk.task_id AND assessment.risk_id=risk.id
			WHERE risk.task_id=$1 AND risk.id<>$2 AND risk.asset_id=ANY($3::bigint[])
			  AND risk.target_port BETWEEN 1 AND 65535
			  AND octet_length(assessment.assessment_input) <= 262144
			  AND ((assessment.assessment_input::jsonb->>'http_exchange_available')='true'
			       OR (assessment.assessment_input::jsonb->>'tcp_probe_available')='true')
				ORDER BY risk.target_port, risk.target_scheme,
					COALESCE(assessment.assessment_input::jsonb->>'application_protocol',''), assessment.created_at DESC,
					assessment.id DESC, risk.id DESC
			), ranked AS (
				SELECT latest.*,
					ROW_NUMBER() OVER (
						PARTITION BY latest.target_scheme, latest.application_protocol
						ORDER BY latest.created_at DESC, latest.assessment_id DESC
					) AS context_rank
				FROM latest
			)
			SELECT risk_id,target_port,target_scheme,application_protocol,service_type,service_name,assessment_id,created_at,assessment_input
			FROM ranked
			ORDER BY context_rank,created_at DESC,assessment_id DESC
			LIMIT $4`, taskID, riskID, assetIDs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]TaskTargetHoneypotRelatedAssessmentHistoryItem, 0, limit)
	for rows.Next() {
		var item TaskTargetHoneypotRelatedAssessmentHistoryItem
		if err := rows.Scan(&item.RiskID, &item.Port, &item.Scheme, &item.ApplicationProtocol, &item.ServiceType, &item.ServiceName,
			&item.AssessmentID, &item.CreatedAt, &item.Input); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func marshalTaskTargetHoneypotLLMSignalIDs(ids []string) ([]byte, error) {
	if len(ids) > 8 {
		return nil, fmt.Errorf("%w: too many LLM assessment signal ids", ErrTaskTargetHoneypotInvalid)
	}
	if ids == nil {
		ids = []string{}
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !strings.HasPrefix(id, "target_honeypot:") || !validTargetHoneypotSignal(strings.TrimPrefix(id, "target_honeypot:")) {
			return nil, fmt.Errorf("%w: invalid LLM assessment signal id", ErrTaskTargetHoneypotInvalid)
		}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("%w: duplicate LLM assessment signal id", ErrTaskTargetHoneypotInvalid)
		}
		seen[id] = struct{}{}
	}
	return json.Marshal(ids)
}

func normalizeTaskTargetHoneypotLLMAssessmentResult(result TaskTargetHoneypotLLMAssessmentResult) (TaskTargetHoneypotLLMAssessmentResult, error) {
	result.Assessment = strings.TrimSpace(result.Assessment)
	result.Confidence = strings.TrimSpace(result.Confidence)
	result.RecommendedVerification = strings.TrimSpace(result.RecommendedVerification)
	result.ReasonCode = strings.TrimSpace(result.ReasonCode)
	result.ModelID = strings.TrimSpace(result.ModelID)
	if result.Assessment != "normal" && result.Assessment != "suspected" && result.Assessment != "needs_verification" &&
		result.Assessment != "confirmed_honeypot" && result.Assessment != "inconclusive" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM assessment", ErrTaskTargetHoneypotInvalid)
	}
	if result.Confidence != "low" && result.Confidence != "medium" && result.Confidence != "high" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM assessment confidence", ErrTaskTargetHoneypotInvalid)
	}
	switch result.RecommendedVerification {
	case "none", "independent_request", "cross_service_comparison":
	default:
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM verification recommendation", ErrTaskTargetHoneypotInvalid)
	}
	switch result.ReasonCode {
	case "fixed_signals_support_suspicion", "fixed_signals_inconclusive", "fixed_signals_conflict", "prioritize_independent_verification",
		"confirmed_honeypot_evidence", "suspicious_behavior", "normal_behavior_explained", "evidence_inconclusive":
	default:
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM reason code", ErrTaskTargetHoneypotInvalid)
	}
	if (result.Assessment == "needs_verification" || result.Assessment == "inconclusive") && result.RecommendedVerification == "none" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: verification assessment needs a recommendation", ErrTaskTargetHoneypotInvalid)
	}
	if result.Assessment != "needs_verification" && result.Assessment != "inconclusive" && result.Assessment != "suspected" && result.RecommendedVerification != "none" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: non-verification assessment cannot request verification", ErrTaskTargetHoneypotInvalid)
	}
	if result.LatencyMS < 0 || result.LatencyMS > MaxTaskTargetHoneypotLLMLatencyMS || len(result.ModelID) > 256 || len([]rune(result.AdversarialAnalysis)) > 1000 {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: invalid LLM assessment metadata", ErrTaskTargetHoneypotInvalid)
	}
	if _, err := marshalTaskTargetHoneypotLLMSignalIDs(result.SupportingSignalIDs); err != nil {
		return TaskTargetHoneypotLLMAssessmentResult{}, err
	}
	if _, err := marshalTaskTargetHoneypotLLMSignalIDs(result.CounterSignalIDs); err != nil {
		return TaskTargetHoneypotLLMAssessmentResult{}, err
	}
	if result.Assessment == "confirmed_honeypot" && (result.Confidence != "high" || len(result.SupportingSignalIDs) == 0) {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: confirmed honeypot needs high confidence and supporting signals", ErrTaskTargetHoneypotInvalid)
	}
	if result.Assessment == "normal" && (result.Confidence != "high" || len(result.CounterSignalIDs) == 0) {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: normal assessment needs high confidence and counter signals", ErrTaskTargetHoneypotInvalid)
	}
	if (result.Assessment == "inconclusive" || result.Assessment == "needs_verification") && result.Confidence == "high" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: inconclusive or verification assessment cannot have high confidence", ErrTaskTargetHoneypotInvalid)
	}
	if result.Assessment == "confirmed_honeypot" && result.ReasonCode != "confirmed_honeypot_evidence" ||
		result.Assessment == "suspected" && result.ReasonCode != "suspicious_behavior" && result.ReasonCode != "fixed_signals_support_suspicion" ||
		result.Assessment == "normal" && result.ReasonCode != "normal_behavior_explained" ||
		result.Assessment == "inconclusive" && result.ReasonCode != "evidence_inconclusive" && result.ReasonCode != "prioritize_independent_verification" {
		return TaskTargetHoneypotLLMAssessmentResult{}, fmt.Errorf("%w: LLM reason code does not match assessment", ErrTaskTargetHoneypotInvalid)
	}
	return result, nil
}

func (d *DB) CompleteTaskTargetHoneypotLLMAssessment(id int64, result TaskTargetHoneypotLLMAssessmentResult) (*TaskTargetHoneypotLLMAssessment, *TaskTargetHoneypotIsolation, error) {
	result, err := normalizeTaskTargetHoneypotLLMAssessmentResult(result)
	if err != nil {
		return nil, nil, err
	}
	supporting, err := marshalTaskTargetHoneypotLLMSignalIDs(result.SupportingSignalIDs)
	if err != nil {
		return nil, nil, err
	}
	counter, err := marshalTaskTargetHoneypotLLMSignalIDs(result.CounterSignalIDs)
	if err != nil {
		return nil, nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var assessmentInput string
	if err := tx.QueryRow(`
		SELECT assessment_input
		FROM task_target_honeypot_llm_assessments
		WHERE id=$1 AND state='shadow'
		FOR UPDATE`, id).Scan(&assessmentInput); errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrTaskTargetHoneypotNotFound
	} else if err != nil {
		return nil, nil, err
	}
	if err := validateTaskTargetHoneypotLLMDirectEvidenceQuotes(assessmentInput, result.Assessment, result.DirectEvidenceQuotes); err != nil {
		return nil, nil, err
	}
	assessment, err := scanTaskTargetHoneypotLLMAssessment(tx.QueryRow(`
		UPDATE task_target_honeypot_llm_assessments
			SET assessment=$2, confidence=$3, supporting_signal_ids=$4::jsonb, counter_signal_ids=$5::jsonb,
				recommended_verification=$6, reason_code=$7, adversarial_analysis=$8, model_id=$9, latency_ms=$10,
				failure_class='', state='displayed', completed_at=now()
		WHERE id=$1 AND state='shadow'
		RETURNING `+taskTargetHoneypotLLMAssessmentCols,
		id, result.Assessment, result.Confidence, string(supporting), string(counter),
		result.RecommendedVerification, result.ReasonCode, result.AdversarialAnalysis, result.ModelID, result.LatencyMS))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrTaskTargetHoneypotNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	isolation, _, err := applyTaskTargetHoneypotLLMVerdictTx(tx, assessment.TaskID, assessment.RiskID, assessment.ID)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return assessment, isolation, nil
}

func validateTaskTargetHoneypotLLMDirectEvidenceQuotes(input, assessment string, quotes []TaskTargetHoneypotLLMDirectEvidenceQuote) error {
	if len(quotes) > 1 || assessment == "confirmed_honeypot" && len(quotes) == 0 {
		return fmt.Errorf("%w: confirmed honeypot requires one direct response quote", ErrTaskTargetHoneypotInvalid)
	}
	var evidence struct {
		HTTPExchangeAvailable bool                `json:"http_exchange_available"`
		ResponseBody          string              `json:"response_body"`
		ResponseHeaders       map[string][]string `json:"response_headers"`
		TCPProbeAvailable     bool                `json:"tcp_probe_available"`
		TCPResponse           string              `json:"tcp_response"`
	}
	if err := json.Unmarshal([]byte(input), &evidence); err != nil {
		return fmt.Errorf("%w: assessment input cannot verify direct response quote", ErrTaskTargetHoneypotInvalid)
	}
	for _, item := range quotes {
		item.Source = strings.TrimSpace(item.Source)
		item.Quote = strings.TrimSpace(item.Quote)
		if strings.ContainsAny(item.Quote, "\r\n") || len([]rune(item.Quote)) < 8 || len([]rune(item.Quote)) > 128 {
			return fmt.Errorf("%w: invalid direct response quote", ErrTaskTargetHoneypotInvalid)
		}
		matched := false
		switch item.Source {
		case "http_response_body":
			matched = evidence.HTTPExchangeAvailable && strings.Contains(evidence.ResponseBody, item.Quote)
		case "http_response_headers":
			if evidence.HTTPExchangeAvailable {
				for name, values := range evidence.ResponseHeaders {
					for _, value := range values {
						if strings.Contains(name+": "+value, item.Quote) {
							matched = true
							break
						}
					}
					if matched {
						break
					}
				}
			}
		case "tcp_response":
			matched = evidence.TCPProbeAvailable && strings.Contains(evidence.TCPResponse, item.Quote)
		}
		if !matched {
			return fmt.Errorf("%w: direct response quote does not match assessment evidence", ErrTaskTargetHoneypotInvalid)
		}
	}
	return nil
}

// applyTaskTargetHoneypotLLMVerdictTx keeps the model result and its exact endpoint
// action in the same transaction so a confirmed verdict cannot be stored without
// its corresponding isolation rule.
func applyTaskTargetHoneypotLLMVerdictTx(tx *sql.Tx, taskID, riskID, assessmentID int64) (*TaskTargetHoneypotIsolation, bool, error) {
	var riskStatus, assessment, confidence, assessmentState string
	var enabled, counteredRiskSignal bool
	err := tx.QueryRow(`
		SELECT risk.status, task.anti_honeypot_enabled, llm.assessment, llm.confidence, llm.state,
		       llm.counter_signal_ids @> jsonb_build_array('target_honeypot:' || risk.signal)
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		JOIN task_target_honeypot_llm_assessments llm ON llm.task_id=risk.task_id AND llm.risk_id=risk.id
		WHERE task.id=$1 AND risk.id=$2 AND llm.id=$3
		  AND llm.id=(
			SELECT latest.id FROM task_target_honeypot_llm_assessments latest
			WHERE latest.task_id=task.id AND latest.risk_id=risk.id
			ORDER BY latest.created_at DESC, latest.id DESC LIMIT 1
		  )
		FOR UPDATE OF task, risk, llm`, taskID, riskID, assessmentID).
		Scan(&riskStatus, &enabled, &assessment, &confidence, &assessmentState, &counteredRiskSignal)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !enabled || riskStatus != TaskTargetHoneypotStatusSuspected || assessmentState != TaskTargetHoneypotLLMAssessmentDisplayed {
		return nil, false, nil
	}

	var result *TaskTargetHoneypotIsolation
	switch {
	case assessment == "confirmed_honeypot" && confidence == "high":
		result, err = containTaskTargetHoneypotTx(tx, taskID, riskID, llmConfirmedTargetHoneypotIsolation)
	case assessment == "suspected" && confidence == "high":
		// Operators chose automatic avoidance for high-confidence identifications;
		// medium/low suspected endpoints stay testable and only carry a report marker.
		result, err = containTaskTargetHoneypotTx(tx, taskID, riskID, llmHighConfidenceSuspectedAvoidance)
	case assessment == "normal" && confidence == "high" && counteredRiskSignal:
		_, err = tx.Exec(`
			UPDATE task_target_honeypots
			SET status='resolved', resolved_at=now(), verified_at=NULL, verification_basis=''
			WHERE id=$1 AND task_id=$2 AND status='suspected'`, riskID, taskID)
	}
	if err != nil {
		return nil, false, err
	}
	return result, result != nil, nil
}

func (d *DB) FailTaskTargetHoneypotLLMAssessment(id int64, failureClass string, latencyMS int) error {
	return d.FailTaskTargetHoneypotLLMAssessmentWithReason(id, failureClass, "", latencyMS)
}

// FailInterruptedTaskTargetHoneypotLLMAssessments converts process-bound calls
// left in shadow state by a previous server process into retryable failures.
func (d *DB) FailInterruptedTaskTargetHoneypotLLMAssessments() (int64, error) {
	result, err := d.Exec(`UPDATE task_target_honeypot_llm_assessments
		SET state='failed', failure_class=$1, failure_reason_code='', latency_ms=0, updated_at=NOW()
		WHERE state='shadow'`, TaskTargetHoneypotLLMFailureInterrupted)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (d *DB) InterruptedTaskTargetHoneypotLLMAssessmentCandidates(afterID int64, limit int) ([]TaskTargetHoneypotLLMAssessmentRetryCandidate, error) {
	if afterID < 0 || limit < 1 || limit > 256 {
		return nil, fmt.Errorf("%w: invalid interrupted LLM assessment query", ErrTaskTargetHoneypotInvalid)
	}
	rows, err := d.Query(`
		SELECT assessment.id, assessment.risk_id, assessment.task_id, assessment.attempt
		FROM task_target_honeypot_llm_assessments assessment
		JOIN task_target_honeypots risk
		  ON risk.id=assessment.risk_id AND risk.task_id=assessment.task_id
		JOIN tasks task ON task.id=assessment.task_id AND task.deleted_at IS NULL
		WHERE assessment.id>$1
		  AND assessment.state='failed'
		  AND assessment.failure_class=$2
		  AND risk.status='suspected'
		  AND task.anti_honeypot_enabled=true
		  AND task.paused=false
		  AND task.queued=false
		  AND assessment.id=(
			SELECT latest.id FROM task_target_honeypot_llm_assessments latest
			WHERE latest.risk_id=assessment.risk_id
			ORDER BY latest.id DESC LIMIT 1
		  )
		ORDER BY assessment.id ASC
		LIMIT $3`, afterID, TaskTargetHoneypotLLMFailureInterrupted, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	candidates := make([]TaskTargetHoneypotLLMAssessmentRetryCandidate, 0, limit)
	for rows.Next() {
		var candidate TaskTargetHoneypotLLMAssessmentRetryCandidate
		if err := rows.Scan(&candidate.ID, &candidate.RiskID, &candidate.TaskID, &candidate.Attempt); err != nil {
			return nil, err
		}
		candidates = append(candidates, candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return candidates, nil
}

func (d *DB) FailTaskTargetHoneypotLLMAssessmentWithReason(id int64, failureClass, failureReasonCode string, latencyMS int) error {
	failureClass = strings.TrimSpace(failureClass)
	failureReasonCode = strings.TrimSpace(failureReasonCode)
	if id <= 0 || latencyMS < 0 || latencyMS > MaxTaskTargetHoneypotLLMLatencyMS {
		return fmt.Errorf("%w: invalid LLM assessment failure", ErrTaskTargetHoneypotInvalid)
	}
	switch failureClass {
	case "provider_unavailable", "timeout", "provider_error", "invalid_output", "verdict_action_failed", TaskTargetHoneypotLLMFailureInterrupted:
	default:
		return fmt.Errorf("%w: invalid LLM assessment failure class", ErrTaskTargetHoneypotInvalid)
	}
	switch failureReasonCode {
	case "", TaskTargetHoneypotLLMFailureReasonEmptyOrOversized,
		TaskTargetHoneypotLLMFailureReasonInvalidJSON, TaskTargetHoneypotLLMFailureReasonAmbiguousJSON,
		TaskTargetHoneypotLLMFailureReasonInvalidFields, TaskTargetHoneypotLLMFailureReasonInvalidEnums,
		TaskTargetHoneypotLLMFailureReasonInvalidSignalReferences, TaskTargetHoneypotLLMFailureReasonInconsistentDecision,
		TaskTargetHoneypotLLMFailureReasonInsufficientDirectEvidence, TaskTargetHoneypotLLMFailureReasonUnclassifiedOutput:
	default:
		return fmt.Errorf("%w: invalid LLM assessment failure reason", ErrTaskTargetHoneypotInvalid)
	}
	if failureReasonCode != "" && failureClass != "invalid_output" {
		return fmt.Errorf("%w: failure reason requires invalid output class", ErrTaskTargetHoneypotInvalid)
	}
	_, err := d.Exec(`UPDATE task_target_honeypot_llm_assessments
		SET state='failed', failure_class=$2, failure_reason_code=$3, latency_ms=$4
		WHERE id=$1 AND state='shadow'`, id, failureClass, failureReasonCode, latencyMS)
	return err
}

// LatestTaskTargetHoneypotLLMAssessments returns one latest result per supplied
// task-local risk. Failed calls are intentionally returned too, making the lack
// of an LLM suggestion auditable without exposing provider error text.
func (d *DB) LatestTaskTargetHoneypotLLMAssessments(taskID int64, riskIDs []int64) (map[int64]*TaskTargetHoneypotLLMAssessment, error) {
	out := make(map[int64]*TaskTargetHoneypotLLMAssessment)
	if taskID <= 0 || len(riskIDs) == 0 {
		return out, nil
	}
	args := []any{taskID}
	placeholders := make([]string, 0, len(riskIDs))
	seen := make(map[int64]struct{}, len(riskIDs))
	for _, riskID := range riskIDs {
		if riskID <= 0 {
			return nil, fmt.Errorf("%w: invalid LLM assessment risk id", ErrTaskTargetHoneypotInvalid)
		}
		if _, exists := seen[riskID]; exists {
			continue
		}
		seen[riskID] = struct{}{}
		args = append(args, riskID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(placeholders) == 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT DISTINCT ON (risk_id) `+taskTargetHoneypotLLMAssessmentCols+`
		FROM task_target_honeypot_llm_assessments
		WHERE task_id=$1 AND risk_id IN (`+strings.Join(placeholders, ",")+`)
		ORDER BY risk_id, created_at DESC, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		assessment, err := scanTaskTargetHoneypotLLMAssessment(rows)
		if err != nil {
			return nil, err
		}
		out[assessment.RiskID] = assessment
	}
	return out, rows.Err()
}

// RecordTaskTargetHoneypotOperatorReview appends an endpoint-scoped human label
// without changing the current risk status or any task-local access rule.
func (d *DB) RecordTaskTargetHoneypotOperatorReview(taskID, riskID int64, verdict string) (*TaskTargetHoneypotOperatorReview, error) {
	if taskID <= 0 || riskID <= 0 || !validTaskTargetHoneypotOperatorReview(verdict) {
		return nil, fmt.Errorf("%w: invalid operator review", ErrTaskTargetHoneypotInvalid)
	}
	review := &TaskTargetHoneypotOperatorReview{}
	err := d.QueryRow(`
		INSERT INTO task_target_honeypot_operator_reviews(task_id, asset_id, target_port, target_scheme, verdict)
		SELECT risk.task_id, risk.asset_id, risk.target_port, risk.target_scheme, $3
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		WHERE risk.task_id=$1 AND risk.id=$2
		  AND risk.target_port BETWEEN 1 AND 65535
		  AND risk.target_scheme IN ('http','https','tcp')
		RETURNING verdict, reviewed_at`, taskID, riskID, verdict).Scan(&review.Verdict, &review.ReviewedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: task endpoint not found", ErrTaskTargetHoneypotNotFound)
	}
	if err != nil {
		return nil, err
	}
	return review, nil
}

func validTaskTargetHoneypotOperatorReview(verdict string) bool {
	switch verdict {
	case TaskTargetHoneypotOperatorReviewConfirmed, TaskTargetHoneypotOperatorReviewFalsePositive,
		TaskTargetHoneypotOperatorReviewInconclusive:
		return true
	default:
		return false
	}
}

// LatestTaskTargetHoneypotOperatorReviews returns the latest exact-endpoint
// label for every risk on the requested page.
func (d *DB) LatestTaskTargetHoneypotOperatorReviews(taskID int64, riskIDs []int64) (map[int64]TaskTargetHoneypotOperatorReview, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: invalid task id", ErrTaskTargetHoneypotInvalid)
	}
	reviews := make(map[int64]TaskTargetHoneypotOperatorReview)
	if len(riskIDs) == 0 {
		return reviews, nil
	}
	rows, err := d.Query(`
		SELECT DISTINCT ON (risk.id) risk.id, review.verdict, review.reviewed_at
		FROM task_target_honeypots risk
		JOIN task_target_honeypot_operator_reviews review
		  ON review.task_id=risk.task_id AND review.asset_id=risk.asset_id
		 AND review.target_port=risk.target_port AND review.target_scheme=risk.target_scheme
		WHERE risk.task_id=$1 AND risk.id=ANY($2)
		ORDER BY risk.id, review.reviewed_at DESC, review.id DESC`, taskID, riskIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var riskID int64
		var review TaskTargetHoneypotOperatorReview
		if err := rows.Scan(&riskID, &review.Verdict, &review.ReviewedAt); err != nil {
			return nil, err
		}
		reviews[riskID] = review
	}
	return reviews, rows.Err()
}

// ReviewedTaskTargetHoneypotCases returns bounded, task-diverse human-reviewed
// examples from this local control-plane database. Raw inputs stay inside the
// assessment pipeline and callers must reduce them before building a new prompt.
// Known aliases for the currently assessed host are excluded so a repeated asset
// cannot masquerade as cross-host generalization.
func (d *DB) ReviewedTaskTargetHoneypotCases(excludeTaskID int64, limit int, excludeHostKeys ...string) ([]TaskTargetHoneypotReviewedCase, error) {
	if excludeTaskID <= 0 || limit <= 0 || limit > 32 || len(excludeHostKeys) > MaxTaskTargetHoneypotReviewedCaseHostKeys {
		return nil, fmt.Errorf("%w: invalid reviewed honeypot case query", ErrTaskTargetHoneypotInvalid)
	}
	normalizedHostKeys := make([]string, 0, len(excludeHostKeys))
	seenHostKeys := make(map[string]struct{}, len(excludeHostKeys))
	for _, host := range excludeHostKeys {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if host == "" || len(host) > 253 {
			continue
		}
		if _, exists := seenHostKeys[host]; exists {
			continue
		}
		seenHostKeys[host] = struct{}{}
		normalizedHostKeys = append(normalizedHostKeys, host)
	}
	rows, err := d.Query(`
		WITH latest_operator_review AS (
			SELECT DISTINCT ON (review.task_id, review.asset_id, review.target_port, review.target_scheme)
				review.id, review.task_id, review.asset_id, review.target_port, review.target_scheme,
				review.verdict, review.reviewed_at
			FROM task_target_honeypot_operator_reviews review
			JOIN tasks task ON task.id=review.task_id AND task.deleted_at IS NULL
			WHERE review.task_id<>$1
			ORDER BY review.task_id, review.asset_id, review.target_port, review.target_scheme,
				review.reviewed_at DESC, review.id DESC
		), operator_reviewed AS (
			SELECT endpoint.id AS risk_id, review.task_id, review.asset_id, review.target_port, review.target_scheme,
				CASE review.verdict
					WHEN 'confirmed_honeypot' THEN 'accepted'
					ELSE 'rejected'
				END AS state,
				COALESCE(assessment.assessment_input, '') AS assessment_input,
				review.reviewed_at AS created_at, review.id
			FROM latest_operator_review review
			JOIN LATERAL (
				SELECT risk.id
				FROM task_target_honeypots risk
				WHERE risk.task_id=review.task_id AND risk.asset_id=review.asset_id
				  AND risk.target_port=review.target_port AND risk.target_scheme=review.target_scheme
				ORDER BY risk.updated_at DESC, risk.id DESC LIMIT 1
			) endpoint ON TRUE
			LEFT JOIN LATERAL (
				SELECT assessment.assessment_input
				FROM task_target_honeypot_llm_assessments assessment
				JOIN task_target_honeypots risk ON risk.id=assessment.risk_id AND risk.task_id=assessment.task_id
				WHERE assessment.task_id=review.task_id AND risk.asset_id=review.asset_id
				  AND risk.target_port=review.target_port AND risk.target_scheme=review.target_scheme
				  AND octet_length(assessment.assessment_input) <= 262144
				ORDER BY assessment.created_at DESC, assessment.id DESC LIMIT 1
			) assessment ON TRUE
			WHERE review.verdict IN ('confirmed_honeypot','false_positive')
		), legacy_reviewed AS (
			SELECT DISTINCT ON (risk.task_id, risk.asset_id, risk.target_port, risk.target_scheme)
				assessment.risk_id, assessment.task_id, risk.asset_id, risk.target_port, risk.target_scheme,
				assessment.state, assessment.assessment_input, assessment.created_at, assessment.id
			FROM task_target_honeypot_llm_assessments assessment
			JOIN tasks task ON task.id=assessment.task_id AND task.deleted_at IS NULL
			JOIN task_target_honeypots risk ON risk.id=assessment.risk_id AND risk.task_id=assessment.task_id
			WHERE task.id<>$1
			  AND ((assessment.state='accepted' AND risk.status='isolated') OR
			       (assessment.state='rejected' AND risk.status='resolved'))
			  AND octet_length(assessment.assessment_input) <= 262144
			  AND NOT EXISTS (
				SELECT 1 FROM latest_operator_review review
				WHERE review.task_id=risk.task_id AND review.asset_id=risk.asset_id
				  AND review.target_port=risk.target_port AND review.target_scheme=risk.target_scheme
			  )
			ORDER BY risk.task_id, risk.asset_id, risk.target_port, risk.target_scheme,
				assessment.created_at DESC, assessment.id DESC
		), reviewed AS (
			SELECT * FROM operator_reviewed
			UNION ALL
			SELECT * FROM legacy_reviewed
		), reviewed_host_filtered AS (
			SELECT reviewed.*
			FROM reviewed
			JOIN assets source_asset ON source_asset.id=reviewed.asset_id
			WHERE NOT (
				lower(rtrim(COALESCE(source_asset.domain,''),'.')) = ANY($4::text[]) OR
				lower(rtrim(COALESCE(source_asset.ip,''),'.')) = ANY($4::text[]) OR
				EXISTS (
					SELECT 1 FROM unnest(source_asset.bound_domains) AS bound_domain(host_key)
					WHERE lower(rtrim(bound_domain.host_key,'.')) = ANY($4::text[])
				)
			)
		), reviewed_ranked AS (
			SELECT reviewed.*,
				ROW_NUMBER() OVER (
					PARTITION BY reviewed.state, reviewed.task_id
					ORDER BY reviewed.created_at DESC, reviewed.id DESC
				) AS task_label_rank
			FROM reviewed_host_filtered reviewed
		), reviewed_diverse AS (
			SELECT reviewed_ranked.*,
				ROW_NUMBER() OVER (
					PARTITION BY reviewed_ranked.state
					ORDER BY reviewed_ranked.task_label_rank, reviewed_ranked.created_at DESC, reviewed_ranked.id DESC
				) AS label_rank
			FROM reviewed_ranked
			WHERE task_label_rank <= $3
		)
			SELECT reviewed.task_id, reviewed.risk_id, reviewed.state, reviewed.assessment_input, reviewed.created_at,
				COALESCE((
					SELECT jsonb_agg(snapshot.features ORDER BY snapshot.context_rank, snapshot.feature_score DESC, snapshot.id DESC)
					FROM (
						SELECT ranked.*
						FROM (
							SELECT candidate.id, candidate.features, candidate.feature_score,
								ROW_NUMBER() OVER (
									PARTITION BY
										COALESCE(candidate.features #>> '{endpoint,scheme}',''),
										COALESCE(candidate.features #>> '{endpoint,application_protocol}',''),
										COALESCE(candidate.features #>> '{http,method}',''),
										COALESCE((candidate.features #> '{http,path_segment_shapes}')::text,'[]'),
										COALESCE(candidate.features #>> '{http,path_has_trailing_slash}',''),
										COALESCE(candidate.features #>> '{tcp,probe_kind}',''),
										COALESCE(candidate.features #>> '{tcp,application_request_sent}',''),
										COALESCE(candidate.features #>> '{tcp,response_phase}','')
									ORDER BY candidate.feature_score DESC, candidate.id DESC
								) AS context_rank
							FROM (
								SELECT feature.id, feature.features,
									(CASE WHEN feature.features #>> '{http,response_body_hash_is_complete}'='true'
										AND COALESCE(feature.features #>> '{http,response_body_sha256}','')<>'' THEN 8 ELSE 0 END) +
									(CASE WHEN COALESCE(feature.features #>> '{http,response_body_structure_sha256}','')<>'' THEN 5 ELSE 0 END) +
									(CASE WHEN feature.features #>> '{tcp,response_hash_is_complete}'='true'
										AND COALESCE(feature.features #>> '{tcp,response_sha256}','')<>'' THEN 8 ELSE 0 END) +
									(CASE WHEN feature.features #>> '{tcp,response_hash_is_complete}'='true'
										AND COALESCE(feature.features #>> '{tcp,response_shape_sha256}','')<>'' THEN 5 ELSE 0 END) +
									(CASE WHEN COALESCE(feature.features #>> '{tcp,tls_certificate_sha256}','')<>'' THEN 6 ELSE 0 END) +
									(CASE WHEN COALESCE(feature.features #>> '{asset,favicon_mmh3}','')<>'' THEN 6 ELSE 0 END) +
									(CASE WHEN COALESCE(feature.features #>> '{http,response_text_shape_sha256}','')<>'' THEN 1 ELSE 0 END) +
									(CASE WHEN COALESCE(feature.features #> '{http,response_header_names}','[]'::jsonb)<>'[]'::jsonb THEN 1 ELSE 0 END) +
									(CASE WHEN COALESCE(feature.features #> '{http,response_header_value_shapes_sha256}','[]'::jsonb)<>'[]'::jsonb THEN 1 ELSE 0 END) +
									(CASE WHEN COALESCE(feature.features #> '{http,set_cookie_shape_sha256}','[]'::jsonb)<>'[]'::jsonb THEN 1 ELSE 0 END)
								AS feature_score
								FROM task_target_honeypot_feature_snapshots feature
								JOIN task_target_honeypots risk ON risk.id=feature.risk_id AND risk.task_id=feature.task_id
								WHERE feature.task_id=reviewed.task_id AND risk.asset_id=reviewed.asset_id
								  AND risk.target_port=reviewed.target_port AND risk.target_scheme=reviewed.target_scheme
								ORDER BY feature.id DESC
								LIMIT 64
							) candidate
						) ranked
						ORDER BY ranked.context_rank, ranked.feature_score DESC, ranked.id DESC
						LIMIT 8
					) snapshot
				), '[]'::jsonb) AS feature_snapshots
		FROM reviewed_diverse reviewed
		ORDER BY reviewed.label_rank, reviewed.created_at DESC, reviewed.id DESC
		LIMIT $2`, excludeTaskID, limit, maxTaskTargetHoneypotReviewedCasesPerTask, normalizedHostKeys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cases := make([]TaskTargetHoneypotReviewedCase, 0, limit)
	for rows.Next() {
		var item TaskTargetHoneypotReviewedCase
		if err := rows.Scan(&item.SourceTaskID, &item.RiskID, &item.State, &item.AssessmentInput, &item.CreatedAt, &item.FeatureSnapshots); err != nil {
			return nil, err
		}
		cases = append(cases, item)
	}
	return cases, rows.Err()
}

// SetTaskTargetHoneypotLLMAssessmentFeedback mirrors a final operator action
// into the latest usable suggestion; it does not alter the fixed-rule verdict.
func (d *DB) SetTaskTargetHoneypotLLMAssessmentFeedback(taskID, riskID int64, state string) error {
	if taskID <= 0 || riskID <= 0 || (state != TaskTargetHoneypotLLMAssessmentAccepted && state != TaskTargetHoneypotLLMAssessmentRejected) {
		return fmt.Errorf("%w: invalid LLM assessment feedback", ErrTaskTargetHoneypotInvalid)
	}
	_, err := d.Exec(`UPDATE task_target_honeypot_llm_assessments
		SET state=$3
		WHERE id=(
			SELECT id FROM task_target_honeypot_llm_assessments
			WHERE task_id=$1 AND risk_id=$2 AND state IN ('shadow','displayed')
			ORDER BY created_at DESC, id DESC LIMIT 1
		)`, taskID, riskID, state)
	return err
}
