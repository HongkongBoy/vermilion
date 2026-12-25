package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// HTTP and HTTPS are not independent behavior classes, so corroboration relies
// on distinct service ports and signal categories instead of protocol count.
const (
	TaskTargetHoneypotStatusSuspected             = "suspected"
	TaskTargetHoneypotStatusAvoided               = "avoided"
	TaskTargetHoneypotStatusIsolated              = "isolated"
	TaskTargetHoneypotStatusResolved              = "resolved"
	TaskTargetHoneypotProbeErrorRunnerError       = "runner_error"
	TaskTargetHoneypotProbeErrorRunnerUnavailable = "runner_unavailable"
	TaskTargetHoneypotProbeErrorRunnerTransport   = "runner_transport"
	TaskTargetHoneypotProbeErrorRunnerRejected    = "runner_rejected"
	TaskTargetHoneypotProbeErrorTimeout           = "probe_timeout"
	TaskTargetHoneypotProbeErrorCancelled         = "probe_cancelled"
	TaskTargetHoneypotProbeErrorResponse          = "probe_response_error"
	TaskTargetHoneypotProbeErrorCoveragePersist   = "coverage_persist_failed"
	TaskTargetHoneypotProbeErrorInterrupted       = "probe_interrupted"
	MaxTaskTargetHoneypotProbeAttempts            = 3
	maxTaskTargetHoneypotPageSize                 = 100
	maxTaskTargetHoneypotAssetFilter              = 200

	// IntentBlockedTargetHoneypot is retained for persisted legacy cancellation causes.
	IntentBlockedTargetHoneypot = "target_honeypot_avoided"
)

func validTaskTargetHoneypotProbeErrorClass(value string) bool {
	switch value {
	case TaskTargetHoneypotProbeErrorRunnerError,
		TaskTargetHoneypotProbeErrorRunnerUnavailable,
		TaskTargetHoneypotProbeErrorRunnerTransport,
		TaskTargetHoneypotProbeErrorRunnerRejected,
		TaskTargetHoneypotProbeErrorTimeout,
		TaskTargetHoneypotProbeErrorCancelled,
		TaskTargetHoneypotProbeErrorResponse,
		TaskTargetHoneypotProbeErrorCoveragePersist,
		TaskTargetHoneypotProbeErrorInterrupted:
		return true
	default:
		return false
	}
}

var (
	ErrTaskTargetHoneypotInvalid  = errors.New("invalid task target honeypot")
	ErrTaskTargetHoneypotNotFound = errors.New("task target honeypot not found")
)

// TaskTargetHoneypot is a task-private assessment for one service endpoint. It deliberately
// stores only fixed classifications; target responses and command output belong in
// the existing evidence flow and must not become an execution-control side channel.
type TaskTargetHoneypot struct {
	ID                  int64      `json:"id"`
	TaskID              int64      `json:"task_id"`
	AssetID             int64      `json:"asset_id"`
	Port                *int       `json:"port,omitempty"`
	Scheme              string     `json:"scheme"`
	ApplicationProtocol string     `json:"application_protocol,omitempty"`
	IntentID            *int64     `json:"intent_id,omitempty"`
	Source              string     `json:"source"`
	Signal              string     `json:"signal"`
	Confidence          string     `json:"confidence"`
	Status              string     `json:"status"`
	Verified            bool       `json:"verified"`
	VerificationBasis   string     `json:"verification_basis,omitempty"`
	BlockRuleID         *int64     `json:"block_rule_id,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
	VerifiedAt          *time.Time `json:"verified_at,omitempty"`
	AvoidedAt           *time.Time `json:"avoided_at,omitempty"`
	IsolatedAt          *time.Time `json:"isolated_at,omitempty"`
	ResolvedAt          *time.Time `json:"resolved_at,omitempty"`
	ProbeStatus         string     `json:"probe_status"`
	ProbeAttempts       int        `json:"probe_attempts"`
	ProbeStartedAt      *time.Time `json:"probe_started_at,omitempty"`
	ProbeCompletedAt    *time.Time `json:"probe_completed_at,omitempty"`
	ProbeErrorClass     string     `json:"probe_error_class,omitempty"`
}

// TaskTargetHoneypotInput accepts fixed labels and an exact service endpoint. The
// caller must not pass raw target content because this record appears in task details.
type TaskTargetHoneypotInput struct {
	TaskID              int64
	AssetID             int64
	Port                int
	Scheme              string
	ApplicationProtocol string
	IntentID            int64
	Source              string
	Signal              string
	Confidence          string
}

// TaskTargetHoneypotIsolation describes a service-local avoidance or isolation.
type TaskTargetHoneypotIsolation struct {
	Risk             *TaskTargetHoneypot
	BlockedIntentIDs []int64
	RunningIntentIDs []int64
	AvoidanceApplied bool
}

// TaskTargetHoneypotSignalDecision keeps endpoint and asset-cluster evidence
// separate so each automatic stop-loss can be audited with its actual basis.
type TaskTargetHoneypotSignalDecision struct {
	EndpointCorroborated     bool
	AssetClusterCorroborated bool
	Changed                  bool
	Risk                     *TaskTargetHoneypot
}

const (
	minTargetHoneypotClusterEndpoints = 3
	minTargetHoneypotClusterPorts     = 3
	minTargetHoneypotClusterSignals   = 2
	minTargetHoneypotHighTrapPorts    = 2
)

func validTargetHoneypotSource(value string) bool {
	return value == "operator" || value == "detector" || value == "worker" || value == "planner" || value == "aggregator"
}

func validTargetHoneypotSignal(value string) bool {
	switch value {
	case "operator_review", "deception_fingerprint", "interaction_trap", "malicious_file_delivery", "inconsistent_service", "corroborated_behavior", "service_observation":
		return true
	default:
		return false
	}
}

func validTargetHoneypotConfidence(value string) bool {
	return value == "low" || value == "medium" || value == "high"
}

// targetHoneypotApplicationProtocol accepts only service names that identify an
// application protocol. Port numbers and generic product labels are deliberately
// excluded: they are not sufficient evidence to display a protocol URL.
func targetHoneypotApplicationProtocol(serviceType, serviceName string) string {
	if strings.EqualFold(strings.TrimSpace(serviceType), "http") {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(serviceName)) {
	case "redis":
		return "redis"
	case "mysql":
		return "mysql"
	case "postgres", "postgresql":
		return "postgresql"
	case "mongodb", "mongo":
		return "mongodb"
	case "mssql", "sqlserver":
		return "mssql"
	case "ssh", "smtp", "ftp", "telnet", "dns", "ldap", "amqp", "memcached", "kafka", "mqtt":
		return strings.ToLower(strings.TrimSpace(serviceName))
	default:
		return ""
	}
}

func TargetHoneypotApplicationProtocol(serviceType, serviceName string) string {
	return targetHoneypotApplicationProtocol(serviceType, serviceName)
}

func normalizeTaskTargetHoneypotInput(input TaskTargetHoneypotInput) (TaskTargetHoneypotInput, error) {
	input.Source = strings.TrimSpace(input.Source)
	input.Signal = strings.TrimSpace(input.Signal)
	input.Confidence = strings.TrimSpace(input.Confidence)
	input.Scheme = strings.ToLower(strings.TrimSpace(input.Scheme))
	input.ApplicationProtocol = strings.ToLower(strings.TrimSpace(input.ApplicationProtocol))
	if input.TaskID <= 0 || input.AssetID <= 0 || input.IntentID < 0 || (input.Source == "planner" && input.IntentID <= 0) {
		return TaskTargetHoneypotInput{}, fmt.Errorf("%w: task, asset and intent ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	if !validTargetHoneypotSource(input.Source) || !validTargetHoneypotSignal(input.Signal) || !validTargetHoneypotConfidence(input.Confidence) {
		return TaskTargetHoneypotInput{}, fmt.Errorf("%w: unsupported source, signal or confidence", ErrTaskTargetHoneypotInvalid)
	}
	if input.ApplicationProtocol != "" && targetHoneypotApplicationProtocol("", input.ApplicationProtocol) != input.ApplicationProtocol {
		return TaskTargetHoneypotInput{}, fmt.Errorf("%w: unsupported application protocol", ErrTaskTargetHoneypotInvalid)
	}
	if input.Port < 1 || input.Port > 65535 {
		return TaskTargetHoneypotInput{}, fmt.Errorf("%w: service port must be between 1 and 65535", ErrTaskTargetHoneypotInvalid)
	}
	switch input.Scheme {
	case "http", "https", "tcp":
	default:
		return TaskTargetHoneypotInput{}, fmt.Errorf("%w: scheme must be http, https or tcp", ErrTaskTargetHoneypotInvalid)
	}
	return input, nil
}

func scanTaskTargetHoneypot(row interface{ Scan(...any) error }) (*TaskTargetHoneypot, error) {
	var risk TaskTargetHoneypot
	var intentID, blockRuleID, port sql.NullInt64
	var verifiedAt, avoidedAt, isolatedAt, resolvedAt, probeStartedAt, probeCompletedAt sql.NullTime
	if err := row.Scan(
		&risk.ID, &risk.TaskID, &risk.AssetID, &intentID, &risk.Source, &risk.Signal,
		&risk.Confidence, &risk.Status, &blockRuleID, &risk.CreatedAt, &risk.UpdatedAt,
		&verifiedAt, &risk.VerificationBasis, &avoidedAt, &isolatedAt, &resolvedAt,
		&port, &risk.Scheme, &risk.ApplicationProtocol, &risk.ProbeStatus, &risk.ProbeAttempts,
		&probeStartedAt, &probeCompletedAt, &risk.ProbeErrorClass,
	); err != nil {
		return nil, err
	}
	if intentID.Valid {
		risk.IntentID = &intentID.Int64
	}
	if port.Valid && port.Int64 > 0 {
		value := int(port.Int64)
		risk.Port = &value
	}
	if blockRuleID.Valid {
		risk.BlockRuleID = &blockRuleID.Int64
	}
	if avoidedAt.Valid {
		risk.AvoidedAt = &avoidedAt.Time
	}
	if isolatedAt.Valid {
		risk.IsolatedAt = &isolatedAt.Time
	}
	if resolvedAt.Valid {
		risk.ResolvedAt = &resolvedAt.Time
	}
	if probeStartedAt.Valid {
		risk.ProbeStartedAt = &probeStartedAt.Time
	}
	if probeCompletedAt.Valid {
		risk.ProbeCompletedAt = &probeCompletedAt.Time
	}
	if verifiedAt.Valid {
		risk.Verified = true
		risk.VerifiedAt = &verifiedAt.Time
	} else if risk.Status == TaskTargetHoneypotStatusAvoided || risk.Status == TaskTargetHoneypotStatusIsolated {
		// Rows created before verification metadata was introduced already have a
		// containment decision and must not appear less certain after upgrade.
		risk.Verified = true
		if risk.VerificationBasis == "" {
			risk.VerificationBasis = "legacy_containment"
		}
	}
	return &risk, nil
}

const taskTargetHoneypotCols = `id, task_id, asset_id, intent_id, source, signal, confidence, status, block_rule_id, created_at, updated_at, verified_at, verification_basis, avoided_at, isolated_at, resolved_at, target_port, target_scheme, application_protocol, probe_status, probe_attempts, probe_started_at, probe_completed_at, probe_error_class`

const taskTargetHoneypotRiskCols = `risk.id, risk.task_id, risk.asset_id, risk.intent_id, risk.source, risk.signal, risk.confidence, risk.status, risk.block_rule_id, risk.created_at, risk.updated_at, risk.verified_at, risk.verification_basis, risk.avoided_at, risk.isolated_at, risk.resolved_at, risk.target_port, risk.target_scheme, risk.application_protocol, risk.probe_status, risk.probe_attempts, risk.probe_started_at, risk.probe_completed_at, risk.probe_error_class`

const taskTargetHoneypotInsertReturningCols = `task_target_honeypots.id, task_target_honeypots.task_id, task_target_honeypots.asset_id, task_target_honeypots.intent_id, task_target_honeypots.source, task_target_honeypots.signal, task_target_honeypots.confidence, task_target_honeypots.status, task_target_honeypots.block_rule_id, task_target_honeypots.created_at, task_target_honeypots.updated_at, task_target_honeypots.verified_at, task_target_honeypots.verification_basis, task_target_honeypots.avoided_at, task_target_honeypots.isolated_at, task_target_honeypots.resolved_at, task_target_honeypots.target_port, task_target_honeypots.target_scheme, task_target_honeypots.application_protocol, task_target_honeypots.probe_status, task_target_honeypots.probe_attempts, task_target_honeypots.probe_started_at, task_target_honeypots.probe_completed_at, task_target_honeypots.probe_error_class`

func (d *DB) TaskTargetHoneypotByID(taskID, riskID int64) (*TaskTargetHoneypot, error) {
	if taskID <= 0 || riskID <= 0 {
		return nil, fmt.Errorf("%w: task and risk ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	risk, err := scanTaskTargetHoneypot(d.QueryRow(`
		SELECT `+taskTargetHoneypotRiskCols+`
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE risk.task_id=$1 AND risk.id=$2`, taskID, riskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: risk does not exist", ErrTaskTargetHoneypotNotFound)
	}
	return risk, err
}

// ListTaskTargetHoneypots returns task-local risk assessments. Shared assets are
// intentionally not queried outside the task because an assessment is contextual.
func (d *DB) ListTaskTargetHoneypots(taskID int64) ([]*TaskTargetHoneypot, error) {
	return d.listTaskTargetHoneypots(taskID, false)
}

// ListTaskTargetHoneypotsForReport includes resolved candidates so endpoint
// coverage and operator dispositions remain visible in task reports.
func (d *DB) ListTaskTargetHoneypotsForReport(taskID int64) ([]*TaskTargetHoneypot, error) {
	return d.listTaskTargetHoneypots(taskID, true)
}

func (d *DB) listTaskTargetHoneypots(taskID int64, includeResolved bool) ([]*TaskTargetHoneypot, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("%w: task id must be positive", ErrTaskTargetHoneypotInvalid)
	}
	portPolicy, err := d.TaskPortPolicy(taskID)
	if err != nil {
		return nil, err
	}
	where, args := appendTaskPortPolicySQL(portPolicy, "target_port", "task_id=$1", []any{taskID})
	query := `SELECT ` + taskTargetHoneypotCols + `
			FROM task_target_honeypots
			WHERE ` + where
	if !includeResolved {
		query += ` AND status <> 'resolved'`
	}
	query += ` ORDER BY updated_at DESC, id DESC`
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*TaskTargetHoneypot, 0)
	for rows.Next() {
		risk, err := scanTaskTargetHoneypot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, risk)
	}
	return out, rows.Err()
}

// ListTaskTargetHoneypotsPage returns one task-local risk page. assetIDs, when
// present, narrows the page to assets already visible in a task-scoped view.
func (d *DB) ListTaskTargetHoneypotsPage(taskID int64, assetIDs []int64, offset, limit int) ([]*TaskTargetHoneypot, int64, error) {
	return d.ListTaskTargetHoneypotsSearchPage(taskID, assetIDs, offset, limit, "")
}

// ListTaskTargetHoneypotsSearchPage filters before pagination so search totals
// describe the full task collection rather than the loaded page.
func (d *DB) ListTaskTargetHoneypotsSearchPage(taskID int64, assetIDs []int64, offset, limit int, search string) ([]*TaskTargetHoneypot, int64, error) {
	risks, total, _, err := d.ListTaskTargetHoneypotsViewPage(taskID, assetIDs, offset, limit, "", search)
	return risks, total, err
}

// ListTaskTargetHoneypotsViewPage filters task-local assessments by review view
// before counting and pagination so active and handled records have independent pages.
func (d *DB) ListTaskTargetHoneypotsViewPage(taskID int64, assetIDs []int64, offset, limit int, view, search string) ([]*TaskTargetHoneypot, int64, int64, error) {
	return d.ListTaskTargetHoneypotsFilteredPage(taskID, assetIDs, offset, limit, view, search, nil)
}

// ListTaskTargetHoneypotsFilteredPage applies audit matches before pagination.
// A nil slice leaves the audit filter off; an empty slice matches no records.
func (d *DB) ListTaskTargetHoneypotsFilteredPage(taskID int64, assetIDs []int64, offset, limit int, view, search string, matchingIDs []int64) ([]*TaskTargetHoneypot, int64, int64, error) {
	if taskID <= 0 {
		return nil, 0, 0, fmt.Errorf("%w: task id must be positive", ErrTaskTargetHoneypotInvalid)
	}
	if offset < 0 {
		return nil, 0, 0, fmt.Errorf("%w: offset must not be negative", ErrTaskTargetHoneypotInvalid)
	}
	if limit <= 0 || limit > maxTaskTargetHoneypotPageSize {
		limit = maxTaskTargetHoneypotPageSize
	}
	if len(assetIDs) > maxTaskTargetHoneypotAssetFilter {
		return nil, 0, 0, fmt.Errorf("%w: too many asset ids", ErrTaskTargetHoneypotInvalid)
	}
	for _, assetID := range assetIDs {
		if assetID <= 0 {
			return nil, 0, 0, fmt.Errorf("%w: asset id must be positive", ErrTaskTargetHoneypotInvalid)
		}
	}
	where, args := "task_target_honeypots.task_id=$1", []any{taskID}
	var filters []string
	switch view {
	case "":
	case "active":
		filters = append(filters, "task_target_honeypots.status NOT IN ('resolved','isolated')")
	case "handled":
		filters = append(filters, "task_target_honeypots.status IN ('resolved','isolated')")
	default:
		return nil, 0, 0, fmt.Errorf("%w: unsupported view", ErrTaskTargetHoneypotInvalid)
	}
	if len(assetIDs) > 0 {
		where += " AND task_target_honeypots.asset_id = ANY($2)"
		args = append(args, assetIDs)
	}
	portPolicy, err := d.TaskPortPolicy(taskID)
	if err != nil {
		return nil, 0, 0, err
	}
	where, args = appendTaskPortPolicySQL(portPolicy, "task_target_honeypots.target_port", where, args)
	search = strings.TrimSpace(search)
	if search != "" {
		args = append(args, search)
		searchArg := fmt.Sprintf("$%d", len(args))
		where += fmt.Sprintf(` AND (
			strpos(lower(task_target_honeypots.source), lower(%[1]s)) > 0 OR
			strpos(lower(CASE task_target_honeypots.source
				WHEN 'operator' THEN '操作员登记'
				WHEN 'detector' THEN '行为检测器'
				WHEN 'worker' THEN 'worker 线索'
				WHEN 'planner' THEN '规划器线索'
				WHEN 'aggregator' THEN '行为证据聚合'
				ELSE ''
			END), lower(%[1]s)) > 0 OR
			strpos(lower(task_target_honeypots.signal), lower(%[1]s)) > 0 OR
			strpos(lower(CASE task_target_honeypots.signal
				WHEN 'operator_review' THEN '操作员复核'
				WHEN 'deception_fingerprint' THEN '诱饵指纹'
				WHEN 'interaction_trap' THEN '交互陷阱'
				WHEN 'malicious_file_delivery' THEN '恶意文件投递'
				WHEN 'inconsistent_service' THEN '服务行为不一致'
				WHEN 'corroborated_behavior' THEN '独立行为证据已收敛'
				ELSE ''
			END), lower(%[1]s)) > 0 OR
			strpos(lower(task_target_honeypots.confidence), lower(%[1]s)) > 0 OR
			strpos(lower(CASE task_target_honeypots.confidence
				WHEN 'low' THEN '低'
				WHEN 'medium' THEN '中'
				WHEN 'high' THEN '高'
				ELSE ''
			END), lower(%[1]s)) > 0 OR
			strpos(lower(task_target_honeypots.status), lower(%[1]s)) > 0 OR
			strpos(lower(CASE
				WHEN task_target_honeypots.status='suspected' THEN '可疑'
				WHEN task_target_honeypots.status='avoided' AND task_target_honeypots.source<>'operator' THEN '自动规避'
				WHEN task_target_honeypots.status='avoided' THEN '已规避'
				WHEN task_target_honeypots.status='isolated' THEN '已隔离'
				WHEN task_target_honeypots.status='resolved' THEN '已解除'
				ELSE ''
			END), lower(%[1]s)) > 0 OR
			strpos(lower(task_target_honeypots.target_scheme), lower(%[1]s)) > 0 OR
			strpos(lower(task_target_honeypots.application_protocol), lower(%[1]s)) > 0 OR
			strpos(lower(task_target_honeypots.verification_basis), lower(%[1]s)) > 0 OR
			strpos(lower(CASE task_target_honeypots.verification_basis
				WHEN 'direct_interaction' THEN '直接交互证据'
				WHEN 'independent_evidence' THEN '独立证据交叉验证'
				WHEN 'asset_behavior_cluster' THEN '跨服务行为聚集'
				WHEN 'operator_review' THEN '操作员确认'
				WHEN 'automatic_verified' THEN '自动验证'
				WHEN 'legacy_containment' THEN '历史处置记录'
				ELSE ''
			END), lower(%[1]s)) > 0 OR
			strpos(task_target_honeypots.asset_id::text, %[1]s) > 0 OR
			strpos(COALESCE(task_target_honeypots.target_port::text, ''), %[1]s) > 0 OR
			strpos(COALESCE(task_target_honeypots.intent_id::text, ''), %[1]s) > 0 OR
			EXISTS (
				SELECT 1 FROM assets asset
				WHERE asset.id=task_target_honeypots.asset_id AND $1=ANY(asset.task_ids)
				  AND (
					strpos(lower(COALESCE(asset.url,'')), lower(%[1]s)) > 0 OR
					strpos(lower(COALESCE(asset.domain,'')), lower(%[1]s)) > 0 OR
					strpos(lower(COALESCE(asset.ip,'')), lower(%[1]s)) > 0 OR
					strpos(lower(COALESCE(asset.root_domain,'')), lower(%[1]s)) > 0 OR
					strpos(lower(COALESCE(asset.app_name,'')), lower(%[1]s)) > 0 OR
					strpos(lower(COALESCE(asset.bundle_id,'')), lower(%[1]s)) > 0 OR
					strpos(lower(COALESCE(asset.service_name,'')), lower(%[1]s)) > 0
				  )
			)
		)`, searchArg)
	}
	if matchingIDs != nil {
		args = append(args, matchingIDs)
		filters = append(filters, fmt.Sprintf("task_target_honeypots.id = ANY($%d)", len(args)))
	}
	countExpr, pageWhere := "COUNT(*)", where
	if len(filters) > 0 {
		condition := strings.Join(filters, " AND ")
		countExpr += " FILTER (WHERE " + condition + ")"
		pageWhere += " AND " + condition
	}
	countQuery := "SELECT " + countExpr + ", COUNT(*) FROM task_target_honeypots WHERE " + where
	var total, allTotal int64
	if err := d.QueryRow(countQuery, args...).Scan(&total, &allTotal); err != nil {
		return nil, 0, 0, err
	}
	args = append(args, limit, offset)
	limitArg, offsetArg := len(args)-1, len(args)
	rows, err := d.Query("SELECT "+taskTargetHoneypotCols+" FROM task_target_honeypots WHERE "+pageWhere+
		fmt.Sprintf(" ORDER BY updated_at DESC, id DESC LIMIT $%d OFFSET $%d", limitArg, offsetArg), args...)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	out := make([]*TaskTargetHoneypot, 0)
	for rows.Next() {
		risk, err := scanTaskTargetHoneypot(rows)
		if err != nil {
			return nil, 0, 0, err
		}
		out = append(out, risk)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, 0, err
	}
	return out, total, allTotal, nil
}

type taskTargetHoneypotQueryer interface {
	QueryRow(string, ...any) *sql.Row
}

type taskTargetHoneypotIntentQueryer interface {
	taskTargetHoneypotQueryer
	Query(string, ...any) (*sql.Rows, error)
}

func taskTargetHoneypotApplicationProtocol(queryer taskTargetHoneypotQueryer, taskID, assetID int64) (string, error) {
	var serviceType, serviceName string
	err := queryer.QueryRow(`
		SELECT COALESCE(asset.service_type,''), COALESCE(asset.service_name,'')
		FROM tasks task
		JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID, assetID).
		Scan(&serviceType, &serviceName)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("%w: task or task asset does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return "", err
	}
	return targetHoneypotApplicationProtocol(serviceType, serviceName), nil
}

// RecordTaskTargetHoneypot records or refreshes a reviewable signal. It proves the
// asset belongs to the task in the INSERT itself, avoiding accidental global labels.
// A completed avoidance or isolation retains its original trigger classification,
// so lower-confidence follow-up signals cannot downgrade an applied stop-loss.
// Reviewable endpoint records may be replaced by the latest signal that triggers
// an immediate stop-loss, preserving the reason visible to the operator.
// Callers applying an immediate endpoint rule should use RecordAndAvoidTaskTargetHoneypot instead.
func (d *DB) RecordTaskTargetHoneypot(input TaskTargetHoneypotInput) (*TaskTargetHoneypot, error) {
	input, err := normalizeTaskTargetHoneypotInput(input)
	if err != nil {
		return nil, err
	}
	return recordTaskTargetHoneypot(d, input)
}

// RecordTaskTargetHoneypotWithCorroboration serializes evaluation of one exact
// endpoint so concurrent reports cannot miss a medium behavioral observation
// corroborated by a distinct detector observation.
func (d *DB) RecordTaskTargetHoneypotWithCorroboration(input TaskTargetHoneypotInput) (bool, error) {
	decision, err := d.RecordTaskTargetHoneypotWithDecision(input)
	return decision.EndpointCorroborated, err
}

// RecordTaskTargetHoneypotWithDecision reports both endpoint and same-host
// corroboration while serializing updates for the same task-scoped host.
func (d *DB) RecordTaskTargetHoneypotWithDecision(input TaskTargetHoneypotInput) (TaskTargetHoneypotSignalDecision, error) {
	input, err := normalizeTaskTargetHoneypotInput(input)
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	hostKey, err := taskTargetHoneypotAssetHostKey(tx, input.TaskID, input.AssetID)
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	if err := lockTaskTargetHoneypotHost(tx, input.TaskID, hostKey); err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	scope := fmt.Sprintf("task-target-honeypot:%d:%d:%d:%s", input.TaskID, input.AssetID, input.Port, input.Scheme)
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1))`, scope); err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	previous, err := scanTaskTargetHoneypot(tx.QueryRow(`
		SELECT `+taskTargetHoneypotCols+`
		FROM task_target_honeypots
		WHERE task_id=$1 AND asset_id=$2 AND target_port=$3 AND target_scheme=$4
		FOR UPDATE`, input.TaskID, input.AssetID, input.Port, input.Scheme))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		previous = nil
	}
	decision := TaskTargetHoneypotSignalDecision{
		EndpointCorroborated: CorroboratesTaskTargetHoneypotSignal(previous, input),
	}
	risk, err := recordTaskTargetHoneypot(tx, input)
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	decision.Risk = risk
	decision.Changed = taskTargetHoneypotSignalChanged(previous, risk)
	decision.AssetClusterCorroborated, err = taskTargetHoneypotAssetClusterCorroborated(tx, input.TaskID, hostKey)
	if err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskTargetHoneypotSignalDecision{}, err
	}
	return decision, nil
}

func taskTargetHoneypotSignalChanged(previous, current *TaskTargetHoneypot) bool {
	if previous == nil || current == nil {
		return previous != current
	}
	return previous.Status != current.Status || !sameTaskTargetHoneypotIntent(previous.IntentID, current.IntentID) ||
		previous.Source != current.Source || previous.Signal != current.Signal || previous.Confidence != current.Confidence ||
		previous.ApplicationProtocol != current.ApplicationProtocol
}

func sameTaskTargetHoneypotIntent(left, right *int64) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func lockTaskTargetHoneypotHost(tx *sql.Tx, taskID int64, hostKey string) error {
	scope := fmt.Sprintf("task-target-honeypot-host:%d:%s", taskID, hostKey)
	_, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1))`, scope)
	return err
}

func taskTargetHoneypotAssetHostKey(queryer interface {
	QueryRow(string, ...any) *sql.Row
}, taskID, assetID int64) (string, error) {
	var assetURL, domain, ip string
	err := queryer.QueryRow(`
		SELECT COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
		FROM tasks task
		JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID, assetID).
		Scan(&assetURL, &domain, &ip)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("%w: task or task asset does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return "", err
	}
	if hostKey := targetHoneypotAssetHostKey(assetURL, domain, ip); hostKey != "" {
		return hostKey, nil
	}
	return fmt.Sprintf("asset:%d", assetID), nil
}

func validateTaskTargetHoneypotIntentAsset(queryer taskTargetHoneypotIntentQueryer, input TaskTargetHoneypotInput) error {
	if input.IntentID <= 0 {
		return nil
	}
	hostKey, err := taskTargetHoneypotAssetHostKey(queryer, input.TaskID, input.AssetID)
	if err != nil {
		return err
	}
	anchored, err := taskTargetHoneypotIntentAnchorsHost(queryer, input.TaskID, input.IntentID, hostKey)
	if err != nil {
		return err
	}
	if !anchored {
		return fmt.Errorf("%w: intent is not anchored to this task asset host", ErrTaskTargetHoneypotNotFound)
	}
	return nil
}

func taskTargetHoneypotIntentAnchoredHosts(queryer interface {
	Query(string, ...any) (*sql.Rows, error)
}, taskID, intentID int64) (map[string]struct{}, error) {
	rows, err := queryer.Query(`
		SELECT asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
		FROM tasks task
		JOIN exploration_nodes intent ON intent.exploration_id=task.exploration_id
		JOIN exploration_anchors anchor ON anchor.node_id=intent.id
		JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND intent.id=$2 AND intent.kind='intent'`, taskID, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := make(map[string]struct{})
	for rows.Next() {
		var assetID int64
		var assetURL, domain, ip string
		if err := rows.Scan(&assetID, &assetURL, &domain, &ip); err != nil {
			return nil, err
		}
		hosts[taskTargetHoneypotHostKeyFromFields(assetID, assetURL, domain, ip)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return hosts, nil
}

func taskTargetHoneypotIntentAnchorsHost(queryer interface {
	Query(string, ...any) (*sql.Rows, error)
}, taskID, intentID int64, hostKey string) (bool, error) {
	hosts, err := taskTargetHoneypotIntentAnchoredHosts(queryer, taskID, intentID)
	if err != nil {
		return false, err
	}
	_, anchored := hosts[hostKey]
	return anchored, nil
}

func taskTargetHoneypotHostKeyFromFields(assetID int64, assetURL, domain, ip string) string {
	if hostKey := targetHoneypotAssetHostKey(assetURL, domain, ip); hostKey != "" {
		return hostKey
	}
	return fmt.Sprintf("asset:%d", assetID)
}

func targetHoneypotAssetHostKey(assetURL, domain, ip string) string {
	if parsed, err := url.Parse(strings.TrimSpace(assetURL)); err == nil && parsed.Hostname() != "" {
		if host := normalizeHoneypotTargetHost(parsed.Hostname()); host != "" {
			return host
		}
	}
	if host := normalizeHoneypotTargetHost(domain); host != "" {
		return host
	}
	return normalizeHoneypotTargetHost(ip)
}

func taskTargetHoneypotAssetClusterCorroborated(queryer interface {
	Query(string, ...any) (*sql.Rows, error)
}, taskID int64, hostKey string) (bool, error) {
	rows, err := queryer.Query(`
		SELECT risk.asset_id, risk.signal, risk.confidence, risk.target_port, risk.target_scheme,
		       COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE risk.task_id=$1 AND risk.source='detector' AND risk.target_port IS NOT NULL
		  AND (
			(risk.confidence='medium' AND risk.status IN ('suspected','avoided')) OR
			(risk.confidence='high' AND risk.signal IN ('interaction_trap','malicious_file_delivery') AND risk.status IN ('suspected','avoided','isolated'))
		  )`, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	endpoints := make(map[string]struct{})
	ports := make(map[int]struct{})
	signals := make(map[string]struct{})
	highInteractionTrapPorts := make(map[int]struct{})
	for rows.Next() {
		var assetID int64
		var signal, confidence, scheme, assetURL, domain, ip string
		var port int
		if err := rows.Scan(&assetID, &signal, &confidence, &port, &scheme, &assetURL, &domain, &ip); err != nil {
			return false, err
		}
		rowHostKey := targetHoneypotAssetHostKey(assetURL, domain, ip)
		if rowHostKey == "" {
			rowHostKey = fmt.Sprintf("asset:%d", assetID)
		}
		if rowHostKey != hostKey {
			continue
		}
		if confidence == "high" && (signal == "interaction_trap" || signal == "malicious_file_delivery") {
			highInteractionTrapPorts[port] = struct{}{}
			continue
		}
		endpoints[fmt.Sprintf("%d:%s", port, scheme)] = struct{}{}
		ports[port] = struct{}{}
		signals[signal] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	mediumClusterCorroborated := len(endpoints) >= minTargetHoneypotClusterEndpoints &&
		len(ports) >= minTargetHoneypotClusterPorts &&
		len(signals) >= minTargetHoneypotClusterSignals
	return mediumClusterCorroborated || len(highInteractionTrapPorts) >= minTargetHoneypotHighTrapPorts, nil
}

// CorroboratesTaskTargetHoneypotSignal requires independent detector and Worker
// observations from separate intents. A single static response cannot contain an
// endpoint; the combined evidence must reach the medium threshold.
func CorroboratesTaskTargetHoneypotSignal(previous *TaskTargetHoneypot, current TaskTargetHoneypotInput) bool {
	if previous == nil || previous.Port == nil || previous.Status != TaskTargetHoneypotStatusSuspected ||
		previous.Source == current.Source || previous.Signal == current.Signal ||
		previous.Signal == "service_observation" || current.Signal == "service_observation" {
		return false
	}
	if !((previous.Source == "detector" && current.Source == "worker") ||
		(previous.Source == "worker" && current.Source == "detector")) {
		return false
	}
	if previous.IntentID == nil || *previous.IntentID <= 0 || current.IntentID <= 0 || *previous.IntentID == current.IntentID {
		return false
	}
	if previous.AssetID != current.AssetID || *previous.Port != current.Port || previous.Scheme != current.Scheme {
		return false
	}
	return targetHoneypotEvidenceWeight(previous.Confidence)+targetHoneypotEvidenceWeight(current.Confidence) >= 3
}

func targetHoneypotEvidenceWeight(confidence string) int {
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

func recordTaskTargetHoneypot(queryer taskTargetHoneypotIntentQueryer, input TaskTargetHoneypotInput) (*TaskTargetHoneypot, error) {
	allowed, err := taskTargetPortAllowed(queryer, input.TaskID, input.Port)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("%w: service port is outside the task authorization scope", ErrTaskTargetHoneypotInvalid)
	}
	if err := validateTaskTargetHoneypotIntentAsset(queryer, input); err != nil {
		return nil, err
	}
	applicationProtocol := input.ApplicationProtocol
	if applicationProtocol == "" {
		applicationProtocol, err = taskTargetHoneypotApplicationProtocol(queryer, input.TaskID, input.AssetID)
		if err != nil {
			return nil, err
		}
	}
	risk, err := scanTaskTargetHoneypot(queryer.QueryRow(`
		INSERT INTO task_target_honeypots(task_id, asset_id, intent_id, source, signal, confidence, target_port, target_scheme, application_protocol)
		SELECT task.id, asset.id, NULLIF($3, 0), $4, $5, $6, $7, $8, $9
	FROM tasks task
	JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND task.deleted_at IS NULL
	  AND ($3=0 OR EXISTS (
		SELECT 1
		FROM exploration_nodes intent
		WHERE intent.id=$3 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		  ))
		  AND ($4 <> 'planner' OR EXISTS (
			SELECT 1 FROM exploration_nodes observed_intent
			WHERE observed_intent.id=$3 AND observed_intent.exploration_id=task.exploration_id
			  AND observed_intent.kind='intent' AND observed_intent.state IN ('done','blocked','exhausted','stopped')
		  ))
		ON CONFLICT (task_id, asset_id, target_port, target_scheme) DO UPDATE
	SET intent_id=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                       THEN task_target_honeypots.intent_id
	                       ELSE COALESCE(EXCLUDED.intent_id, task_target_honeypots.intent_id) END,
	    source=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                  THEN task_target_honeypots.source ELSE EXCLUDED.source END,
	    signal=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                  THEN task_target_honeypots.signal ELSE EXCLUDED.signal END,
	    confidence=CASE WHEN task_target_honeypots.status IN ('avoided','isolated')
	                      THEN task_target_honeypots.confidence ELSE EXCLUDED.confidence END,
	    application_protocol=COALESCE(NULLIF(EXCLUDED.application_protocol,''), task_target_honeypots.application_protocol),
	    status=CASE WHEN task_target_honeypots.status='resolved' THEN 'suspected' ELSE task_target_honeypots.status END,
	    block_rule_id=CASE WHEN task_target_honeypots.status='resolved' THEN NULL ELSE task_target_honeypots.block_rule_id END,
	    verified_at=CASE WHEN task_target_honeypots.status='resolved' THEN NULL ELSE task_target_honeypots.verified_at END,
	    verification_basis=CASE WHEN task_target_honeypots.status='resolved' THEN '' ELSE task_target_honeypots.verification_basis END,
	    avoided_at=CASE WHEN task_target_honeypots.status='resolved' THEN NULL ELSE task_target_honeypots.avoided_at END,
	    resolved_at=CASE WHEN task_target_honeypots.status='resolved' THEN NULL ELSE task_target_honeypots.resolved_at END
		WHERE task_target_honeypots.status='resolved'
		   OR (task_target_honeypots.status NOT IN ('avoided','isolated') AND (
		      task_target_honeypots.intent_id IS DISTINCT FROM COALESCE(EXCLUDED.intent_id, task_target_honeypots.intent_id)
		      OR task_target_honeypots.source IS DISTINCT FROM EXCLUDED.source
		      OR task_target_honeypots.signal IS DISTINCT FROM EXCLUDED.signal
		      OR task_target_honeypots.confidence IS DISTINCT FROM EXCLUDED.confidence
		      OR task_target_honeypots.application_protocol IS DISTINCT FROM COALESCE(NULLIF(EXCLUDED.application_protocol,''), task_target_honeypots.application_protocol)
		   ))
	RETURNING `+taskTargetHoneypotInsertReturningCols,
		input.TaskID, input.AssetID, input.IntentID, input.Source, input.Signal, input.Confidence, input.Port, input.Scheme, applicationProtocol))
	if errors.Is(err, sql.ErrNoRows) {
		risk, lookupErr := scanTaskTargetHoneypot(queryer.QueryRow(`
				SELECT `+taskTargetHoneypotRiskCols+`
				FROM task_target_honeypots risk
				JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
				JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
				WHERE risk.task_id=$1 AND risk.asset_id=$2 AND risk.target_port=$3 AND risk.target_scheme=$4`,
			input.TaskID, input.AssetID, input.Port, input.Scheme))
		if errors.Is(lookupErr, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: task or task asset does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return risk, lookupErr
	}
	return risk, err
}

// RecordAndAvoidTaskTargetHoneypot makes a valid signal and its exact task-local
// stop-loss one transaction. A signal that cannot produce an exact rule rolls back
// instead of leaving a review record that falsely appears to have stopped work.
func (d *DB) RecordAndAvoidTaskTargetHoneypot(input TaskTargetHoneypotInput) (*TaskTargetHoneypotIsolation, error) {
	input, err := normalizeTaskTargetHoneypotInput(input)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	risk, err := recordTaskTargetHoneypot(tx, input)
	if err != nil {
		return nil, err
	}
	mode := automaticTargetHoneypotAvoidance
	mode.verificationBasis = automaticTargetHoneypotVerificationBasis(input)
	result, err := containTaskTargetHoneypotTx(tx, input.TaskID, risk.ID, mode)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func targetHoneypotExactRule(assetURL, domain, ip string, port int, scheme string) (kind, pattern string, err error) {
	host := ""
	if parsed, parseErr := url.Parse(strings.TrimSpace(assetURL)); parseErr == nil {
		host = strings.TrimSpace(parsed.Hostname())
	}
	if host == "" {
		host = strings.TrimSpace(domain)
	}
	if host == "" {
		host = strings.TrimSpace(ip)
	}
	if host == "" || port < 1 || port > 65535 {
		return "", "", fmt.Errorf("%w: service endpoint has no exact host and port", ErrTaskTargetHoneypotInvalid)
	}
	if parsedIP := net.ParseIP(host); parsedIP != nil {
		host = parsedIP.String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
	}
	switch scheme {
	case "http", "https", "tcp":
	default:
		return "", "", fmt.Errorf("%w: service endpoint scheme is invalid", ErrTaskTargetHoneypotInvalid)
	}
	return "exact_url", scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

type targetHoneypotAsset struct {
	URL    string
	Domain string
	IP     string
}

type targetHoneypotContainment struct {
	status            string
	blockNote         string
	verificationBasis string
}

var (
	automaticTargetHoneypotAvoidance = targetHoneypotContainment{
		status:            TaskTargetHoneypotStatusAvoided,
		blockNote:         "蜜罐识别与规避：已证实蜜罐自动规避服务端点",
		verificationBasis: "automatic_verified",
	}
	llmConfirmedTargetHoneypotIsolation = targetHoneypotContainment{
		status:            TaskTargetHoneypotStatusIsolated,
		blockNote:         "蜜罐识别与规避：LLM 高置信裁定已确认并隔离服务端点",
		verificationBasis: "llm_confirmed",
	}
	llmHighConfidenceSuspectedAvoidance = targetHoneypotContainment{
		status:            TaskTargetHoneypotStatusAvoided,
		blockNote:         "蜜罐识别与规避：LLM 高置信疑似裁定自动规避服务端点",
		verificationBasis: "llm_high_confidence",
	}
	assetBehaviorClusterTargetHoneypotAvoidance = targetHoneypotContainment{
		status:            TaskTargetHoneypotStatusAvoided,
		blockNote:         "蜜罐识别与规避：跨服务独立行为证据已证实",
		verificationBasis: "asset_behavior_cluster",
	}
	operatorTargetHoneypotIsolation = targetHoneypotContainment{
		status:            TaskTargetHoneypotStatusIsolated,
		blockNote:         "蜜罐识别与规避：操作员确认的服务端点隔离",
		verificationBasis: "operator_review",
	}
)

func automaticTargetHoneypotVerificationBasis(input TaskTargetHoneypotInput) string {
	if input.Source == "operator" {
		return "operator_review"
	}
	if input.Source == "aggregator" || input.Signal == "corroborated_behavior" {
		return "independent_evidence"
	}
	if input.Confidence == "high" && (input.Signal == "interaction_trap" || input.Signal == "malicious_file_delivery") {
		return "direct_interaction"
	}
	return "automatic_verified"
}

func targetHoneypotContainmentNote(mode targetHoneypotContainment, applicationProtocol string) string {
	note := mode.blockNote
	if applicationProtocol != "" {
		note += "；应用协议指纹=" + applicationProtocol + "；执行拦截协议保持传输层"
	}
	return note
}

// AvoidTaskTargetHoneypot applies an immediate, task-local stop-loss after a
// valid structured signal. The operator can later confirm isolation or lift the
// avoidance; neither action restarts work implicitly.
func (d *DB) AvoidTaskTargetHoneypot(taskID, riskID int64) (*TaskTargetHoneypotIsolation, error) {
	return d.containTaskTargetHoneypot(taskID, riskID, automaticTargetHoneypotAvoidance)
}

func (d *DB) AvoidTaskTargetHoneypotAfterPlannerReview(taskID, riskID int64) (*TaskTargetHoneypotIsolation, error) {
	mode := automaticTargetHoneypotAvoidance
	mode.blockNote = "蜜罐识别与规避：主 Agent 核验后规避服务端点"
	mode.verificationBasis = "independent_evidence"
	return d.containTaskTargetHoneypot(taskID, riskID, mode)
}

// AvoidTaskTargetHoneypotAssetBehaviorCluster applies exact endpoint rules after
// medium signal categories span services on the same task-scoped host.
func (d *DB) AvoidTaskTargetHoneypotAssetBehaviorCluster(taskID, assetID int64) ([]*TaskTargetHoneypotIsolation, bool, error) {
	if taskID <= 0 || assetID <= 0 {
		return nil, false, fmt.Errorf("%w: task and asset ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	hostKey, err := taskTargetHoneypotAssetHostKey(tx, taskID, assetID)
	if err != nil {
		return nil, false, err
	}
	if err := lockTaskTargetHoneypotHost(tx, taskID, hostKey); err != nil {
		return nil, false, err
	}
	corroborated, err := taskTargetHoneypotAssetClusterCorroborated(tx, taskID, hostKey)
	if err != nil || !corroborated {
		return nil, false, err
	}
	rows, err := tx.Query(`
		SELECT risk.id, risk.asset_id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE risk.task_id=$1 AND risk.source='detector' AND risk.confidence='medium'
		  AND risk.status='suspected' AND risk.target_port IS NOT NULL
		ORDER BY risk.target_port, risk.target_scheme, risk.id
		FOR UPDATE OF risk`, taskID)
	if err != nil {
		return nil, false, err
	}
	var riskIDs []int64
	for rows.Next() {
		var riskID int64
		var rowAssetID int64
		var assetURL, domain, ip string
		if err := rows.Scan(&riskID, &rowAssetID, &assetURL, &domain, &ip); err != nil {
			rows.Close()
			return nil, false, err
		}
		rowHostKey := targetHoneypotAssetHostKey(assetURL, domain, ip)
		if rowHostKey == "" {
			rowHostKey = fmt.Sprintf("asset:%d", rowAssetID)
		}
		if rowHostKey != hostKey {
			continue
		}
		riskIDs = append(riskIDs, riskID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, false, err
	}
	if err := rows.Close(); err != nil {
		return nil, false, err
	}
	results := make([]*TaskTargetHoneypotIsolation, 0, len(riskIDs))
	for _, riskID := range riskIDs {
		result, err := containTaskTargetHoneypotTx(tx, taskID, riskID, assetBehaviorClusterTargetHoneypotAvoidance)
		if err != nil {
			return nil, false, err
		}
		results = append(results, result)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return results, true, nil
}

// IsolateTaskTargetHoneypot confirms the operator review. It strengthens an
// existing automatic avoidance without creating a second task-local block rule.
func (d *DB) IsolateTaskTargetHoneypot(taskID, riskID int64) (*TaskTargetHoneypotIsolation, error) {
	return d.containTaskTargetHoneypot(taskID, riskID, operatorTargetHoneypotIsolation)
}

// containTaskTargetHoneypot creates one exact task-local service endpoint rule.
func (d *DB) containTaskTargetHoneypot(taskID, riskID int64, mode targetHoneypotContainment) (*TaskTargetHoneypotIsolation, error) {
	if taskID <= 0 || riskID <= 0 {
		return nil, fmt.Errorf("%w: task and risk ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	result, err := containTaskTargetHoneypotTx(tx, taskID, riskID, mode)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func containTaskTargetHoneypotTx(tx *sql.Tx, taskID, riskID int64, mode targetHoneypotContainment) (*TaskTargetHoneypotIsolation, error) {
	var asset targetHoneypotAsset
	risk, err := scanTaskTargetHoneypot(tx.QueryRow(`
	SELECT `+taskTargetHoneypotRiskCols+`
	FROM task_target_honeypots risk
	JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
	JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
	WHERE risk.id=$1 AND risk.task_id=$2
	FOR UPDATE`, riskID, taskID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: risk or task asset does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return nil, err
	}
	// Keep asset coordinates out of the risk DTO: this table is task-private audit
	// state, whereas the asset remains the authoritative target descriptor.
	if err := tx.QueryRow(`SELECT COALESCE(url,''), COALESCE(domain,''), COALESCE(ip,'') FROM assets WHERE id=$1`, risk.AssetID).
		Scan(&asset.URL, &asset.Domain, &asset.IP); err != nil {
		return nil, err
	}
	if risk.Status == TaskTargetHoneypotStatusResolved {
		return nil, fmt.Errorf("%w: resolved risk must be reviewed again before containment", ErrTaskTargetHoneypotInvalid)
	}
	if risk.Port == nil || risk.Scheme == "unknown" {
		return nil, fmt.Errorf("%w: legacy assessment has no exact service endpoint", ErrTaskTargetHoneypotInvalid)
	}
	if risk.Status == TaskTargetHoneypotStatusIsolated {
		return &TaskTargetHoneypotIsolation{Risk: risk}, nil
	}
	if risk.Status == TaskTargetHoneypotStatusAvoided {
		if mode.status == TaskTargetHoneypotStatusAvoided {
			return &TaskTargetHoneypotIsolation{Risk: risk}, nil
		}
		if !risk.BlockRuleIDValid() {
			return nil, fmt.Errorf("%w: avoided risk has no block rule", ErrTaskTargetHoneypotInvalid)
		}
		note := targetHoneypotContainmentNote(mode, risk.ApplicationProtocol)
		if _, err := tx.Exec(`UPDATE task_intercept_rules SET enabled=true, note=$3 WHERE id=$1 AND task_id=$2`, *risk.BlockRuleID, taskID, note); err != nil {
			return nil, err
		}
		risk, err = scanTaskTargetHoneypot(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status='isolated', isolated_at=now(), resolved_at=NULL,
		    verified_at=COALESCE(verified_at, now()), verification_basis=$3
		WHERE id=$1 AND task_id=$2
		RETURNING `+taskTargetHoneypotCols, riskID, taskID, mode.verificationBasis))
		if err != nil {
			return nil, err
		}
		return &TaskTargetHoneypotIsolation{Risk: risk}, nil
	}

	kind, pattern, err := targetHoneypotExactRule(asset.URL, asset.Domain, asset.IP, *risk.Port, risk.Scheme)
	if err != nil {
		return nil, err
	}
	note := targetHoneypotContainmentNote(mode, risk.ApplicationProtocol)
	var blockRuleID int64
	if err := tx.QueryRow(`
	INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
	VALUES ($1, true, 'block', $2, $3, $4)
	RETURNING id`, taskID, kind, pattern, note).Scan(&blockRuleID); err != nil {
		return nil, err
	}
	if mode.status == TaskTargetHoneypotStatusAvoided {
		risk, err = scanTaskTargetHoneypot(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status='avoided', block_rule_id=$3, avoided_at=now(), isolated_at=NULL, resolved_at=NULL,
		    verified_at=now(), verification_basis=$4
		WHERE id=$1 AND task_id=$2
		RETURNING `+taskTargetHoneypotCols, riskID, taskID, blockRuleID, mode.verificationBasis))
	} else {
		risk, err = scanTaskTargetHoneypot(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status='isolated', block_rule_id=$3, isolated_at=now(), resolved_at=NULL,
		    verified_at=now(), verification_basis=$4
		WHERE id=$1 AND task_id=$2
		RETURNING `+taskTargetHoneypotCols, riskID, taskID, blockRuleID, mode.verificationBasis))
	}
	if err != nil {
		return nil, err
	}

	return &TaskTargetHoneypotIsolation{
		Risk:             risk,
		AvoidanceApplied: mode.status == TaskTargetHoneypotStatusAvoided,
	}, nil
}

// ResolveTaskTargetHoneypot stops only the rule created for this assessment. It
// intentionally leaves blocked intents untouched so prior high-risk work is never
// resumed implicitly.
func (d *DB) ResolveTaskTargetHoneypot(taskID, riskID int64) (*TaskTargetHoneypot, error) {
	if taskID <= 0 || riskID <= 0 {
		return nil, fmt.Errorf("%w: task and risk ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var blockRuleID sql.NullInt64
	if err := tx.QueryRow(`SELECT block_rule_id FROM task_target_honeypots WHERE id=$1 AND task_id=$2 FOR UPDATE`, riskID, taskID).
		Scan(&blockRuleID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: risk does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return nil, err
	}
	if blockRuleID.Valid {
		if _, err := tx.Exec(`UPDATE task_intercept_rules SET enabled=false WHERE id=$1 AND task_id=$2`, blockRuleID.Int64, taskID); err != nil {
			return nil, err
		}
	}
	risk, err := scanTaskTargetHoneypot(tx.QueryRow(`
	UPDATE task_target_honeypots
	SET status='resolved', resolved_at=now(), verified_at=NULL, verification_basis=''
	WHERE id=$1 AND task_id=$2
	RETURNING `+taskTargetHoneypotCols, riskID, taskID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return risk, nil
}

// RecordTaskTargetHoneypotCandidate creates one review candidate without
// overwriting a previous operator or detector decision for the same endpoint.
func (d *DB) RecordTaskTargetHoneypotCandidate(input TaskTargetHoneypotInput) (*TaskTargetHoneypot, bool, error) {
	input, err := normalizeTaskTargetHoneypotInput(input)
	if err != nil {
		return nil, false, err
	}
	allowed, err := d.taskTargetPortAllowed(input.TaskID, input.Port)
	if err != nil {
		return nil, false, err
	}
	if !allowed {
		return nil, false, fmt.Errorf("%w: service port is outside the task authorization scope", ErrTaskTargetHoneypotInvalid)
	}
	if err := validateTaskTargetHoneypotIntentAsset(d, input); err != nil {
		return nil, false, err
	}
	if input.IntentID <= 0 || (input.Source != "worker" && input.Source != "detector") ||
		input.Signal != "service_observation" || input.Confidence != "low" {
		return nil, false, fmt.Errorf("%w: invalid service observation candidate", ErrTaskTargetHoneypotInvalid)
	}
	applicationProtocol := input.ApplicationProtocol
	if applicationProtocol == "" {
		applicationProtocol, err = taskTargetHoneypotApplicationProtocol(d, input.TaskID, input.AssetID)
		if err != nil {
			return nil, false, err
		}
	}
	risk, err := scanTaskTargetHoneypot(d.QueryRow(`
		INSERT INTO task_target_honeypots(task_id, asset_id, intent_id, source, signal, confidence, target_port, target_scheme, application_protocol, probe_status)
		SELECT task.id, asset.id, $3, $4, $5, $6, $7, $8, $9, 'pending'
		FROM tasks task
		JOIN assets asset ON asset.id=$2 AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  AND EXISTS (
			SELECT 1 FROM exploration_nodes intent
			WHERE intent.id=$3 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		  )
		ON CONFLICT (task_id, asset_id, target_port, target_scheme) DO NOTHING
		RETURNING `+taskTargetHoneypotCols,
		input.TaskID, input.AssetID, input.IntentID, input.Source, input.Signal, input.Confidence,
		input.Port, input.Scheme, applicationProtocol))
	if err == nil {
		return risk, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	existing, lookupErr := scanTaskTargetHoneypot(d.QueryRow(`
		SELECT `+taskTargetHoneypotRiskCols+`
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND risk.asset_id=$2 AND risk.target_port=$3 AND risk.target_scheme=$4`,
		input.TaskID, input.AssetID, input.Port, input.Scheme))
	if lookupErr == nil {
		if existing.Status == TaskTargetHoneypotStatusSuspected {
			updated, updateErr := scanTaskTargetHoneypot(d.QueryRow(`
				UPDATE task_target_honeypots
				SET intent_id=COALESCE(intent_id,$3),
				    application_protocol=COALESCE(NULLIF($4,''),application_protocol),
				    probe_status=CASE WHEN probe_status='not_applicable' THEN 'pending' ELSE probe_status END
				WHERE id=$1 AND task_id=$2 AND status='suspected'
				  AND (intent_id IS NULL OR application_protocol IS DISTINCT FROM COALESCE(NULLIF($4,''),application_protocol)
				       OR probe_status='not_applicable')
				RETURNING `+taskTargetHoneypotCols,
				existing.ID, input.TaskID, input.IntentID, applicationProtocol))
			if updateErr == nil {
				existing = updated
			} else if !errors.Is(updateErr, sql.ErrNoRows) {
				return nil, false, updateErr
			}
		}
		return existing, false, nil
	}
	if errors.Is(lookupErr, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("%w: task, intent or task asset does not exist", ErrTaskTargetHoneypotNotFound)
	}
	return nil, false, lookupErr
}

// RestoreTaskTargetHoneypot returns a resolved endpoint to review without
// re-enabling the containment rule that was previously disabled.
func (d *DB) RestoreTaskTargetHoneypot(taskID, riskID int64) (*TaskTargetHoneypot, error) {
	if taskID <= 0 || riskID <= 0 {
		return nil, fmt.Errorf("%w: task and risk ids must be positive", ErrTaskTargetHoneypotInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	var blockRuleID sql.NullInt64
	if err := tx.QueryRow(`
		SELECT status, block_rule_id FROM task_target_honeypots
		WHERE id=$1 AND task_id=$2 FOR UPDATE`, riskID, taskID).Scan(&status, &blockRuleID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: risk does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return nil, err
	}
	if status != TaskTargetHoneypotStatusResolved && status != TaskTargetHoneypotStatusIsolated {
		return nil, fmt.Errorf("%w: only resolved or isolated risks can be restored", ErrTaskTargetHoneypotInvalid)
	}
	if blockRuleID.Valid {
		if _, err := tx.Exec(`UPDATE task_intercept_rules SET enabled=false WHERE id=$1 AND task_id=$2`, blockRuleID.Int64, taskID); err != nil {
			return nil, err
		}
	}

	risk, err := scanTaskTargetHoneypot(tx.QueryRow(`
		UPDATE task_target_honeypots
		SET status='suspected', resolved_at=NULL, isolated_at=NULL, avoided_at=NULL,
		    verified_at=NULL, verification_basis=''
		WHERE id=$1 AND task_id=$2
		RETURNING `+taskTargetHoneypotCols, riskID, taskID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: resolved risk does not exist", ErrTaskTargetHoneypotNotFound)
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return risk, nil
}

// BlockRuleIDValid keeps a containment invariant explicit at the status
// transition boundary instead of treating a missing rule as an implicit allow.
func (risk *TaskTargetHoneypot) BlockRuleIDValid() bool {
	return risk != nil && risk.BlockRuleID != nil && *risk.BlockRuleID > 0
}
