package db

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	maxTaskTargetHoneypotFeatureSnapshotBytes = 32 << 10
	maxTaskTargetHoneypotFeatureSnapshotsRisk = 64
)

type TaskTargetHoneypotFeatureSnapshotInput struct {
	TaskID         int64
	RiskID         int64
	IntentID       int64
	FeatureVersion string
	Features       []byte
}

func normalizeTaskTargetHoneypotFeatureSnapshotInput(input TaskTargetHoneypotFeatureSnapshotInput) (TaskTargetHoneypotFeatureSnapshotInput, string, error) {
	input.FeatureVersion = strings.TrimSpace(input.FeatureVersion)
	if input.TaskID <= 0 || input.RiskID <= 0 || input.IntentID <= 0 || !validTaskTargetHoneypotFeatureVersion(input.FeatureVersion) ||
		len(input.Features) == 0 || len(input.Features) > maxTaskTargetHoneypotFeatureSnapshotBytes {
		return TaskTargetHoneypotFeatureSnapshotInput{}, "", fmt.Errorf("%w: invalid feature snapshot input", ErrTaskTargetHoneypotInvalid)
	}
	decoder := json.NewDecoder(bytes.NewReader(input.Features))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return TaskTargetHoneypotFeatureSnapshotInput{}, "", fmt.Errorf("%w: feature snapshot must be a JSON object", ErrTaskTargetHoneypotInvalid)
	}
	if _, ok := value.(map[string]any); !ok {
		return TaskTargetHoneypotFeatureSnapshotInput{}, "", fmt.Errorf("%w: feature snapshot must be a JSON object", ErrTaskTargetHoneypotInvalid)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return TaskTargetHoneypotFeatureSnapshotInput{}, "", fmt.Errorf("%w: feature snapshot must contain one JSON value", ErrTaskTargetHoneypotInvalid)
	}
	canonical, err := json.Marshal(value)
	if err != nil || len(canonical) > maxTaskTargetHoneypotFeatureSnapshotBytes {
		return TaskTargetHoneypotFeatureSnapshotInput{}, "", fmt.Errorf("%w: feature snapshot exceeds the size limit", ErrTaskTargetHoneypotInvalid)
	}
	input.Features = canonical
	hash := sha256.Sum256(canonical)
	return input, hex.EncodeToString(hash[:]), nil
}

func validTaskTargetHoneypotFeatureVersion(value string) bool {
	if len(value) == 0 || len(value) > 32 {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '.' && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

// CreateTaskTargetHoneypotFeatureSnapshot stores a bounded, versioned feature
// vector only when the observation intent is anchored to the risk asset's task host.
func (d *DB) CreateTaskTargetHoneypotFeatureSnapshot(input TaskTargetHoneypotFeatureSnapshotInput) (bool, error) {
	input, snapshotHash, err := normalizeTaskTargetHoneypotFeatureSnapshotInput(input)
	if err != nil {
		return false, err
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('target-honeypot-feature:' || $1, 0))`, fmt.Sprint(input.RiskID)); err != nil {
		return false, err
	}
	var assetID int64
	err = tx.QueryRow(`
		SELECT risk.asset_id
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		JOIN exploration_nodes intent
		  ON intent.id=$3 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		WHERE risk.id=$1 AND risk.task_id=$2`, input.RiskID, input.TaskID, input.IntentID).Scan(&assetID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("%w: risk does not match task and intent", ErrTaskTargetHoneypotNotFound)
	}
	if err != nil {
		return false, err
	}
	hostKey, err := taskTargetHoneypotAssetHostKey(tx, input.TaskID, assetID)
	if err != nil {
		return false, err
	}
	anchored, err := taskTargetHoneypotIntentAnchorsHost(tx, input.TaskID, input.IntentID, hostKey)
	if err != nil {
		return false, err
	}
	if !anchored {
		return false, fmt.Errorf("%w: risk does not match task and intent", ErrTaskTargetHoneypotNotFound)
	}
	var count int
	if err := tx.QueryRow(`SELECT count(*) FROM task_target_honeypot_feature_snapshots WHERE risk_id=$1`, input.RiskID).Scan(&count); err != nil {
		return false, err
	}
	if count >= maxTaskTargetHoneypotFeatureSnapshotsRisk {
		return false, nil
	}
	var snapshotID int64
	err = tx.QueryRow(`
		INSERT INTO task_target_honeypot_feature_snapshots(
			task_id, risk_id, intent_id, feature_version, snapshot_hash, features
		)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb)
		ON CONFLICT (risk_id, intent_id, feature_version, snapshot_hash) DO NOTHING
		RETURNING id`, input.TaskID, input.RiskID, input.IntentID, input.FeatureVersion, snapshotHash, string(input.Features)).Scan(&snapshotID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return snapshotID > 0, nil
}
