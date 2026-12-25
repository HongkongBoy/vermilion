package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

func ValidEvidenceCheckStatus(status string) bool {
	switch status {
	case EvidenceCheckMatched, EvidenceCheckUnmatched, EvidenceCheckNotAssessed:
		return true
	default:
		return false
	}
}

// A reviewer may read bounded snapshot files, but must not open another
// evidence transaction while this one owns the evidence lock.
type FindingEvidenceReview struct {
	Quotes          *[]FindingEvidenceQuote
	Counterevidence *string
	Check           func(context.Context, []FindingEvidenceQuote, []FindingTrafficBinding) ([]FindingEvidenceQuote, string, string)
}

func (d *DB) ReviewFindingEvidence(ctx context.Context, findingID int64, version *int64, review FindingEvidenceReview) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, version); err != nil {
			return err
		}
		_, err := review.apply(ctx, tx, findingID, version)
		return err
	})
}

func (r *FindingEvidenceReview) apply(ctx context.Context, tx *sql.Tx, id int64, version *int64) (int64, error) {
	if r.Check == nil {
		return 0, errors.New("missing evidence reviewer")
	}
	traffic, err := FindingTrafficTx(tx, id)
	if err != nil {
		return 0, err
	}
	authored := r.Quotes != nil || r.Counterevidence != nil
	if authored && version == nil && traffic.Version != 0 {
		return 0, ErrEvidenceConflict
	}
	var raw []byte
	var counter string
	if err := tx.QueryRowContext(ctx, `SELECT evidence_quotes,counterevidence FROM findings WHERE id=$1`, id).Scan(&raw, &counter); err != nil {
		return 0, err
	}
	var quotes []FindingEvidenceQuote
	if err := json.Unmarshal(raw, &quotes); err != nil {
		return 0, err
	}
	if r.Quotes != nil {
		quotes = *r.Quotes
	}
	if r.Counterevidence != nil {
		counter = *r.Counterevidence
	}
	checked, status, note := r.Check(ctx, quotes, traffic.Bindings)
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return saveFindingEvidenceCheckTx(ctx, tx, id, checked, status, note, counter, authored)
}

func (d *DB) SetFindingEvidenceCheck(ctx context.Context, findingID, version int64, quotes []FindingEvidenceQuote, status, note, counterevidence string) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, &version); err != nil {
			return err
		}
		_, err := saveFindingEvidenceCheckTx(ctx, tx, findingID, quotes, status, note, counterevidence, true)
		return err
	})
}

func saveFindingEvidenceCheckTx(ctx context.Context, tx *sql.Tx, id int64, quotes []FindingEvidenceQuote, status, note, counter string, authored bool) (int64, error) {
	if !ValidEvidenceCheckStatus(status) {
		return 0, errors.New("invalid evidence check status")
	}
	if quotes == nil {
		quotes = []FindingEvidenceQuote{}
	}
	raw, err := json.Marshal(quotes)
	if err != nil {
		return 0, err
	}
	var node sql.NullInt64
	var version int64
	// Only authored changes invalidate other reports. Rechecking the same
	// evidence may resolve snapshot IDs without changing the underlying evidence.
	err = tx.QueryRowContext(ctx, `UPDATE findings SET evidence_check_status=$2,evidence_check_note=$3,
evidence_quotes=$4::jsonb,counterevidence=$5,
evidence_version=evidence_version+CASE WHEN $6 AND (evidence_quotes<>$4::jsonb OR counterevidence<>$5) THEN 1 ELSE 0 END
WHERE id=$1 RETURNING node_id,evidence_version`, id, status, note, string(raw), counter, authored).Scan(&node, &version)
	if err != nil {
		return 0, err
	}
	if node.Valid {
		_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=payload || jsonb_build_object(
'evidence_check_status',$2::text,'evidence_check_note',$3::text,'evidence_quotes',$4::jsonb,'counterevidence',$5::text)
WHERE id=$1`, node.Int64, status, note, string(raw), counter)
	}
	return version, err
}
