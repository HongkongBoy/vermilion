package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// TaskSandboxNetworkOverlaps checks the address pool against recorded IP scopes
// and task-linked IP assets; domains may resolve later and are checked at egress.
func (s *AssetStore) TaskSandboxNetworkOverlaps(ctx context.Context, taskID int64, rawPool string) (bool, error) {
	pool, err := netip.ParsePrefix(strings.TrimSpace(rawPool))
	if s == nil || s.db == nil || taskID <= 0 || err != nil || !pool.Addr().Is4() || pool != pool.Masked() {
		return false, errors.New("task network pool check is invalid")
	}
	var exists, overlap bool
	queryRow := func(query string, args ...any) *sql.Row { return s.db.QueryRowContext(ctx, query, args...) }
	if s.tx != nil {
		queryRow = func(query string, args ...any) *sql.Row { return s.tx.QueryRowContext(ctx, query, args...) }
	}
	err = queryRow(`SELECT
    EXISTS (SELECT 1 FROM tasks t WHERE t.id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL),
    EXISTS (SELECT 1 FROM task_scope s WHERE s.task_id=$1 AND s.kind IN ('ip','cidr') AND s.net && $2::cidr)
    OR EXISTS (SELECT 1 FROM task_redteam_authorization_scopes s WHERE s.task_id=$1 AND s.kind IN ('ip','cidr') AND s.net && $2::cidr)
    OR EXISTS (SELECT 1 FROM assets a WHERE $1=ANY(a.task_ids) AND try_inet(a.ip) && $2::cidr)`, taskID, pool.String()).Scan(&exists, &overlap)
	if err != nil {
		return false, fmt.Errorf("check task network pool against task scope: %w", err)
	}
	if !exists {
		return false, errors.New("task is unavailable for task network pool check")
	}
	return overlap, nil
}
