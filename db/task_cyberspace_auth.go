package db

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"strings"
)

// task_cyberspace_auth.go：红队专项的授权范围匹配。
// 从 0.3.20 的 task_scope.go 抽取，配合 task_redteam_authorization_scopes 表
// （建任务时确认的授权快照）判定候选资产是否落在授权范围内。

const cyberspaceAuthorizationReason = "红队专项创建时确认的授权范围"

func (d *DB) TaskCyberspaceAuthorizationMatch(ctx context.Context, taskID int64, asset string) (bool, string, error) {
	if taskID <= 0 || strings.TrimSpace(asset) == "" {
		return false, "未匹配到创建任务时确认的授权范围", nil
	}
	asset = strings.TrimSpace(asset)
	if ip := net.ParseIP(asset); ip != nil {
		var matched bool
		if err := d.QueryRowContext(ctx, `SELECT EXISTS(
SELECT 1 FROM task_redteam_authorization_scopes
WHERE task_id=$1 AND kind IN ('ip','cidr') AND net >>= $2::inet)`, taskID, ip.String()).Scan(&matched); err != nil {
			return false, "授权范围匹配失败", err
		}
		if matched {
			return true, "IP 命中创建任务时确认的授权网段", nil
		}
		return false, "IP 未命中创建任务时确认的授权网段", nil
	}
	domain := DomainKey(asset)
	if domain == "" {
		return false, "资产格式无法匹配授权范围", nil
	}
	var matchedScope string
	err := d.QueryRowContext(ctx, `SELECT '根域名 ' || domain
FROM task_redteam_authorization_scopes
WHERE task_id=$1 AND kind='root_domain' AND ($2=domain OR $2 LIKE '%.' || domain)
ORDER BY id
LIMIT 1`, taskID, domain).Scan(&matchedScope)
	if err == sql.ErrNoRows {
		return false, "域名未命中创建任务时确认的授权范围", nil
	}
	if err != nil {
		return false, "授权范围匹配失败", err
	}
	return true, matchedScope, nil
}

func (s *AssetStore) HasTaskCyberspaceAuthorization(ctx context.Context, taskID int64) (bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return false, nil
	}
	var confirmed bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(
SELECT 1 FROM task_redteam_authorization_scopes
WHERE task_id=$1 AND kind IN ('root_domain','ip','cidr'))`, taskID).Scan(&confirmed)
	return confirmed, err
}

func (s *AssetStore) HasTaskCyberspaceSearchSelection(ctx context.Context, taskID int64) (bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return false, fmt.Errorf("task store is unavailable")
	}
	var selected bool
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(cardinality(cyberspace_provider_ids), 0) > 0
FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL`, taskID).Scan(&selected)
	return selected, err
}

func (s *AssetStore) TaskCyberspaceAuthorizationMatch(ctx context.Context, taskID int64, asset string) (bool, string, error) {
	if s == nil || s.db == nil {
		return false, "授权范围检查不可用", fmt.Errorf("asset store database is unavailable")
	}
	return s.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, asset)
}

// TaskCyberspaceExecutionTargetMatch resolves targets that may be exercised by a
// red-team Work. In addition to the immutable creation-time snapshot, it accepts
// IP assets only after the backend has registered them from a reviewed or direct
// A/AAAA discovery result; arbitrary task_scope additions never satisfy this path.
func (s *AssetStore) TaskCyberspaceExecutionTargetMatch(ctx context.Context, taskID int64, asset string) (bool, string, error) {
	if s == nil || s.db == nil {
		return false, "授权范围检查不可用", fmt.Errorf("asset store database is unavailable")
	}
	matched, reason, err := s.db.TaskCyberspaceAuthorizationMatch(ctx, taskID, asset)
	if err != nil || matched || net.ParseIP(strings.TrimSpace(asset)) == nil {
		return matched, reason, err
	}
	var registered bool
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(
SELECT 1 FROM task_scope
WHERE task_id=$1 AND source='cyberspace' AND kind IN ('ip','cidr') AND net >>= $2::inet)`, taskID, net.ParseIP(strings.TrimSpace(asset)).String()).Scan(&registered)
	if err != nil {
		return false, "已确认 IP 资产匹配失败", err
	}
	if registered {
		return true, "IP 已由红队专项发现流程确认并纳入测试资产", nil
	}
	return false, reason, nil
}

func taskCyberspaceAuthorizationMatchTx(tx *sql.Tx, taskID int64, asset string) (bool, error) {
	asset = strings.TrimSpace(asset)
	if ip := net.ParseIP(asset); ip != nil {
		var matched bool
		err := tx.QueryRow(`SELECT EXISTS(
SELECT 1 FROM task_redteam_authorization_scopes
WHERE task_id=$1 AND kind IN ('ip','cidr') AND net >>= $2::inet)`, taskID, ip.String()).Scan(&matched)
		return matched, err
	}
	domain := DomainKey(asset)
	if domain == "" {
		return false, nil
	}
	var matched bool
	err := tx.QueryRow(`SELECT EXISTS(
SELECT 1 FROM task_redteam_authorization_scopes
WHERE task_id=$1 AND kind='root_domain' AND ($2=domain OR $2 LIKE '%.' || domain))`, taskID, domain).Scan(&matched)
	return matched, err
}