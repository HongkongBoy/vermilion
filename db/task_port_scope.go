package db

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type TaskPortPolicy struct {
	pending    bool
	allowed    map[int]struct{}
	excluded   map[int]struct{}
	hasAllowed bool
	restricted bool
}

func (p TaskPortPolicy) Explicit() bool { return p.restricted }

func (p TaskPortPolicy) Allows(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if p.pending {
		return false
	}
	if !p.restricted {
		return true
	}
	if _, excluded := p.excluded[port]; excluded {
		return false
	}
	if p.hasAllowed {
		_, allowed := p.allowed[port]
		return allowed
	}
	return true
}

func (d *DB) TaskPortPolicy(taskID int64) (TaskPortPolicy, error) {
	if d == nil || taskID <= 0 {
		return TaskPortPolicy{}, fmt.Errorf("task port policy requires a valid task")
	}
	return loadTaskPortPolicy(d, taskID)
}

func loadTaskPortPolicy(q taskTargetHoneypotQueryer, taskID int64) (TaskPortPolicy, error) {
	var scope, rules []byte
	err := q.QueryRow(`SELECT t.port_scope,
 COALESCE((SELECT json_agg(json_build_object('kind', c.kind, 'text', c.text, 'enforcement', c.enforcement))
   FROM task_constraints c WHERE c.exploration_id=t.exploration_id AND c.enforcement='target_port'), '[]'::json)
 FROM tasks t WHERE t.id=$1 AND t.deleted_at IS NULL`, taskID).Scan(&scope, &rules)
	if err != nil {
		return TaskPortPolicy{}, err
	}
	var rows []Constraint
	if err := json.Unmarshal(rules, &rows); err != nil {
		return TaskPortPolicy{}, err
	}
	return effectivePortPolicy(scope, rows)
}

func (d *DB) taskTargetPortAllowed(taskID int64, port int) (bool, error) {
	return taskTargetPortAllowed(d, taskID, port)
}

func taskTargetPortAllowed(queryer taskTargetHoneypotQueryer, taskID int64, port int) (bool, error) {
	if queryer == nil || taskID <= 0 {
		return false, fmt.Errorf("task port policy requires a valid task")
	}
	policy, err := loadTaskPortPolicy(queryer, taskID)
	if err != nil {
		return false, err
	}
	return policy.Allows(port), nil
}

func (s *AssetStore) TaskPortPolicy(taskID int64) (TaskPortPolicy, error) {
	if s == nil || s.db == nil {
		return TaskPortPolicy{}, fmt.Errorf("task asset store is unavailable")
	}
	return s.db.TaskPortPolicy(taskID)
}

func (s *AssetStore) TaskHasAssetHost(taskID int64, rawHost string) (bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return false, fmt.Errorf("task host lookup requires a valid task and asset store")
	}
	host := normalizeHoneypotTargetHost(rawHost)
	if host == "" {
		return false, nil
	}
	rows, err := s.db.Query(`
		SELECT COALESCE(asset.ip,''), COALESCE(asset.domain,''), COALESCE(asset.url,'')
		FROM tasks task
		JOIN assets asset ON task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip, domain, rawURL string
		if err := rows.Scan(&ip, &domain, &rawURL); err != nil {
			return false, err
		}
		if host == normalizeHoneypotTargetHost(ip) || host == normalizeHoneypotTargetHost(domain) {
			return true, nil
		}
		if parsed, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && parsed != nil && host == normalizeHoneypotTargetHost(parsed.Hostname()) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func appendTaskPortPolicySQL(policy TaskPortPolicy, column, where string, args []any) (string, []any) {
	if !policy.restricted {
		return where, args
	}
	if policy.hasAllowed {
		args = append(args, sortedTaskPorts(policy.allowed))
		where += fmt.Sprintf(" AND %s = ANY($%d::bigint[])", column, len(args))
	}
	if len(policy.excluded) > 0 {
		args = append(args, sortedTaskPorts(policy.excluded))
		where += fmt.Sprintf(" AND NOT (%s = ANY($%d::bigint[]))", column, len(args))
	}
	return where, args
}

func sortedTaskPorts(ports map[int]struct{}) []int64 {
	values := make([]int64, 0, len(ports))
	for port := range ports {
		values = append(values, int64(port))
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	return values
}

func parseTaskPortList(raw string) (map[int]struct{}, error) {
	list := strings.NewReplacer("，", ",", "、", ",", "–", "-", "—", "-").Replace(raw)
	ports := make(map[int]struct{})
	expanded := 0
	for _, item := range strings.Split(list, ",") {
		item = strings.ReplaceAll(strings.TrimSpace(item), " ", "")
		item = strings.ReplaceAll(item, "\t", "")
		if item == "" {
			return nil, fmt.Errorf("explicit task port scope contains an empty item")
		}
		bounds := strings.Split(item, "-")
		if len(bounds) > 2 {
			return nil, fmt.Errorf("explicit task port scope contains an invalid range")
		}
		first, err := strconv.Atoi(bounds[0])
		if err != nil || first < 1 || first > 65535 {
			return nil, fmt.Errorf("explicit task port scope contains an invalid port")
		}
		last := first
		if len(bounds) == 2 {
			last, err = strconv.Atoi(bounds[1])
			if err != nil || last < first || last > 65535 {
				return nil, fmt.Errorf("explicit task port scope contains an invalid range")
			}
		}
		// Repeating the full range in a short input must not multiply the cost of every gate check.
		expanded += last - first + 1
		if expanded > 2*65535 {
			return nil, fmt.Errorf("too many overlapping port ranges")
		}
		for port := first; port <= last; port++ {
			ports[port] = struct{}{}
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("explicit task port scope is empty")
	}
	return ports, nil
}
