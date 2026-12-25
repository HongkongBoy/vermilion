package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var portItem = regexp.MustCompile(`^[0-9]{1,5}([ \t]*-[ \t]*[0-9]{1,5})?$`)
var errInvalidScope = errors.New("端口范围不完整或存在歧义")

type TaskPortScope struct {
	State string   `json:"state"`
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

// Model output is untrusted. Require explicit arrays, unique keys and a single
// complete object, so a missing or overwritten denial cannot become "none".
func DecodePortScope(raw string) (TaskPortScope, error) {
	var scope TaskPortScope
	if len(raw) > 32768 {
		return scope, errInvalidScope
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return scope, errInvalidScope
	}
	fields := map[string]any{"state": &scope.State, "allow": &scope.Allow, "deny": &scope.Deny}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return TaskPortScope{}, errInvalidScope
		}
		name, ok := key.(string)
		if !ok {
			return TaskPortScope{}, errInvalidScope
		}
		field, ok := fields[name]
		if !ok || dec.Decode(field) != nil {
			return TaskPortScope{}, errInvalidScope
		}
		delete(fields, name)
	}
	if _, err := dec.Token(); err != nil || len(fields) > 0 {
		return TaskPortScope{}, errInvalidScope
	}
	if _, err := dec.Token(); err != io.EOF {
		return TaskPortScope{}, errInvalidScope
	}
	if _, err := scope.policy(); err != nil {
		return TaskPortScope{}, err
	}
	return scope, nil
}

func (s TaskPortScope) policy() (TaskPortPolicy, error) {
	var p TaskPortPolicy
	if s.Allow == nil || s.Deny == nil {
		return p, errInvalidScope
	}
	if len(s.Allow)+len(s.Deny) == 0 {
		if s.State != "none" {
			return p, errInvalidScope
		}
		return p, nil
	}
	if s.State != "restricted" {
		return p, errInvalidScope
	}
	for _, group := range []struct {
		kind  string
		items []string
	}{{"allow", s.Allow}, {"deny", s.Deny}} {
		if len(group.items) == 0 {
			continue
		}
		for _, item := range group.items {
			if !portItem.MatchString(item) {
				return TaskPortPolicy{}, errInvalidScope
			}
		}
		if err := p.restrict(group.kind, strings.Join(group.items, ",")); err != nil {
			return TaskPortPolicy{}, err
		}
	}
	return p, nil
}

// Only the first validated result may establish the baseline. Later manual rules
// are independent restrictions and never replace the stored baseline.
func (s *ExplorationStore) SavePortScope(ctx context.Context, scope TaskPortScope) error {
	if _, err := scope.policy(); err != nil {
		return err
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE tasks SET port_scope=$2::jsonb
WHERE exploration_id=$1 AND deleted_at IS NULL
  AND (port_scope IS NULL OR port_scope->>'state'='pending')`, s.expID, string(raw))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("任务端口范围状态已变化")
	}
	return nil
}

func (s *ExplorationStore) PortScopePending() (bool, error) {
	var pending bool
	err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL
  AND (port_scope IS NULL OR port_scope->>'state'='pending'))`, s.expID).Scan(&pending)
	return pending, err
}

func pendingTaskPortPolicy() TaskPortPolicy {
	return TaskPortPolicy{pending: true, restricted: true, hasAllowed: true}
}

func effectivePortPolicy(raw []byte, rows []Constraint) (TaskPortPolicy, error) {
	var p TaskPortPolicy
	if len(raw) == 0 {
		return pendingTaskPortPolicy(), nil
	} else {
		var scope TaskPortScope
		if err := json.Unmarshal(raw, &scope); err != nil {
			return TaskPortPolicy{}, err
		}
		if scope.State == "pending" {
			return pendingTaskPortPolicy(), nil
		}
		var err error
		p, err = scope.policy()
		if err != nil {
			return TaskPortPolicy{}, err
		}
	}
	for _, c := range rows {
		if c.Enforcement != ConstraintTargetPort {
			continue
		}
		if err := p.restrict(c.Kind, c.Text); err != nil {
			return TaskPortPolicy{}, err
		}
	}
	return p, nil
}

func ValidateConstraintEnforcement(enforcement, text string) error {
	switch enforcement {
	case ConstraintAI:
		return nil
	case ConstraintTargetPort:
		_, err := structuredPorts(text)
		return err
	default:
		return errors.New("未知约束执行方式")
	}
}

func structuredPorts(text string) (map[int]struct{}, error) {
	if len(text) > 8192 {
		return nil, errInvalidScope
	}
	text = strings.NewReplacer("，", ",", "、", ",", "–", "-", "—", "-").Replace(text)
	for _, item := range strings.Split(text, ",") {
		if !portItem.MatchString(strings.TrimSpace(item)) {
			return nil, errors.New("请输入 1 至 65535 的端口或范围，多项用逗号分隔")
		}
	}
	ports, err := parseTaskPortList(text)
	if err != nil {
		return nil, errors.New("端口必须在 1 至 65535 之间，范围起点不能大于终点")
	}
	return ports, nil
}

func (p *TaskPortPolicy) restrict(kind, text string) error {
	ports, err := structuredPorts(text)
	if err != nil {
		return err
	}
	switch kind {
	case "allow":
		if !p.hasAllowed {
			p.allowed, p.hasAllowed = ports, true
		} else {
			for port := range p.allowed {
				if _, ok := ports[port]; !ok {
					delete(p.allowed, port)
				}
			}
		}
	case "deny":
		if p.excluded == nil {
			p.excluded = ports
		} else {
			for port := range ports {
				p.excluded[port] = struct{}{}
			}
		}
	default:
		return errInvalidScope
	}
	p.restricted = true
	return nil
}

func (p TaskPortPolicy) Pending() bool { return p.pending }

func (p TaskPortPolicy) Summary() string {
	if p.pending {
		return "等待模型提取端口范围，目标端口暂不放行"
	}
	if !p.restricted {
		return ""
	}
	var parts []string
	if p.hasAllowed {
		remaining := make(map[int]struct{})
		for port := range p.allowed {
			if p.Allows(port) {
				remaining[port] = struct{}{}
			}
		}
		if len(remaining) == 0 {
			return "禁止全部目标端口"
		}
		parts = append(parts, "仅限 "+compactPorts(remaining))
	}
	if len(p.excluded) == 65535 {
		return "禁止全部目标端口"
	}
	if len(p.excluded) > 0 {
		parts = append(parts, "禁止 "+compactPorts(p.excluded))
	}
	return strings.Join(parts, "，")
}

func compactPorts(set map[int]struct{}) string {
	ports := sortedTaskPorts(set)
	var parts []string
	for i := 0; i < len(ports); i++ {
		start := ports[i]
		for i+1 < len(ports) && ports[i+1] == ports[i]+1 {
			i++
		}
		if start == ports[i] {
			parts = append(parts, strconv.FormatInt(start, 10))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", start, ports[i]))
		}
	}
	return strings.Join(parts, ", ")
}
