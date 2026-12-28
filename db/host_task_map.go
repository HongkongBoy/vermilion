package db

import (
	"encoding/json"
	"net/url"
	"strings"
)

// HostTaskRef is the minimal task identity used to group traffic by task.
type HostTaskRef struct {
	ID          int64  `json:"id"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Status      string `json:"status,omitempty"`
}

// HostTaskMap maps a lowercased host (asset domain / ip / url hostname) to the
// tasks that own that asset (assets.task_ids). Used by the traffic page to
// group recorded exchanges by task; host ownership follows the same rule as
// the existing host→task deletion logic.
func (d *DB) HostTaskMap() (map[string][]HostTaskRef, error) {
	tasks := map[int64]HostTaskRef{}
	rows, err := d.Query(`SELECT id, COALESCE(name,''), COALESCE(description,''), COALESCE(status,'')
FROM tasks WHERE deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t HostTaskRef
		if err := rows.Scan(&t.ID, &t.Name, &t.Description, &t.Status); err != nil {
			rows.Close()
			return nil, err
		}
		tasks[t.ID] = t
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	out := map[string][]HostTaskRef{}
	seen := map[string]map[int64]bool{}
	add := func(host string, ids []int64) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			return
		}
		for _, id := range ids {
			ref, ok := tasks[id]
			if !ok {
				continue
			}
			if seen[host] == nil {
				seen[host] = map[int64]bool{}
			}
			if seen[host][id] {
				continue
			}
			seen[host][id] = true
			out[host] = append(out[host], ref)
		}
	}

	arows, err := d.Query(`SELECT COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,''), array_to_json(task_ids)::text
FROM assets WHERE cardinality(task_ids) > 0`)
	if err != nil {
		return nil, err
	}
	defer arows.Close()
	for arows.Next() {
		var domain, ip, rawURL, idsJSON string
		if err := arows.Scan(&domain, &ip, &rawURL, &idsJSON); err != nil {
			return nil, err
		}
		var ids []int64
		if idsJSON != "" {
			_ = json.Unmarshal([]byte(idsJSON), &ids)
		}
		if len(ids) == 0 {
			continue
		}
		add(domain, ids)
		add(ip, ids)
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			add(u.Hostname(), ids)
			// host:port 也作为键：同一 host 不同端口可能属于不同任务（如 CTF 靶场换端口重开）。
			if port := u.Port(); port != "" {
				add(strings.ToLower(u.Hostname()+":"+port), ids)
			}
		}
	}
	return out, arows.Err()
}
