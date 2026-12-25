package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type TaskTargetHoneypotProbeTarget struct {
	RiskID                   int64
	CoverageRiskIDs          []int64
	AssetID                  int64
	Host                     string
	Port                     int
	Scheme                   string
	ApplicationProtocol      string
	ProbeApplicationProtocol string
	TargetURL                string
	RegisteredPaths          []string
	OmittedRegisteredPaths   int
}

const MaxTaskTargetHoneypotRegisteredPaths = 8

// EnsureTaskTargetHoneypotProbeCandidates creates neutral candidates for task
// services whose host is anchored to this intent. A candidate is an observation
// target, not a honeypot verdict.
func (s *AssetStore) EnsureTaskTargetHoneypotProbeCandidates(taskID, intentID int64) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, fmt.Errorf("task, intent and asset store are required")
	}
	portPolicy, err := s.db.TaskPortPolicy(taskID)
	if err != nil {
		return 0, fmt.Errorf("load task port authorization scope: %w", err)
	}
	anchoredHosts, err := taskTargetHoneypotIntentAnchoredHosts(s.db, taskID, intentID)
	if err != nil {
		return 0, fmt.Errorf("load intent-anchored task hosts: %w", err)
	}
	if len(anchoredHosts) == 0 {
		return 0, nil
	}
	rows, err := s.db.Query(`
		SELECT asset.id, asset.type, COALESCE(asset.url,''), COALESCE(asset.domain,''),
		       COALESCE(asset.ip,''), COALESCE(asset.port,0), COALESCE(asset.service_type,''),
		       COALESCE(asset.service_name,''), COALESCE(array_to_json(asset.open_ports)::text,'[]')
		FROM tasks task
		JOIN assets asset ON task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  AND asset.type IN ('ip','service','endpoint')
		ORDER BY asset.id`, taskID)
	if err != nil {
		return 0, err
	}
	type anchoredAsset struct {
		id, port                 int64
		typ, rawURL, domain, ip  string
		serviceType, serviceName string
		openPortsJSON            string
	}
	assets := make([]anchoredAsset, 0)
	for rows.Next() {
		var asset anchoredAsset
		if err := rows.Scan(&asset.id, &asset.typ, &asset.rawURL, &asset.domain, &asset.ip, &asset.port,
			&asset.serviceType, &asset.serviceName, &asset.openPortsJSON); err != nil {
			rows.Close()
			return 0, err
		}
		if _, anchored := anchoredHosts[taskTargetHoneypotHostKeyFromFields(asset.id, asset.rawURL, asset.domain, asset.ip)]; !anchored {
			continue
		}
		assets = append(assets, asset)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	blockRules, err := s.ListAssetInterceptRules()
	if err != nil {
		return 0, fmt.Errorf("load global asset block rules: %w", err)
	}
	taskBlockRules, allowRules, err := s.TaskInterceptRulesSplit(taskID)
	if err != nil {
		return 0, fmt.Errorf("load task asset gate rules: %w", err)
	}
	blockRules = append(blockRules, taskBlockRules...)
	applyAssetGate := len(blockRules) > 0 || hasEnabledRule(allowRules)

	type candidate struct {
		assetID             int64
		port                int
		scheme              string
		applicationProtocol string
		assetPriority       int
	}
	type candidateEndpoint struct {
		host   string
		port   int
		scheme string
	}
	candidates := make([]candidate, 0)
	seen := make(map[candidateEndpoint]int)
	add := func(asset anchoredAsset, port int, scheme, serviceType, serviceName string) {
		if asset.id <= 0 || !portPolicy.Allows(port) || (scheme != "http" && scheme != "https" && scheme != "tcp") {
			return
		}
		if applyAssetGate {
			probeAsset := Asset{
				Type: "service", URL: asset.rawURL, Domain: asset.domain, IP: asset.ip,
			}
			probePort := port
			probeAsset.Port = &probePort
			domains, ips, urls := probeAsset.interceptCandidates()
			hosts := []string{asset.ip, asset.domain}
			if parsed, err := url.Parse(strings.TrimSpace(asset.rawURL)); err == nil && parsed != nil {
				hosts = append(hosts, parsed.Hostname())
			}
			seenHosts := make(map[string]struct{}, len(hosts))
			for _, host := range hosts {
				host = normalizeHoneypotTargetHost(host)
				if host == "" {
					continue
				}
				if _, exists := seenHosts[host]; exists {
					continue
				}
				seenHosts[host] = struct{}{}
				urls = append(urls, "tcp://"+net.JoinHostPort(host, strconv.Itoa(port)))
				if scheme == "http" || scheme == "https" {
					urls = append(urls, (&url.URL{
						Scheme: scheme,
						Host:   net.JoinHostPort(host, strconv.Itoa(port)),
					}).String())
				}
			}
			if decision := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !decision.Allowed {
				return
			}
		}
		host := targetHoneypotAssetHostKey(asset.rawURL, asset.domain, asset.ip)
		if host == "" {
			host = fmt.Sprintf("asset:%d", asset.id)
		}
		key := candidateEndpoint{host: host, port: port, scheme: scheme}
		priority := 1
		switch asset.typ {
		case "service":
			priority = 2
		case "endpoint":
			priority = 3
		}
		if strings.TrimSpace(asset.rawURL) != "" {
			priority++
		}
		if index, exists := seen[key]; exists {
			if priority > candidates[index].assetPriority {
				candidates[index] = candidate{
					assetID: asset.id, port: port, scheme: scheme,
					applicationProtocol: targetHoneypotApplicationProtocol(serviceType, serviceName),
					assetPriority:       priority,
				}
			}
			return
		}
		seen[key] = len(candidates)
		candidates = append(candidates, candidate{
			assetID: asset.id, port: port, scheme: scheme,
			applicationProtocol: targetHoneypotApplicationProtocol(serviceType, serviceName),
			assetPriority:       priority,
		})
	}
	addURL := func(asset anchoredAsset, rawURL string, serviceType, serviceName string) {
		parsed, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || parsed == nil || parsed.Hostname() == "" {
			return
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			return
		}
		port := 80
		if scheme == "https" {
			port = 443
		}
		if portText := parsed.Port(); portText != "" {
			parsedPort, err := strconv.Atoi(portText)
			if err != nil {
				return
			}
			port = parsedPort
		}
		asset.rawURL = rawURL
		add(asset, port, scheme, serviceType, serviceName)
	}

	for _, asset := range assets {
		switch asset.typ {
		case "ip":
			var ports []PortService
			if err := json.Unmarshal([]byte(asset.openPortsJSON), &ports); err != nil {
				return 0, fmt.Errorf("decode anchored IP asset %d open ports: %w", asset.id, err)
			}
			for _, port := range ports {
				add(asset, port.Port, targetHoneypotServiceScheme("", port.Service), "", port.Service)
			}
		case "service":
			if strings.TrimSpace(asset.rawURL) != "" {
				addURL(asset, asset.rawURL, asset.serviceType, asset.serviceName)
				continue
			}
			add(asset, int(asset.port), targetHoneypotServiceScheme(asset.serviceType, asset.serviceName), asset.serviceType, asset.serviceName)
		case "endpoint":
			addURL(asset, asset.rawURL, asset.serviceType, asset.serviceName)
		}
	}

	created := 0
	for _, candidate := range candidates {
		_, inserted, err := s.db.RecordTaskTargetHoneypotCandidate(TaskTargetHoneypotInput{
			TaskID: taskID, AssetID: candidate.assetID, IntentID: intentID,
			Port: candidate.port, Scheme: candidate.scheme, ApplicationProtocol: candidate.applicationProtocol,
			Source: "worker", Signal: "service_observation", Confidence: "low",
		})
		if err != nil {
			return created, fmt.Errorf("register anchored service candidate for asset %d port %d: %w", candidate.assetID, candidate.port, err)
		}
		if inserted {
			created++
		}
	}
	return created, nil
}

func targetHoneypotServiceScheme(serviceType, serviceName string) string {
	serviceType = strings.ToLower(strings.TrimSpace(serviceType))
	serviceName = strings.ToLower(strings.TrimSpace(serviceName))
	if strings.Contains(serviceName, "https") || strings.Contains(serviceName, "tls") || strings.Contains(serviceName, "ssl") {
		return "https"
	}
	if serviceType == "http" || strings.Contains(serviceName, "http") {
		return "http"
	}
	return "tcp"
}

// ListTaskTargetHoneypotProbeTargets returns bounded service candidates whose
// host is anchored to the current intent, including neutral observations waiting
// for their first read-only probe.
func (s *AssetStore) ListTaskTargetHoneypotProbeTargets(taskID, intentID int64, limit int) ([]TaskTargetHoneypotProbeTarget, error) {
	targets, _, err := s.ListTaskTargetHoneypotProbeTargetsAfter(taskID, intentID, 0, limit)
	return targets, err
}

// TaskTargetHoneypotProbeTargetForActiveAttempt resolves one claimed probe by
// its risk id. The normal candidate list deliberately omits fresh running rows,
// so reporters must use this exact lookup after ClaimTaskTargetHoneypotProbe.
func (s *AssetStore) TaskTargetHoneypotProbeTargetForActiveAttempt(taskID, intentID, riskID int64) (TaskTargetHoneypotProbeTarget, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || riskID <= 0 {
		return TaskTargetHoneypotProbeTarget{}, false, fmt.Errorf("task, intent, risk and asset store are required")
	}
	var target TaskTargetHoneypotProbeTarget
	var assetURL, domain, ip string
	err := s.db.QueryRow(`
		SELECT risk.id, asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,''),
		       risk.target_port, risk.target_scheme, risk.application_protocol, risk.probe_application_protocol
		FROM tasks task
		JOIN exploration_nodes intent
		  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN task_target_honeypots risk ON risk.task_id=task.id
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  AND risk.id=$3 AND risk.status='suspected' AND risk.signal='service_observation'
		  AND risk.probe_status='running' AND risk.probe_attempts BETWEEN 1 AND $4
		  AND risk.probe_started_at >= NOW()-INTERVAL '5 minutes'`, taskID, intentID, riskID, MaxTaskTargetHoneypotProbeAttempts).
		Scan(&target.RiskID, &target.AssetID, &assetURL, &domain, &ip,
			&target.Port, &target.Scheme, &target.ApplicationProtocol, &target.ProbeApplicationProtocol)
	if err == sql.ErrNoRows {
		return TaskTargetHoneypotProbeTarget{}, false, nil
	}
	if err != nil {
		return TaskTargetHoneypotProbeTarget{}, false, err
	}
	anchoredHosts, err := taskTargetHoneypotIntentAnchoredHosts(s.db, taskID, intentID)
	if err != nil {
		return TaskTargetHoneypotProbeTarget{}, false, err
	}
	if _, anchored := anchoredHosts[taskTargetHoneypotHostKeyFromFields(target.AssetID, assetURL, domain, ip)]; !anchored {
		return TaskTargetHoneypotProbeTarget{}, false, nil
	}
	portPolicy, err := s.db.TaskPortPolicy(taskID)
	if err != nil {
		return TaskTargetHoneypotProbeTarget{}, false, err
	}
	if !portPolicy.Allows(target.Port) {
		return TaskTargetHoneypotProbeTarget{}, false, nil
	}
	if target.Scheme != "http" && target.Scheme != "https" && target.Scheme != "tcp" {
		return TaskTargetHoneypotProbeTarget{}, false, nil
	}
	setTaskTargetHoneypotProbeURL(&target, assetURL)
	if target.Host == "" {
		target.Host = normalizeHoneypotTargetHost(domain)
	}
	if target.Host == "" {
		target.Host = normalizeHoneypotTargetHost(ip)
	}
	if target.Host == "" {
		return TaskTargetHoneypotProbeTarget{}, false, nil
	}
	if target.TargetURL == "" && (target.Scheme == "http" || target.Scheme == "https") {
		target.TargetURL = taskTargetHoneypotOriginURL(target.Host, target.Port, target.Scheme)
	}
	target.CoverageRiskIDs = []int64{target.RiskID}
	activeTargets := []TaskTargetHoneypotProbeTarget{target}
	if err := s.attachTaskTargetHoneypotRegisteredPaths(taskID, activeTargets); err != nil {
		return TaskTargetHoneypotProbeTarget{}, false, err
	}
	return activeTargets[0], true, nil
}

func setTaskTargetHoneypotProbeURL(target *TaskTargetHoneypotProbeTarget, rawURL string) {
	if target == nil || (target.Scheme != "http" && target.Scheme != "https") {
		return
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed == nil || parsed.Hostname() == "" ||
		(!strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https")) {
		return
	}
	parsedPort := 0
	if rawPort := parsed.Port(); rawPort != "" {
		parsedPort, _ = strconv.Atoi(rawPort)
	} else if strings.EqualFold(parsed.Scheme, "https") {
		parsedPort = 443
	} else {
		parsedPort = 80
	}
	if target.Scheme != strings.ToLower(parsed.Scheme) || target.Port != parsedPort {
		return
	}
	target.Host = normalizeHoneypotTargetHost(parsed.Hostname())
	if target.Host == "" {
		return
	}
	parsed.Scheme = target.Scheme
	parsed.Host = net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	parsed.User = nil
	// Keep the registered route while dropping request-specific query state.
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	target.TargetURL = parsed.String()
}

func (s *AssetStore) attachTaskTargetHoneypotRegisteredPaths(taskID int64, targets []TaskTargetHoneypotProbeTarget) error {
	pathsByEndpoint := make(map[string]map[string]struct{})
	basePaths := make(map[string]map[string]struct{})
	for _, target := range targets {
		if (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
			continue
		}
		key := fmt.Sprintf("%s\x00%d\x00%s", target.Host, target.Port, target.Scheme)
		if pathsByEndpoint[key] == nil {
			pathsByEndpoint[key] = make(map[string]struct{})
		}
		if basePaths[key] == nil {
			basePaths[key] = make(map[string]struct{})
		}
		basePath := "/"
		if parsed, err := url.Parse(target.TargetURL); err == nil && parsed != nil && parsed.EscapedPath() != "" {
			basePath = parsed.EscapedPath()
		}
		basePaths[key][basePath] = struct{}{}
	}
	if len(pathsByEndpoint) == 0 {
		return nil
	}

	blockRules, err := s.ListAssetInterceptRules()
	if err != nil {
		return fmt.Errorf("load global asset block rules for registered paths: %w", err)
	}
	taskBlockRules, allowRules, err := s.TaskInterceptRulesSplit(taskID)
	if err != nil {
		return fmt.Errorf("load task asset gate rules for registered paths: %w", err)
	}
	blockRules = append(blockRules, taskBlockRules...)
	applyAssetGate := len(blockRules) > 0 || hasEnabledRule(allowRules)
	rows, err := s.db.Query(`
		SELECT asset.type, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,''), COALESCE(asset.port,0)
		FROM tasks task
		JOIN assets asset ON task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  AND asset.type IN ('service','endpoint') AND COALESCE(asset.url,'')<>''
		ORDER BY asset.id`, taskID)
	if err != nil {
		return fmt.Errorf("load task registered HTTP paths: %w", err)
	}
	for rows.Next() {
		var assetType, rawURL, domain, ip string
		var assetPort int
		if err := rows.Scan(&assetType, &rawURL, &domain, &ip, &assetPort); err != nil {
			rows.Close()
			return err
		}
		parsed, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil || parsed == nil || parsed.Hostname() == "" {
			continue
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		port := assetPort
		if rawPort := parsed.Port(); rawPort != "" {
			port, err = strconv.Atoi(rawPort)
			if err != nil {
				continue
			}
		} else if port == 0 {
			if scheme == "https" {
				port = 443
			} else {
				port = 80
			}
		}
		host := normalizeHoneypotTargetHost(parsed.Hostname())
		key := fmt.Sprintf("%s\x00%d\x00%s", host, port, scheme)
		paths, exists := pathsByEndpoint[key]
		if !exists {
			continue
		}
		parsed.Scheme = scheme
		parsed.Host = net.JoinHostPort(host, strconv.Itoa(port))
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		parsed.RawFragment = ""
		if parsed.Path == "" {
			parsed.Path = "/"
		}
		path := parsed.EscapedPath()
		if len(path) > 512 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#\\") {
			continue
		}
		if _, duplicate := basePaths[key][path]; duplicate {
			continue
		}
		if applyAssetGate {
			probeAsset := Asset{Type: assetType, URL: parsed.String(), Domain: domain, IP: ip, Port: &port}
			domains, ips, urls := probeAsset.interceptCandidates()
			if decision := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !decision.Allowed {
				continue
			}
		}
		paths[path] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for i := range targets {
		key := fmt.Sprintf("%s\x00%d\x00%s", targets[i].Host, targets[i].Port, targets[i].Scheme)
		paths := make([]string, 0, len(pathsByEndpoint[key]))
		for path := range pathsByEndpoint[key] {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		if len(paths) > MaxTaskTargetHoneypotRegisteredPaths {
			targets[i].OmittedRegisteredPaths = len(paths) - MaxTaskTargetHoneypotRegisteredPaths
			paths = paths[:MaxTaskTargetHoneypotRegisteredPaths]
		}
		targets[i].RegisteredPaths = paths
	}
	return nil
}

func taskTargetHoneypotOriginURL(host string, port int, scheme string) string {
	return (&url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/",
	}).String()
}

// ListTaskTargetHoneypotProbeTargetsAfter returns one keyset-paginated batch.
// The cursor advances over raw rows so malformed or duplicate assets cannot
// keep later authorized candidates out of the scan.
func (s *AssetStore) ListTaskTargetHoneypotProbeTargetsAfter(taskID, intentID, afterRiskID int64, limit int) ([]TaskTargetHoneypotProbeTarget, int64, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || afterRiskID < 0 {
		return nil, afterRiskID, fmt.Errorf("task, intent, cursor and asset store are required")
	}
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	portPolicy, err := s.db.TaskPortPolicy(taskID)
	if err != nil {
		return nil, afterRiskID, err
	}
	anchoredHosts, err := taskTargetHoneypotIntentAnchoredHosts(s.db, taskID, intentID)
	if err != nil {
		return nil, afterRiskID, err
	}
	if len(anchoredHosts) == 0 {
		return nil, afterRiskID, nil
	}
	if _, err := s.db.Exec(`
		UPDATE task_target_honeypots risk
		SET probe_status='failed', probe_completed_at=NOW(), probe_error_class=$3
		FROM tasks task
		JOIN exploration_nodes intent ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN assets asset ON task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  AND risk.task_id=task.id AND risk.asset_id=asset.id
		  AND risk.signal='service_observation' AND risk.probe_status='running'
		  AND (risk.intent_id=intent.id OR EXISTS (
			SELECT 1 FROM exploration_anchors anchor
			WHERE anchor.node_id=intent.id AND anchor.asset_id=asset.id
		  ))
		  AND risk.probe_attempts >= $4 AND risk.probe_started_at < NOW()-INTERVAL '5 minutes'`,
		taskID, intentID, TaskTargetHoneypotProbeErrorInterrupted, MaxTaskTargetHoneypotProbeAttempts); err != nil {
		return nil, afterRiskID, err
	}
	rows, err := s.db.Query(`
		SELECT risk.id, asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,''),
		       risk.target_port, risk.target_scheme, risk.application_protocol
		FROM tasks task
		JOIN exploration_nodes intent
		  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN assets asset ON task.id=ANY(asset.task_ids)
		JOIN task_target_honeypots risk ON risk.task_id=task.id AND risk.asset_id=asset.id
		WHERE task.id=$1 AND task.deleted_at IS NULL
		  AND task.anti_honeypot_enabled AND risk.status='suspected'
		  AND risk.target_port BETWEEN 1 AND 65535
		  AND risk.id > $3
		  AND ((intent.payload->>'target_honeypot_risk_id' IS NOT NULL
		        AND intent.payload->>'target_honeypot_risk_id'=risk.id::text)
		       OR (intent.payload->>'target_honeypot_risk_id' IS NULL
		           AND risk.signal='service_observation' AND risk.probe_attempts < $4
		           AND (risk.probe_status IN ('pending','failed')
		                OR (risk.probe_status='running' AND risk.probe_started_at < NOW()-INTERVAL '5 minutes'))))
			ORDER BY risk.id
			LIMIT $5`, taskID, intentID, afterRiskID, MaxTaskTargetHoneypotProbeAttempts, limit)
	if err != nil {
		return nil, afterRiskID, err
	}
	defer rows.Close()

	targets := make([]TaskTargetHoneypotProbeTarget, 0)
	nextRiskID := afterRiskID
	for rows.Next() {
		var target TaskTargetHoneypotProbeTarget
		var assetURL, domain, ip string
		if err := rows.Scan(&target.RiskID, &target.AssetID, &assetURL, &domain, &ip,
			&target.Port, &target.Scheme, &target.ApplicationProtocol); err != nil {
			return nil, nextRiskID, err
		}
		nextRiskID = target.RiskID
		if _, anchored := anchoredHosts[taskTargetHoneypotHostKeyFromFields(target.AssetID, assetURL, domain, ip)]; !anchored {
			continue
		}
		if !portPolicy.Allows(target.Port) {
			continue
		}
		if target.Scheme != "http" && target.Scheme != "https" && target.Scheme != "tcp" {
			continue
		}
		setTaskTargetHoneypotProbeURL(&target, assetURL)
		if target.Host == "" {
			target.Host = normalizeHoneypotTargetHost(domain)
		}
		if target.Host == "" {
			target.Host = normalizeHoneypotTargetHost(ip)
		}
		if target.Host == "" {
			continue
		}
		if target.TargetURL == "" && (target.Scheme == "http" || target.Scheme == "https") {
			target.TargetURL = taskTargetHoneypotOriginURL(target.Host, target.Port, target.Scheme)
		}
		target.CoverageRiskIDs = []int64{target.RiskID}
		targets = append(targets, target)
	}
	if err := rows.Err(); err != nil {
		return nil, nextRiskID, err
	}
	if err := rows.Close(); err != nil {
		return nil, nextRiskID, err
	}
	if err := s.attachTaskTargetHoneypotRegisteredPaths(taskID, targets); err != nil {
		return nil, nextRiskID, err
	}
	return targets, nextRiskID, nil
}

// ClaimTaskTargetHoneypotProbe acquires one durable probe attempt for an anchored
// neutral service candidate. The returned attempt number is a completion token.
func (s *AssetStore) ClaimTaskTargetHoneypotProbe(taskID, intentID, riskID int64) (int, error) {
	return s.claimTaskTargetHoneypotProbe(taskID, intentID, riskID, "")
}

// ClaimTaskTargetHoneypotProbeForProtocol binds one optional Runner template to
// the same anchored endpoint and durable attempt used by the passive probe.
func (s *AssetStore) ClaimTaskTargetHoneypotProbeForProtocol(taskID, intentID, riskID int64, protocol string) (int, error) {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if protocol == "" {
		return 0, fmt.Errorf("application probe protocol is required")
	}
	return s.claimTaskTargetHoneypotProbe(taskID, intentID, riskID, protocol)
}

func (s *AssetStore) claimTaskTargetHoneypotProbe(taskID, intentID, riskID int64, protocol string) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || riskID <= 0 {
		return 0, fmt.Errorf("task, intent, risk and asset store are required")
	}
	portPolicy, err := s.db.TaskPortPolicy(taskID)
	if err != nil {
		return 0, err
	}
	var port int
	var assetID int64
	var assetURL, domain, ip string
	err = s.db.QueryRow(`
		SELECT risk.target_port, asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
		FROM task_target_honeypots risk
		JOIN tasks task ON task.id=risk.task_id AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND risk.id=$2`, taskID, riskID).Scan(&port, &assetID, &assetURL, &domain, &ip)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !portPolicy.Allows(port) {
		return 0, nil
	}
	anchoredHosts, err := taskTargetHoneypotIntentAnchoredHosts(s.db, taskID, intentID)
	if err != nil {
		return 0, err
	}
	if _, anchored := anchoredHosts[taskTargetHoneypotHostKeyFromFields(assetID, assetURL, domain, ip)]; !anchored {
		return 0, nil
	}
	var attempt int
	err = s.db.QueryRow(`
		WITH candidate AS (
			SELECT risk.id
			FROM tasks task
			JOIN exploration_nodes intent
			  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
				JOIN assets asset ON task.id=ANY(asset.task_ids)
				JOIN task_target_honeypots risk ON risk.task_id=task.id AND risk.asset_id=asset.id
			WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
			  AND risk.id=$3 AND risk.status='suspected' AND risk.signal='service_observation'
			  AND ($4='' OR risk.target_scheme='tcp')
			  AND risk.probe_attempts < $5
			  AND (risk.probe_status IN ('pending','failed')
			       OR ($4<>'' AND risk.probe_status='observed')
			       OR (risk.probe_status='running' AND risk.probe_started_at < NOW()-INTERVAL '5 minutes'))
			FOR UPDATE OF risk SKIP LOCKED
		), claimed AS (
			UPDATE task_target_honeypots risk
			SET probe_status='running', probe_attempts=risk.probe_attempts+1,
			    probe_application_protocol=CASE WHEN $4<>'' THEN $4
			      WHEN risk.target_scheme='tcp' THEN COALESCE(risk.application_protocol,'') ELSE '' END,
			    probe_started_at=NOW(), probe_completed_at=NULL, probe_error_class=''
			FROM candidate
			WHERE risk.id=candidate.id
			RETURNING risk.probe_attempts
		)
			SELECT probe_attempts FROM claimed`, taskID, intentID, riskID, protocol, MaxTaskTargetHoneypotProbeAttempts).Scan(&attempt)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return attempt, err
}

// FinishTaskTargetHoneypotProbe stores only a fixed coverage result. The attempt
// token prevents a stale Runner response from overwriting a later retry.
func (s *AssetStore) FinishTaskTargetHoneypotProbe(taskID, intentID, riskID int64, attempt int, status, errorClass string) error {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || riskID <= 0 || attempt < 1 || attempt > MaxTaskTargetHoneypotProbeAttempts {
		return fmt.Errorf("task, intent, risk, attempt and asset store are required")
	}
	if status != "observed" && status != "no_response" && status != "failed" {
		return fmt.Errorf("invalid service probe result")
	}
	if status == "failed" {
		if errorClass == "" {
			errorClass = TaskTargetHoneypotProbeErrorRunnerError
		}
		if !validTaskTargetHoneypotProbeErrorClass(errorClass) {
			return fmt.Errorf("invalid service probe error class")
		}
	} else if errorClass != "" {
		return fmt.Errorf("service probe error class requires failed status")
	}
	anchored, err := s.taskTargetHoneypotRiskAnchoredToIntent(taskID, intentID, riskID)
	if err != nil {
		return err
	}
	if !anchored {
		return sql.ErrNoRows
	}
	result, err := s.db.Exec(`
		UPDATE task_target_honeypots risk
		SET probe_status=$5, probe_completed_at=NOW(), probe_error_class=$6
		WHERE risk.id=$3 AND risk.task_id=$1 AND risk.signal='service_observation'
		  AND risk.probe_status='running' AND risk.probe_attempts=$4
		  AND EXISTS (
			SELECT 1 FROM tasks task
			JOIN exploration_nodes intent
			  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
			JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled
		  )`, taskID, intentID, riskID, attempt, status, errorClass)
	if err != nil {
		return err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updated == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *AssetStore) taskTargetHoneypotRiskAnchoredToIntent(taskID, intentID, riskID int64) (bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || riskID <= 0 {
		return false, fmt.Errorf("task, intent, risk and asset store are required")
	}
	var assetID int64
	var assetURL, domain, ip string
	err := s.db.QueryRow(`
		SELECT asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
		FROM tasks task
		JOIN exploration_nodes intent
		  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
		JOIN task_target_honeypots risk ON risk.id=$3 AND risk.task_id=task.id
		JOIN assets asset ON asset.id=risk.asset_id AND task.id=ANY(asset.task_ids)
		WHERE task.id=$1 AND task.deleted_at IS NULL AND task.anti_honeypot_enabled`, taskID, intentID, riskID).
		Scan(&assetID, &assetURL, &domain, &ip)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	anchoredHosts, err := taskTargetHoneypotIntentAnchoredHosts(s.db, taskID, intentID)
	if err != nil {
		return false, err
	}
	_, anchored := anchoredHosts[taskTargetHoneypotHostKeyFromFields(assetID, assetURL, domain, ip)]
	return anchored, nil
}

// MatchIntentTargetURL resolves a Runner request only to an asset that is both
// task-local and anchored to the current intent. Ambiguous matches deliberately
// return false so an automatic stop-loss can never expand to a guessed asset.
func (s *AssetStore) MatchIntentTargetURL(taskID, intentID int64, rawURL string) (int64, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, false, fmt.Errorf("task, intent and asset store are required")
	}
	target, err := parseHoneypotTargetURL(rawURL)
	if err != nil {
		return 0, false, err
	}
	rows, err := s.db.Query(`
	SELECT asset.id, asset.type, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
	FROM tasks task
	JOIN exploration_nodes intent
	  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
	JOIN exploration_anchors anchor ON anchor.node_id=intent.id
	JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID, intentID)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()

	bestID, bestScore, bestCount := int64(0), 0, 0
	for rows.Next() {
		var assetID int64
		var assetType, assetURL, domain, ip string
		if err := rows.Scan(&assetID, &assetType, &assetURL, &domain, &ip); err != nil {
			return 0, false, err
		}
		score := honeypotTargetAssetScore(target, assetType, assetURL, domain, ip)
		if score > bestScore {
			bestID, bestScore, bestCount = assetID, score, 1
		} else if score > 0 && score == bestScore {
			bestCount++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	return bestID, bestScore > 0 && bestCount == 1, nil
}

// MatchTaskTargetAuthority resolves a proxy-level signal only when one task asset
// is the unique best match for the observed origin. It deliberately needs no URL
// path or request contents because a shared authority alone can be ambiguous.
func (s *AssetStore) MatchTaskTargetAuthority(taskID int64, rawURL string) (int64, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, false, fmt.Errorf("task and asset store are required")
	}
	target, err := parseHoneypotTargetURL(rawURL)
	if err != nil {
		return 0, false, err
	}
	rows, err := s.db.Query(`
	SELECT asset.id, asset.type, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
	FROM tasks task
	JOIN assets asset ON task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()

	bestID, bestScore, bestCount := int64(0), 0, 0
	for rows.Next() {
		var assetID int64
		var assetType, assetURL, domain, ip string
		if err := rows.Scan(&assetID, &assetType, &assetURL, &domain, &ip); err != nil {
			return 0, false, err
		}
		score := honeypotTargetAssetScore(target, assetType, assetURL, domain, ip)
		if score > bestScore {
			bestID, bestScore, bestCount = assetID, score, 1
		} else if score > 0 && score == bestScore {
			bestCount++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	return bestID, bestScore > 0 && bestCount == 1, nil
}

type honeypotTargetURL struct {
	full   string
	origin string
	host   string
}

func parseHoneypotTargetURL(raw string) (honeypotTargetURL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return honeypotTargetURL{}, fmt.Errorf("target URL must be absolute http or https")
	}
	parsed.Fragment = ""
	scheme := strings.ToLower(parsed.Scheme)
	host := normalizeHoneypotTargetHost(parsed.Hostname())
	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hostPort := honeypotTargetHostPort(host, port)
	parsed.Scheme = scheme
	parsed.Host = hostPort
	return honeypotTargetURL{full: parsed.String(), origin: scheme + "://" + hostPort, host: host}, nil
}

func honeypotTargetHostPort(host, port string) string {
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if parsed := net.ParseIP(host); parsed != nil && strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// honeypotTargetAssetScore ranks how specifically one task asset identifies the
// observed origin: exact URL first, then a matching service origin, then the
// host-level anchor (subdomain/IP), and only then generic same-origin endpoint or
// domain rows. The type-aware ordering prevents an IP task's many endpoint rows
// from tying with the host asset and losing attribution as "unmapped".
func honeypotTargetAssetScore(target honeypotTargetURL, assetType, assetURL, domain, ip string) int {
	assetType = strings.ToLower(strings.TrimSpace(assetType))
	if asset, err := parseHoneypotTargetURL(assetURL); err == nil {
		switch {
		case asset.full == target.full:
			return 6
		case asset.origin == target.origin && assetType == "service":
			return 5
		case asset.origin == target.origin:
			return 2
		case asset.host == target.host:
			return 1
		}
	}
	best := 0
	if host := normalizeHoneypotTargetHost(domain); host != "" && host == target.host {
		switch assetType {
		case "subdomain":
			best = 4
		case "root_domain":
			best = 2
		default:
			best = 1
		}
	}
	if host := normalizeHoneypotTargetHost(ip); host != "" && host == target.host {
		score := 1
		if assetType == "ip" {
			score = 3
		}
		if score > best {
			best = score
		}
	}
	return best
}

func honeypotTargetMatchScore(target honeypotTargetURL, assetURL, domain, ip string) int {
	if asset, err := parseHoneypotTargetURL(assetURL); err == nil {
		switch {
		case asset.full == target.full:
			return 3
		case asset.origin == target.origin:
			return 2
		}
	}
	if host := normalizeHoneypotTargetHost(domain); host != "" && host == target.host {
		return 1
	}
	if host := normalizeHoneypotTargetHost(ip); host != "" && host == target.host {
		return 1
	}
	return 0
}

func normalizeHoneypotTargetHost(value string) string {
	value = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(value)), ".")
	if parsed := net.ParseIP(value); parsed != nil {
		return parsed.String()
	}
	return value
}
