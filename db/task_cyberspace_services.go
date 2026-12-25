package db

import (
	"encoding/json"
	"net"
	"sort"
	"strconv"
	"strings"
)

// TaskCyberspaceApprovedService is one operator-approved HTTP(S) endpoint and
// its connection identity. It is shared by every execution boundary so a
// sandbox cannot reinterpret an intent's service scope differently from the
// regular task egress proxy.
type TaskCyberspaceApprovedService struct {
	Host             string
	Port             int
	Scheme           string
	ConnectAddress   string
	HTTPHost         string
	TLSMode          string
	TLSServerName    string
	AllowInsecureTLS bool
}

// TaskCyberspaceApprovedServices parses the immutable execution scope embedded
// in one intent. restricted reports whether the intent elected the explicit
// approved-services mode; malformed scopes fail closed as an empty allowlist.
func TaskCyberspaceApprovedServices(intent *Node) ([]TaskCyberspaceApprovedService, bool) {
	if intent == nil {
		return nil, false
	}
	var payload struct {
		Source        string                      `json:"source"`
		ExecutionMode string                      `json:"execution_mode"`
		ScopeHost     string                      `json:"scope_host"`
		ServiceHints  []TaskCyberspaceServiceHint `json:"service_hints"`
	}
	if err := json.Unmarshal(intent.Payload, &payload); err != nil {
		return []TaskCyberspaceApprovedService{}, true
	}
	if payload.Source != "cyberspace_search" || payload.ExecutionMode != TaskCyberspaceExecutionApprovedServices {
		return nil, false
	}
	services := make(map[string]TaskCyberspaceApprovedService, len(payload.ServiceHints))
	scopeHost := normalizeTaskCyberspaceServiceHost(payload.ScopeHost)
	for _, hint := range payload.ServiceHints {
		host := normalizeTaskCyberspaceServiceHost(hint.Host)
		if host == "" {
			host = scopeHost
		}
		port, err := strconv.Atoi(strings.TrimSpace(hint.Port))
		if host == "" || err != nil || port < 1 || port > 65535 {
			return []TaskCyberspaceApprovedService{}, true
		}
		service := TaskCyberspaceApprovedService{
			Host:             host,
			Port:             port,
			HTTPHost:         normalizeTaskCyberspaceServiceHost(hint.HTTPHost),
			TLSMode:          strings.ToLower(strings.TrimSpace(hint.TLSMode)),
			TLSServerName:    normalizeTaskCyberspaceServiceHost(hint.TLSServerName),
			AllowInsecureTLS: hint.AllowInsecureTLS,
		}
		if service.TLSMode == "" {
			service.TLSMode = "auto"
		}
		if service.TLSMode != "auto" && service.TLSMode != "none" && service.TLSMode != "explicit" {
			return []TaskCyberspaceApprovedService{}, true
		}
		if service.TLSMode == "explicit" && service.TLSServerName == "" {
			return []TaskCyberspaceApprovedService{}, true
		}
		if service.TLSMode != "explicit" {
			service.TLSServerName = ""
		}
		if strings.TrimSpace(hint.ConnectAddress) != "" {
			ip := net.ParseIP(strings.TrimSpace(hint.ConnectAddress))
			if ip == nil {
				return []TaskCyberspaceApprovedService{}, true
			}
			service.ConnectAddress = ip.String()
		}
		protocol := strings.ToLower(strings.TrimSpace(hint.Protocol))
		if strings.Contains(protocol, "http") {
			if strings.Contains(protocol, "https") {
				service.Scheme = "https"
				if !addTaskCyberspaceService(services, taskCyberspaceServiceKey(host, port, service.Scheme), service) {
					return []TaskCyberspaceApprovedService{}, true
				}
			}
			if !strings.HasPrefix(protocol, "https") {
				service.Scheme = "http"
				if !addTaskCyberspaceService(services, taskCyberspaceServiceKey(host, port, service.Scheme), service) {
					return []TaskCyberspaceApprovedService{}, true
				}
			}
			continue
		}
		if protocol != "" {
			continue
		}
		if scheme, ok := cyberspaceHTTPHintScheme(port); ok {
			service.Scheme = scheme
			if !addTaskCyberspaceService(services, taskCyberspaceServiceKey(host, port, scheme), service) {
				return []TaskCyberspaceApprovedService{}, true
			}
		}
	}
	profiles := make([]TaskCyberspaceApprovedService, 0, len(services))
	for _, service := range services {
		profiles = append(profiles, service)
	}
	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].Host != profiles[j].Host {
			return profiles[i].Host < profiles[j].Host
		}
		if profiles[i].Port != profiles[j].Port {
			return profiles[i].Port < profiles[j].Port
		}
		return profiles[i].Scheme < profiles[j].Scheme
	})
	return profiles, true
}

func addTaskCyberspaceService(services map[string]TaskCyberspaceApprovedService, key string, service TaskCyberspaceApprovedService) bool {
	if existing, ok := services[key]; ok {
		if existing.ConnectAddress != "" && service.ConnectAddress != "" && existing.ConnectAddress != service.ConnectAddress {
			return false
		}
		if existing.ConnectAddress == "" && service.ConnectAddress != "" {
			existing.ConnectAddress = service.ConnectAddress
		}
		if existing.HTTPHost == "" {
			existing.HTTPHost = service.HTTPHost
		}
		if existing.TLSMode == "auto" && service.TLSMode != "auto" {
			existing.TLSMode = service.TLSMode
			existing.TLSServerName = service.TLSServerName
		}
		existing.AllowInsecureTLS = existing.AllowInsecureTLS || service.AllowInsecureTLS
		services[key] = existing
		return true
	}
	services[key] = service
	return true
}

func normalizeTaskCyberspaceServiceHost(host string) string {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return DomainKey(host)
}

func taskCyberspaceServiceKey(host string, port int, scheme string) string {
	return normalizeTaskCyberspaceServiceHost(host) + ":" + strconv.Itoa(port) + "/" + strings.ToLower(scheme)
}

func cyberspaceHTTPHintScheme(port int) (string, bool) {
	switch port {
	case 443, 8443, 9443:
		return "https", true
	case 80, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8888, 9000, 9090:
		return "http", true
	default:
		return "", false
	}
}
