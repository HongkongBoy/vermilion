package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxTargetHoneypotVerificationEvidenceInput  = 32 << 20
	maxTargetHoneypotVerificationEvidenceOutput = 24 << 10
	maxTargetHoneypotVerificationRelatedFacts   = 8
)

type targetHoneypotVerificationAssessment struct {
	TransportProtocol                    string                                      `json:"transport_protocol"`
	ApplicationProtocol                  string                                      `json:"application_protocol"`
	Port                                 int                                         `json:"port"`
	SignalIDs                            []string                                    `json:"signal_ids"`
	Confidence                           string                                      `json:"confidence"`
	SignalHitCount                       int                                         `json:"signal_hit_count"`
	IndependentSource                    bool                                        `json:"independent_source"`
	IntentID                             int64                                       `json:"intent_id"`
	ServiceType                          string                                      `json:"service_type"`
	ServiceName                          string                                      `json:"service_name"`
	PageTitle                            string                                      `json:"page_title"`
	Technologies                         []string                                    `json:"technologies"`
	HTTPExchangeAvailable                bool                                        `json:"http_exchange_available"`
	HTTPProbeAttempted                   bool                                        `json:"http_probe_attempted"`
	HTTPProbeFailed                      bool                                        `json:"http_probe_failed"`
	ResponseStatus                       int                                         `json:"response_status"`
	ResponseHeaders                      map[string][]string                         `json:"response_headers"`
	ResponseBody                         string                                      `json:"response_body"`
	ResponseBodyBase64                   string                                      `json:"response_body_base64"`
	ResponseBodyTruncated                bool                                        `json:"response_body_truncated"`
	TCPProbeAvailable                    bool                                        `json:"tcp_probe_available"`
	TCPProbeKind                         string                                      `json:"tcp_probe_kind"`
	TCPResponse                          string                                      `json:"tcp_response"`
	TCPResponseBase64                    string                                      `json:"tcp_response_base64"`
	TCPResponseHex                       string                                      `json:"tcp_response_hex"`
	TCPResponseTruncated                 bool                                        `json:"tcp_response_truncated"`
	TCPProbeError                        string                                      `json:"tcp_probe_error"`
	TCPProbeTLS                          *targetHoneypotVerificationTLS              `json:"tcp_probe_tls"`
	PriorObservations                    []targetHoneypotVerificationObservation     `json:"prior_observations"`
	PriorObservationsTruncated           bool                                        `json:"prior_observations_truncated"`
	RelatedEndpointBehavior              *targetHoneypotVerificationBehavior         `json:"related_endpoint_behavior"`
	RelatedEndpointObservations          []targetHoneypotVerificationRelatedEndpoint `json:"related_endpoint_observations"`
	RelatedEndpointObservationsTruncated bool                                        `json:"related_endpoint_observations_truncated"`
	RelatedFacts                         []targetHoneypotVerificationFact            `json:"related_facts,omitempty"`
	RelatedFactsTruncated                bool                                        `json:"related_facts_truncated,omitempty"`
	HostServiceProfile                   *targetHoneypotVerificationHostProfile      `json:"host_service_profile"`
}

type targetHoneypotVerificationFact struct {
	FactID          int64  `json:"fact_id"`
	IntentID        int64  `json:"intent_id"`
	IntentState     string `json:"intent_state,omitempty"`
	Port            int    `json:"port"`
	Scheme          string `json:"scheme"`
	ContextRelation string `json:"context_relation"`
	Confidence      string `json:"confidence,omitempty"`
	Summary         string `json:"summary"`
}

type targetHoneypotVerificationTLS struct {
	Version           string `json:"version"`
	CipherSuite       string `json:"cipher_suite"`
	ALPN              string `json:"alpn"`
	SHA256Fingerprint string `json:"sha256_fingerprint"`
}

type targetHoneypotVerificationBehavior struct {
	ComparedHTTPExchangeCount      int `json:"compared_http_exchange_count"`
	MatchingHTTPResponseShapeCount int `json:"matching_http_response_shape_count"`
	MatchingHTTPBodyCount          int `json:"matching_http_body_count"`
	ComparedSetCookieShapeCount    int `json:"compared_set_cookie_shape_count"`
	MatchingSetCookieShapeCount    int `json:"matching_set_cookie_shape_count"`
	ComparedTCPProbeCount          int `json:"compared_tcp_probe_count"`
	MatchingTCPResponseCount       int `json:"matching_tcp_response_count"`
	ComparedTLSCertificateCount    int `json:"compared_tls_certificate_count"`
	MatchingTLSCertificateCount    int `json:"matching_tls_certificate_count"`
}

type targetHoneypotVerificationObservation struct {
	AssessmentID          int64               `json:"assessment_id"`
	ObservedAt            time.Time           `json:"observed_at"`
	TransportProtocol     string              `json:"transport_protocol"`
	ApplicationProtocol   string              `json:"application_protocol"`
	SignalIDs             []string            `json:"signal_ids"`
	RequestPath           string              `json:"request_path"`
	RequestMethod         string              `json:"request_method"`
	HTTPStatus            int                 `json:"http_status"`
	ResponseHeaders       map[string][]string `json:"response_headers"`
	ResponseHeaderNames   []string            `json:"response_header_names"`
	SetCookieShapes       []string            `json:"set_cookie_shapes"`
	ResponseBody          string              `json:"response_body"`
	ResponseBodyBase64    string              `json:"response_body_base64"`
	ResponseBodySHA256    string              `json:"response_body_sha256"`
	ResponseBodyTruncated bool                `json:"response_body_truncated"`
	TCPProbeKind          string              `json:"tcp_probe_kind"`
	TCPProbeAvailable     bool                `json:"tcp_probe_available"`
	TCPResponse           string              `json:"tcp_response"`
	TCPResponseBase64     string              `json:"tcp_response_base64"`
	TCPResponseSHA256     string              `json:"tcp_response_sha256"`
	TCPResponseTruncated  bool                `json:"tcp_response_truncated"`
}

type targetHoneypotVerificationRelatedEndpoint struct {
	RiskID      int64                                 `json:"risk_id"`
	Port        int                                   `json:"port"`
	Scheme      string                                `json:"scheme"`
	ServiceType string                                `json:"service_type"`
	ServiceName string                                `json:"service_name"`
	Observation targetHoneypotVerificationObservation `json:"observation"`
}

type targetHoneypotVerificationHostProfile struct {
	EndpointCount          int            `json:"endpoint_count"`
	DistinctPortCount      int            `json:"distinct_port_count"`
	DistinctPageTitleCount int            `json:"distinct_page_title_count"`
	ProtocolCounts         map[string]int `json:"protocol_counts,omitempty"`
	ServiceTypeCounts      map[string]int `json:"service_type_counts,omitempty"`
	HTTPStatusCounts       map[int]int    `json:"http_status_counts,omitempty"`
	PageTitleSamples       []string       `json:"page_title_samples,omitempty"`
	ServiceNameSamples     []string       `json:"service_name_samples,omitempty"`
	SamplesTruncated       bool           `json:"samples_truncated,omitempty"`
}

func compactTargetHoneypotVerificationEvidence(raw []byte, riskID int64) ([]byte, error) {
	if riskID <= 0 || len(raw) == 0 || len(raw) > maxTargetHoneypotVerificationEvidenceInput {
		return nil, fmt.Errorf("蜜罐核验证据输入无效")
	}
	var assessment targetHoneypotVerificationAssessment
	if err := json.Unmarshal(raw, &assessment); err != nil {
		return nil, fmt.Errorf("解析已保存的蜜罐评估证据失败: %w", err)
	}
	if assessment.Port < 1 || assessment.Port > 65535 ||
		(assessment.TransportProtocol != "http" && assessment.TransportProtocol != "https" && assessment.TransportProtocol != "tcp") {
		return nil, fmt.Errorf("已保存的蜜罐评估证据端点无效")
	}
	assessment.SignalIDs = compactVerificationStrings(assessment.SignalIDs, 16, 64)
	assessment.ServiceType = limitVerificationText(assessment.ServiceType, 128)
	assessment.ServiceName = limitVerificationText(assessment.ServiceName, 256)
	assessment.PageTitle = limitVerificationText(assessment.PageTitle, 256)
	assessment.Technologies = compactVerificationStrings(assessment.Technologies, 16, 128)
	assessment.ResponseHeaders = compactVerificationHeadersWithLimits(assessment.ResponseHeaders, 8, 1, 128)
	assessment.ResponseBody = limitVerificationText(assessment.ResponseBody, 1536)
	assessment.ResponseBodyBase64 = limitVerificationText(assessment.ResponseBodyBase64, 1536)
	assessment.TCPProbeKind = limitVerificationText(assessment.TCPProbeKind, 64)
	assessment.TCPResponse = limitVerificationText(assessment.TCPResponse, 768)
	assessment.TCPResponseBase64 = limitVerificationText(assessment.TCPResponseBase64, 768)
	assessment.TCPResponseHex = limitVerificationText(assessment.TCPResponseHex, 768)
	assessment.TCPProbeError = limitVerificationText(assessment.TCPProbeError, 256)
	if assessment.TCPProbeTLS != nil {
		assessment.TCPProbeTLS.Version = limitVerificationText(assessment.TCPProbeTLS.Version, 64)
		assessment.TCPProbeTLS.CipherSuite = limitVerificationText(assessment.TCPProbeTLS.CipherSuite, 128)
		assessment.TCPProbeTLS.ALPN = limitVerificationText(assessment.TCPProbeTLS.ALPN, 64)
		assessment.TCPProbeTLS.SHA256Fingerprint = limitVerificationText(assessment.TCPProbeTLS.SHA256Fingerprint, 128)
	}
	if len(assessment.PriorObservations) > 2 {
		assessment.PriorObservations = assessment.PriorObservations[:2]
		assessment.PriorObservationsTruncated = true
	}
	for i := range assessment.PriorObservations {
		compactVerificationObservation(&assessment.PriorObservations[i], false)
	}
	if len(assessment.RelatedEndpointObservations) > 4 {
		assessment.RelatedEndpointObservations = assessment.RelatedEndpointObservations[:4]
		assessment.RelatedEndpointObservationsTruncated = true
	}
	for i := range assessment.RelatedEndpointObservations {
		related := &assessment.RelatedEndpointObservations[i]
		related.ServiceType = limitVerificationText(related.ServiceType, 128)
		related.ServiceName = limitVerificationText(related.ServiceName, 256)
		compactVerificationObservation(&related.Observation, true)
	}
	assessment.RelatedFacts, assessment.RelatedFactsTruncated = compactTargetHoneypotVerificationFacts(
		assessment.RelatedFacts, assessment.Port, assessment.TransportProtocol,
	)
	if assessment.HostServiceProfile != nil {
		profile := assessment.HostServiceProfile
		profile.ProtocolCounts = compactVerificationCounts(profile.ProtocolCounts, 8)
		profile.ServiceTypeCounts = compactVerificationCounts(profile.ServiceTypeCounts, 8)
		profile.HTTPStatusCounts = compactVerificationStatusCounts(profile.HTTPStatusCounts, 16)
		profile.PageTitleSamples = compactVerificationStrings(profile.PageTitleSamples, 4, 96)
		profile.ServiceNameSamples = compactVerificationStrings(profile.ServiceNameSamples, 4, 96)
	}
	encoded, err := json.Marshal(struct {
		RiskID   int64                                `json:"risk_id"`
		Evidence targetHoneypotVerificationAssessment `json:"evidence"`
	}{RiskID: riskID, Evidence: assessment})
	if err != nil {
		return nil, fmt.Errorf("编码蜜罐核验证据失败: %w", err)
	}
	if len(encoded) > maxTargetHoneypotVerificationEvidenceOutput {
		return nil, fmt.Errorf("蜜罐核验证据超过提示词上限")
	}
	return encoded, nil
}

func compactTargetHoneypotVerificationFacts(facts []targetHoneypotVerificationFact, port int, scheme string) ([]targetHoneypotVerificationFact, bool) {
	compacted := make([]targetHoneypotVerificationFact, 0, min(len(facts), maxTargetHoneypotVerificationRelatedFacts))
	truncated := false
	for _, fact := range facts {
		if fact.FactID <= 0 || fact.IntentID <= 0 || fact.Port != port || fact.Scheme != scheme || fact.ContextRelation != "same_endpoint_port" {
			continue
		}
		fact.Summary = limitVerificationText(fact.Summary, 512)
		if strings.TrimSpace(fact.Summary) == "" {
			continue
		}
		fact.IntentState = limitVerificationText(fact.IntentState, 32)
		if fact.Confidence != "observed" && fact.Confidence != "inferred" {
			fact.Confidence = ""
		}
		if len(compacted) == maxTargetHoneypotVerificationRelatedFacts {
			truncated = true
			continue
		}
		compacted = append(compacted, fact)
	}
	return compacted, truncated
}

func compactVerificationHeaders(headers map[string][]string) map[string][]string {
	return compactVerificationHeadersWithLimits(headers, 8, 1, 128)
}

func compactVerificationHeadersWithLimits(headers map[string][]string, maxHeaders, maxValues, valueBytes int) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string][]string)
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		values := headers[name]
		key := strings.ToLower(strings.TrimSpace(name))
		switch key {
		case "cookie", "set-cookie", "authorization", "proxy-authorization":
			continue
		}
		key = limitVerificationText(key, 128)
		if key == "" || len(out) >= maxHeaders {
			continue
		}
		if len(values) > maxValues {
			values = values[:maxValues]
		}
		for i := range values {
			values[i] = limitVerificationText(values[i], valueBytes)
		}
		out[key] = values
	}
	return out
}

func compactVerificationObservation(observation *targetHoneypotVerificationObservation, relatedEndpoint bool) {
	observation.TransportProtocol = limitVerificationText(observation.TransportProtocol, 16)
	observation.ApplicationProtocol = limitVerificationText(observation.ApplicationProtocol, 64)
	observation.SignalIDs = compactVerificationStrings(observation.SignalIDs, 8, 64)
	observation.RequestPath = limitVerificationText(observation.RequestPath, 256)
	observation.RequestMethod = limitVerificationText(observation.RequestMethod, 16)
	observation.ResponseHeaderNames = compactVerificationStrings(observation.ResponseHeaderNames, 8, 96)
	observation.SetCookieShapes = compactVerificationStrings(observation.SetCookieShapes, 4, 96)
	observation.ResponseBody = limitVerificationText(observation.ResponseBody, 384)
	observation.ResponseBodyBase64 = limitVerificationText(observation.ResponseBodyBase64, 512)
	observation.ResponseBodySHA256 = limitVerificationText(observation.ResponseBodySHA256, 64)
	observation.TCPProbeKind = limitVerificationText(observation.TCPProbeKind, 32)
	observation.TCPResponse = limitVerificationText(observation.TCPResponse, 256)
	observation.TCPResponseBase64 = limitVerificationText(observation.TCPResponseBase64, 256)
	observation.TCPResponseSHA256 = limitVerificationText(observation.TCPResponseSHA256, 64)
	if relatedEndpoint {
		observation.ResponseHeaders = nil
		observation.ResponseBody = ""
		observation.ResponseBodyBase64 = ""
		observation.TCPResponse = ""
		observation.TCPResponseBase64 = ""
	} else {
		observation.ResponseHeaders = compactVerificationHeadersWithLimits(observation.ResponseHeaders, 4, 1, 96)
	}
}

func compactVerificationStrings(values []string, count, textBytes int) []string {
	if len(values) > count {
		values = values[:count]
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = limitVerificationText(value, textBytes)
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

func compactVerificationCounts(values map[string]int, count int) map[string]int {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]int)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := values[key]
		if len(out) >= count {
			break
		}
		key = limitVerificationText(key, 128)
		if key != "" && value >= 0 {
			out[key] = value
		}
	}
	return out
}

func compactVerificationStatusCounts(values map[int]int, count int) map[int]int {
	if len(values) == 0 {
		return nil
	}
	out := make(map[int]int)
	keys := make([]int, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Ints(keys)
	for _, key := range keys {
		value := values[key]
		if len(out) >= count {
			break
		}
		if key >= 0 && key <= 999 && value >= 0 {
			out[key] = value
		}
	}
	return out
}

func limitVerificationText(value string, maxBytes int) string {
	value = strings.ToValidUTF8(value, "�")
	if len(value) <= maxBytes {
		return value
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end] + "…[截断]"
}
