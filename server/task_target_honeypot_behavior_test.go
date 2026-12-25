package server

import (
	"strings"
	"testing"
	"time"
)

func TestTargetHoneypotRelatedEndpointBehaviorComparesCompatibleHTTPExchanges(t *testing.T) {
	body := "same complete response"
	summary := targetHoneypotLLMSummary{
		HTTPExchangeAvailable: true,
		TargetURL:             "https://lab.invalid/health",
		RequestMethod:         "GET",
		ResponseStatus:        200,
		ResponseHeaders: map[string][]string{
			"Content-Type": {"application/json"},
			"Server":       {"example"},
		},
		ResponseBody: body,
	}
	related := []targetHoneypotRelatedEndpointObservation{
		{
			RiskID: 1, Port: 8080, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "http", RequestPath: "/health", RequestMethod: "get", HTTPStatus: 200,
				ResponseHeaderNames: []string{"server", "content-type"},
				ResponseBodySHA256:  targetHoneypotSHA256([]byte(body)),
			},
		},
		{
			RiskID: 2, Port: 8081, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "http", RequestPath: "/health?session", RequestMethod: "GET", HTTPStatus: 200,
				ResponseBodySHA256: targetHoneypotSHA256([]byte(body)),
			},
		},
		{
			RiskID: 3, Port: 8082, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "http", RequestPath: "/other", RequestMethod: "GET", HTTPStatus: 200,
				ResponseBodySHA256: targetHoneypotSHA256([]byte(body)),
			},
		},
	}

	behavior, err := targetHoneypotRelatedEndpointBehaviorForSummary(summary, related)
	if err != nil {
		t.Fatalf("compare related HTTP exchanges: %v", err)
	}
	if behavior == nil || behavior.ComparedHTTPExchangeCount != 1 ||
		behavior.MatchingHTTPResponseShapeCount != 1 || behavior.MatchingHTTPBodyCount != 1 {
		t.Fatalf("unexpected HTTP comparison: %+v", behavior)
	}
}

func TestTargetHoneypotRelatedEndpointBehaviorComparesServerHeaderAcrossPaths(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		TransportProtocol: "http", HTTPExchangeAvailable: true,
		TargetURL: "http://lab.invalid/current", RequestMethod: "GET", ResponseStatus: 200,
		ResponseHeaders: map[string][]string{"Server": {"LabRuntime/1.0"}},
	}
	related := []targetHoneypotRelatedEndpointObservation{
		{
			RiskID: 1, Port: 8080, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "http", RequestPath: "/login", RequestMethod: "GET", HTTPStatus: 200,
				ResponseHeaders: map[string][]string{"server": {"labruntime/1.0"}},
			},
		},
		{
			RiskID: 2, Port: 8081, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "http", RequestPath: "/admin", RequestMethod: "GET", HTTPStatus: 200,
				ResponseHeaders: map[string][]string{"Server": {"OtherServer/1.0"}},
			},
		},
	}

	behavior, err := targetHoneypotRelatedEndpointBehaviorForSummary(summary, related)
	if err != nil {
		t.Fatalf("compare Server headers across related HTTP endpoints: %v", err)
	}
	if behavior == nil || behavior.ComparedHTTPServerHeaderCount != 2 || behavior.MatchingHTTPServerHeaderCount != 1 {
		t.Fatalf("unexpected Server header comparison: %+v", behavior)
	}
}

func TestTargetHoneypotRelatedEndpointBehaviorSkipsTruncatedHTTPBodyMatch(t *testing.T) {
	body := "partial response"
	summary := targetHoneypotLLMSummary{
		HTTPExchangeAvailable: true, TargetURL: "http://lab.invalid/", RequestMethod: "GET",
		ResponseStatus: 200, ResponseHeaders: map[string][]string{"Server": {"example"}},
		ResponseBody: body, ResponseBodyTruncated: true,
	}
	related := []targetHoneypotRelatedEndpointObservation{{
		RiskID: 1, Port: 8080, Scheme: "http",
		Observation: targetHoneypotPriorObservation{
			TransportProtocol: "http", RequestPath: "/", RequestMethod: "GET", HTTPStatus: 200,
			ResponseHeaderNames: []string{"server"}, ResponseBodySHA256: targetHoneypotSHA256([]byte(body)),
		},
	}}

	behavior, err := targetHoneypotRelatedEndpointBehaviorForSummary(summary, related)
	if err != nil {
		t.Fatalf("compare truncated HTTP exchange: %v", err)
	}
	if behavior == nil || behavior.MatchingHTTPBodyCount != 0 || behavior.MatchingHTTPResponseShapeCount != 1 {
		t.Fatalf("truncated body was treated as a complete match: %+v", behavior)
	}
}

func TestTargetHoneypotRelatedEndpointBehaviorComparesSetCookieShapes(t *testing.T) {
	t.Parallel()
	summary := targetHoneypotLLMSummary{
		HTTPExchangeAvailable: true, TargetURL: "http://lab.invalid/health", RequestMethod: "GET",
		ResponseStatus: 200,
		ResponseHeaders: map[string][]string{
			"Set-Cookie": {"sid=abcdef0123456789abcdef0123456789; HttpOnly; Secure"},
		},
	}
	related := []targetHoneypotRelatedEndpointObservation{
		{
			RiskID: 1, Port: 8080, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "http", RequestPath: "/health", RequestMethod: "GET", HTTPStatus: 200,
				SetCookieShapes: targetHoneypotSetCookieShapes(map[string][]string{
					"Set-Cookie": {"sid=0123456789abcdef0123456789abcdef; Secure; HttpOnly"},
				}),
			},
		},
		{
			RiskID: 2, Port: 8081, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "http", RequestPath: "/health", RequestMethod: "GET", HTTPStatus: 200,
				SetCookieShapes: targetHoneypotSetCookieShapes(map[string][]string{
					"Set-Cookie": {"sid=0123456789abcdef0123456789abcdef; SameSite=Lax"},
				}),
			},
		},
	}
	behavior, err := targetHoneypotRelatedEndpointBehaviorForSummary(summary, related)
	if err != nil {
		t.Fatalf("compare related Set-Cookie shapes: %v", err)
	}
	if behavior == nil || behavior.ComparedHTTPExchangeCount != 2 ||
		behavior.ComparedSetCookieShapeCount != 2 || behavior.MatchingSetCookieShapeCount != 1 {
		t.Fatalf("unexpected Set-Cookie comparison: %+v", behavior)
	}
}

func TestTargetHoneypotRelatedEndpointBehaviorComparesTCPAndTLS(t *testing.T) {
	fingerprint := strings.Repeat("a", 64)
	response := []byte("banner response")
	applicationRequestSent := true
	noApplicationRequest := false
	summary := targetHoneypotLLMSummary{
		TCPProbeAvailable: true, TCPProbeKind: "auto", TCPApplicationRequestSent: &applicationRequestSent,
		TCPResponsePhase: "application_protocol", TCPResponse: string(response),
		TCPProbeTLS: &targetHoneypotTLSObservation{SHA256Fingerprint: fingerprint},
	}
	related := []targetHoneypotRelatedEndpointObservation{
		{
			RiskID: 1, Port: 7001, Scheme: "tcp",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "tcp", TCPProbeAvailable: true, TCPProbeKind: "auto",
				TCPApplicationRequestSent: &applicationRequestSent, TCPResponsePhase: "application_protocol",
				TCPResponseSHA256: targetHoneypotSHA256(response),
				TLS:               &targetHoneypotTLSObservation{SHA256Fingerprint: fingerprint},
			},
		},
		{
			RiskID: 2, Port: 7002, Scheme: "tcp",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "tcp", TCPProbeAvailable: true, TCPProbeKind: "auto",
				TCPApplicationRequestSent: &applicationRequestSent,
				TCPResponseSHA256:         targetHoneypotSHA256(response),
				TLS:                       &targetHoneypotTLSObservation{SHA256Fingerprint: strings.Repeat("b", 64)},
			},
		},
		{
			RiskID: 3, Port: 7003, Scheme: "tcp",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "tcp", TCPProbeAvailable: true, TCPProbeKind: "auto",
				TCPApplicationRequestSent: &applicationRequestSent, TCPResponsePhase: "application_protocol",
				TCPResponseSHA256: targetHoneypotSHA256(response), TCPResponseTruncated: true,
			},
		},
		{
			RiskID: 4, Port: 7004, Scheme: "tcp",
			Observation: targetHoneypotPriorObservation{
				TransportProtocol: "tcp", TCPProbeAvailable: true, TCPProbeKind: "auto",
				TCPApplicationRequestSent: &noApplicationRequest, TCPResponsePhase: "banner",
				TCPResponseSHA256: targetHoneypotSHA256(response),
			},
		},
	}

	behavior, err := targetHoneypotRelatedEndpointBehaviorForSummary(summary, related)
	if err != nil {
		t.Fatalf("compare related TCP and TLS observations: %v", err)
	}
	if behavior == nil || behavior.ComparedTCPProbeCount != 1 || behavior.MatchingTCPResponseCount != 1 ||
		behavior.ComparedTLSCertificateCount != 2 || behavior.MatchingTLSCertificateCount != 1 {
		t.Fatalf("unexpected TCP/TLS comparison: %+v", behavior)
	}
}

func TestValidateTargetHoneypotLLMSummaryRejectsImpossibleRelatedBehaviorCounts(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		TransportProtocol: "tcp", Port: 6379,
		SignalIDs: []string{"target_honeypot:service_observation"}, Confidence: "low", SignalHitCount: 1,
		RuleVersion: targetHoneypotLLMRuleVersion,
		RelatedEndpointObservations: []targetHoneypotRelatedEndpointObservation{{
			RiskID: 1, Port: 8080, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				AssessmentID: 2, ObservedAt: time.Now(), TransportProtocol: "http",
			},
		}},
		RelatedEndpointBehavior: &targetHoneypotRelatedEndpointBehavior{
			ComparedHTTPExchangeCount: 1, MatchingHTTPResponseShapeCount: 2,
			ComparedSetCookieShapeCount: 1, MatchingSetCookieShapeCount: 2,
		},
	}
	if err := validateTargetHoneypotLLMSummary(summary); err == nil {
		t.Fatal("accepted matching count greater than compared count")
	}
}

func TestValidateTargetHoneypotLLMSummaryRejectsImpossibleServerHeaderCounts(t *testing.T) {
	summary := targetHoneypotLLMSummary{
		TransportProtocol: "tcp", Port: 6379,
		SignalIDs: []string{"target_honeypot:service_observation"}, Confidence: "low", SignalHitCount: 1,
		RuleVersion: targetHoneypotLLMRuleVersion,
		RelatedEndpointObservations: []targetHoneypotRelatedEndpointObservation{{
			RiskID: 1, Port: 8080, Scheme: "http",
			Observation: targetHoneypotPriorObservation{
				AssessmentID: 2, ObservedAt: time.Now(), TransportProtocol: "http",
			},
		}},
		RelatedEndpointBehavior: &targetHoneypotRelatedEndpointBehavior{
			ComparedHTTPServerHeaderCount: 2, MatchingHTTPServerHeaderCount: 1,
		},
	}
	if err := validateTargetHoneypotLLMSummary(summary); err == nil {
		t.Fatal("accepted more compared Server headers than related endpoints")
	}
}
