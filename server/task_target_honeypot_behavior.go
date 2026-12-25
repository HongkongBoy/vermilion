package server

import (
	"sort"
	"strings"
)

func targetHoneypotRelatedEndpointBehaviorForSummary(
	summary targetHoneypotLLMSummary,
	related []targetHoneypotRelatedEndpointObservation,
) (*targetHoneypotRelatedEndpointBehavior, error) {
	if len(related) == 0 {
		return nil, nil
	}
	behavior := &targetHoneypotRelatedEndpointBehavior{}
	currentServerHeaderValues := targetHoneypotHeaderValueSet(summary.ResponseHeaders, "server")
	if summary.HTTPExchangeAvailable && (summary.TransportProtocol == "http" || summary.TransportProtocol == "https") &&
		len(currentServerHeaderValues) > 0 {
		for _, endpoint := range related {
			observation := endpoint.Observation
			if observation.TransportProtocol != "http" && observation.TransportProtocol != "https" {
				continue
			}
			peerValues := targetHoneypotHeaderValueSet(observation.ResponseHeaders, "server")
			if len(peerValues) == 0 {
				continue
			}
			behavior.ComparedHTTPServerHeaderCount++
			for value := range currentServerHeaderValues {
				if _, matched := peerValues[value]; matched {
					behavior.MatchingHTTPServerHeaderCount++
					break
				}
			}
		}
	}

	currentMethod := strings.ToUpper(strings.TrimSpace(summary.RequestMethod))
	currentPath := targetHoneypotPriorRequestPath(summary.TargetURL)
	currentHeaderNames := targetHoneypotNormalizedHeaderNamesFromMap(summary.ResponseHeaders)
	currentSetCookieShapes := targetHoneypotSetCookieShapes(summary.ResponseHeaders)
	currentBodyHash := ""
	// Historical query values are intentionally omitted, so query-bearing paths cannot be compared losslessly.
	if summary.HTTPExchangeAvailable && currentMethod != "" && currentPath != "" &&
		!strings.Contains(currentPath, "?") && summary.ResponseStatus > 0 {
		if !summary.ResponseBodyTruncated {
			body, err := targetHoneypotDecodeBody(summary.ResponseBody, summary.ResponseBodyBase64)
			if err != nil {
				return nil, errTargetHoneypotLLMInvalidOutput
			}
			if len(body) > 0 {
				currentBodyHash = targetHoneypotSHA256(body)
			}
		}
		for _, endpoint := range related {
			observation := endpoint.Observation
			peerMethod := strings.ToUpper(strings.TrimSpace(observation.RequestMethod))
			if (observation.TransportProtocol != "http" && observation.TransportProtocol != "https") ||
				peerMethod == "" || peerMethod != currentMethod || observation.HTTPStatus == 0 ||
				observation.RequestPath == "" || strings.Contains(observation.RequestPath, "?") ||
				observation.RequestPath != currentPath {
				continue
			}
			behavior.ComparedHTTPExchangeCount++
			peerHeaderNames := targetHoneypotNormalizedHeaderNames(observation.ResponseHeaderNames)
			if len(peerHeaderNames) == 0 {
				peerHeaderNames = targetHoneypotNormalizedHeaderNamesFromMap(observation.ResponseHeaders)
			}
			if observation.HTTPStatus == summary.ResponseStatus && len(currentHeaderNames) > 0 &&
				slicesEqualStrings(currentHeaderNames, peerHeaderNames) {
				behavior.MatchingHTTPResponseShapeCount++
			}
			if currentBodyHash != "" && !observation.ResponseBodyTruncated &&
				validTargetHoneypotSHA256(observation.ResponseBodySHA256) &&
				strings.EqualFold(currentBodyHash, observation.ResponseBodySHA256) {
				behavior.MatchingHTTPBodyCount++
			}
			if len(currentSetCookieShapes) > 0 && len(observation.SetCookieShapes) > 0 {
				behavior.ComparedSetCookieShapeCount++
				if targetHoneypotStringSlicesOverlap(currentSetCookieShapes, observation.SetCookieShapes) {
					behavior.MatchingSetCookieShapeCount++
				}
			}
		}
	}

	currentTCPKind := strings.ToLower(strings.TrimSpace(summary.TCPProbeKind))
	if summary.TCPProbeAvailable && currentTCPKind != "" {
		requestStateMatches := func(left, right *bool) bool {
			return left == nil && right == nil || left != nil && right != nil && *left == *right
		}
		currentTCPHash := ""
		if !summary.TCPResponseTruncated {
			response, err := targetHoneypotDecodeBody(summary.TCPResponse, summary.TCPResponseBase64)
			if err != nil {
				return nil, errTargetHoneypotLLMInvalidOutput
			}
			if len(response) > 0 {
				currentTCPHash = targetHoneypotSHA256(response)
			}
		}
		for _, endpoint := range related {
			observation := endpoint.Observation
			if !observation.TCPProbeAvailable || strings.ToLower(strings.TrimSpace(observation.TCPProbeKind)) != currentTCPKind ||
				strings.ToLower(strings.TrimSpace(observation.TCPProbeApplicationProtocol)) != strings.ToLower(strings.TrimSpace(summary.TCPProbeApplicationProtocol)) ||
				!requestStateMatches(summary.TCPApplicationRequestSent, observation.TCPApplicationRequestSent) ||
				!targetHoneypotTCPResponsePhaseMatches(summary.TCPResponsePhase, observation.TCPResponsePhase) ||
				currentTCPHash == "" || observation.TCPResponseTruncated || !validTargetHoneypotSHA256(observation.TCPResponseSHA256) {
				continue
			}
			behavior.ComparedTCPProbeCount++
			if strings.EqualFold(currentTCPHash, observation.TCPResponseSHA256) {
				behavior.MatchingTCPResponseCount++
			}
		}
	}

	if summary.TCPProbeTLS != nil && validTargetHoneypotSHA256(summary.TCPProbeTLS.SHA256Fingerprint) {
		currentFingerprint := strings.TrimSpace(summary.TCPProbeTLS.SHA256Fingerprint)
		for _, endpoint := range related {
			observation := endpoint.Observation
			if observation.TLS == nil || !validTargetHoneypotSHA256(observation.TLS.SHA256Fingerprint) {
				continue
			}
			behavior.ComparedTLSCertificateCount++
			if strings.EqualFold(currentFingerprint, strings.TrimSpace(observation.TLS.SHA256Fingerprint)) {
				behavior.MatchingTLSCertificateCount++
			}
		}
	}

	if behavior.ComparedHTTPExchangeCount+behavior.ComparedHTTPServerHeaderCount+behavior.ComparedTCPProbeCount+behavior.ComparedTLSCertificateCount == 0 {
		return nil, nil
	}
	return behavior, nil
}

func targetHoneypotHeaderValueSet(headers map[string][]string, headerName string) map[string]struct{} {
	values := make(map[string]struct{})
	for name, rawValues := range headers {
		if !strings.EqualFold(strings.TrimSpace(name), headerName) {
			continue
		}
		for _, rawValue := range rawValues {
			value := strings.ToLower(strings.TrimSpace(rawValue))
			if value != "" && len(value) <= 256 {
				values[value] = struct{}{}
			}
		}
	}
	return values
}

func targetHoneypotStringSlicesOverlap(left, right []string) bool {
	seen := make(map[string]struct{}, len(left))
	for _, value := range left {
		seen[value] = struct{}{}
	}
	for _, value := range right {
		if _, exists := seen[value]; exists {
			return true
		}
	}
	return false
}

func targetHoneypotNormalizedHeaderNamesFromMap(headers map[string][]string) []string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	return targetHoneypotNormalizedHeaderNames(names)
}

func targetHoneypotNormalizedHeaderNames(names []string) []string {
	unique := make(map[string]struct{}, len(names))
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			unique[name] = struct{}{}
		}
	}
	result := make([]string, 0, len(unique))
	for name := range unique {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func slicesEqualStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
