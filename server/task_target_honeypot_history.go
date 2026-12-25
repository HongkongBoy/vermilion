package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wpsec/ARTEX-local/db"
)

func targetHoneypotPriorObservationsFromHistory(items []db.TaskTargetHoneypotLLMAssessmentHistoryItem) ([]targetHoneypotPriorObservation, bool, bool) {
	truncated := len(items) >= targetHoneypotLLMPriorFetchLimit
	result := make([]targetHoneypotPriorObservation, 0, min(len(items), targetHoneypotLLMPriorObservationLimit))
	seen := make(map[string]struct{}, len(items))
	historyUnavailable := false
	for _, item := range items {
		var previous targetHoneypotLLMSummary
		if len(item.AssessmentInput) == 0 || json.Unmarshal(item.AssessmentInput, &previous) != nil {
			historyUnavailable = true
			continue
		}
		if !previous.HTTPExchangeAvailable && !previous.HTTPProbeAttempted && !previous.TCPProbeAvailable {
			continue
		}
		observation, fingerprint, err := targetHoneypotPriorObservationFromAssessment(item.ID, item.CreatedAt, previous)
		if err != nil {
			historyUnavailable = true
			continue
		}
		if _, exists := seen[fingerprint]; exists {
			continue
		}
		seen[fingerprint] = struct{}{}
		if len(result) == targetHoneypotLLMPriorObservationLimit {
			truncated = true
			continue
		}
		result = append(result, observation)
	}
	return result, truncated, historyUnavailable
}

func targetHoneypotRelatedEndpointObservationsFromHistory(items []db.TaskTargetHoneypotRelatedAssessmentHistoryItem) ([]targetHoneypotRelatedEndpointObservation, bool, bool) {
	truncated := len(items) >= targetHoneypotLLMRelatedEndpointObservationFetchLimit
	result := make([]targetHoneypotRelatedEndpointObservation, 0, min(len(items), targetHoneypotLLMRelatedEndpointObservationLimit))
	seenAssessments := make(map[int64]struct{}, len(items))
	type endpointKey struct {
		port                int
		scheme              string
		applicationProtocol string
		tcpProbeProtocol    string
	}
	seenEndpoints := make(map[endpointKey]struct{}, len(items))
	historyUnavailable := false
	for _, item := range items {
		if item.RiskID <= 0 || item.AssessmentID <= 0 || item.Port < 1 || item.Port > 65535 ||
			(item.Scheme != "http" && item.Scheme != "https" && item.Scheme != "tcp") || item.CreatedAt.IsZero() {
			historyUnavailable = true
			continue
		}
		if _, exists := seenAssessments[item.AssessmentID]; exists {
			historyUnavailable = true
			continue
		}
		seenAssessments[item.AssessmentID] = struct{}{}

		var previous targetHoneypotLLMSummary
		if len(item.Input) == 0 || json.Unmarshal(item.Input, &previous) != nil ||
			previous.TransportProtocol != item.Scheme || previous.Port != item.Port ||
			previous.ApplicationProtocol != item.ApplicationProtocol {
			historyUnavailable = true
			continue
		}
		hasDirectExchange := previous.HTTPExchangeAvailable || previous.TCPProbeAvailable &&
			(strings.TrimSpace(previous.TCPResponse) != "" || strings.TrimSpace(previous.TCPResponseBase64) != "")
		if !hasDirectExchange {
			continue
		}
		observation, _, err := targetHoneypotPriorObservationFromAssessment(item.AssessmentID, item.CreatedAt, previous)
		if err != nil || validateTargetHoneypotPriorObservation(observation) != nil {
			historyUnavailable = true
			continue
		}
		key := endpointKey{
			port: item.Port, scheme: item.Scheme,
			applicationProtocol: strings.ToLower(strings.TrimSpace(item.ApplicationProtocol)),
			tcpProbeProtocol:    strings.ToLower(strings.TrimSpace(previous.TCPProbeApplicationProtocol)),
		}
		if _, exists := seenEndpoints[key]; exists {
			truncated = true
			continue
		}
		seenEndpoints[key] = struct{}{}
		if len(result) == targetHoneypotLLMRelatedEndpointObservationLimit {
			truncated = true
			continue
		}
		result = append(result, targetHoneypotRelatedEndpointObservation{
			RiskID: item.RiskID, Port: item.Port, Scheme: item.Scheme,
			ServiceType: targetHoneypotLLMText(item.ServiceType, 32),
			ServiceName: targetHoneypotLLMText(item.ServiceName, 64),
			Observation: observation,
		})
	}
	return result, truncated, historyUnavailable
}

func targetHoneypotPriorObservationFromAssessment(id int64, createdAt time.Time, previous targetHoneypotLLMSummary) (targetHoneypotPriorObservation, string, error) {
	if id <= 0 || createdAt.IsZero() ||
		(previous.TransportProtocol != "http" && previous.TransportProtocol != "https" && previous.TransportProtocol != "tcp") {
		return targetHoneypotPriorObservation{}, "", errTargetHoneypotLLMInvalidOutput
	}
	observation := targetHoneypotPriorObservation{
		AssessmentID: id, ObservedAt: createdAt.UTC(),
		TransportProtocol:           previous.TransportProtocol,
		ApplicationProtocol:         targetHoneypotLLMText(previous.ApplicationProtocol, 64),
		SignalIDs:                   targetHoneypotLLMTextList(previous.SignalIDs, 8, 64),
		RequestMethod:               targetHoneypotLLMText(previous.RequestMethod, 16),
		HTTPStatus:                  previous.ResponseStatus,
		HTTPProbeAttempted:          previous.HTTPProbeAttempted,
		HTTPProbeFailed:             previous.HTTPProbeFailed,
		TCPProbeAvailable:           previous.TCPProbeAvailable,
		TCPProbeKind:                targetHoneypotLLMText(previous.TCPProbeKind, 16),
		TCPApplicationRequestSent:   previous.TCPApplicationRequestSent,
		TCPResponsePhase:            previous.TCPResponsePhase,
		TCPResponseTermination:      previous.TCPResponseTermination,
		TCPProbeTiming:              previous.TCPProbeTiming,
		TCPProbeErrorPresent:        strings.TrimSpace(previous.TCPProbeError) != "",
		ResponseBodyTruncated:       previous.ResponseBodyTruncated,
		TCPResponseTruncated:        previous.TCPResponseTruncated,
		TCPProbeApplicationProtocol: targetHoneypotLLMText(previous.TCPProbeApplicationProtocol, 32),
	}
	if previous.HTTPExchangeAvailable || previous.TargetURL != "" {
		observation.RequestPath = targetHoneypotPriorRequestPath(previous.TargetURL)
		observation.TargetURLHash = targetHoneypotSHA256([]byte(previous.TargetURL))
		observation.ResponseHeaderNames = targetHoneypotPriorHeaderNames(previous.ResponseHeaders)
		observation.SetCookieShapes = targetHoneypotSetCookieShapes(previous.ResponseHeaders)
		observation.ResponseHeaders, observation.ResponseHeaderValueHashes = targetHoneypotPriorHeaders(previous.ResponseHeaders)
		body, err := targetHoneypotDecodeBody(previous.ResponseBody, previous.ResponseBodyBase64)
		if err != nil {
			return targetHoneypotPriorObservation{}, "", err
		}
		if len(body) > 0 {
			observation.ResponseBodySHA256 = targetHoneypotSHA256(body)
			observation.ResponseBody, observation.ResponseBodyBase64, observation.ResponseBodyTruncated = targetHoneypotPriorBody(body, targetHoneypotLLMPriorBodyLimit)
			observation.ResponseBodyTruncated = observation.ResponseBodyTruncated || previous.ResponseBodyTruncated
		}
	}
	if previous.TCPProbeAvailable {
		response, err := targetHoneypotDecodeBody(previous.TCPResponse, previous.TCPResponseBase64)
		if err != nil {
			return targetHoneypotPriorObservation{}, "", err
		}
		if len(response) > 0 {
			observation.TCPResponseSHA256 = targetHoneypotSHA256(response)
			observation.TCPResponse, observation.TCPResponseBase64, observation.TCPResponseTruncated = targetHoneypotPriorBody(response, targetHoneypotLLMPriorTCPBodyLimit)
			observation.TCPResponseTruncated = observation.TCPResponseTruncated || previous.TCPResponseTruncated
		}
		if previous.TCPProbeTLS != nil {
			tlsInfo := *previous.TCPProbeTLS
			tlsInfo.Version = targetHoneypotLLMText(tlsInfo.Version, 32)
			tlsInfo.CipherSuite = targetHoneypotLLMText(tlsInfo.CipherSuite, 128)
			tlsInfo.ALPN = targetHoneypotLLMText(tlsInfo.ALPN, 128)
			tlsInfo.Subject = targetHoneypotLLMText(tlsInfo.Subject, 256)
			tlsInfo.Issuer = targetHoneypotLLMText(tlsInfo.Issuer, 256)
			tlsInfo.DNSNames = targetHoneypotLLMTextList(tlsInfo.DNSNames, 8, 253)
			tlsInfo.NotBefore = targetHoneypotLLMText(tlsInfo.NotBefore, 64)
			tlsInfo.NotAfter = targetHoneypotLLMText(tlsInfo.NotAfter, 64)
			tlsInfo.SHA256Fingerprint = targetHoneypotLLMText(tlsInfo.SHA256Fingerprint, 64)
			observation.TLS = &tlsInfo
		}
	}
	fingerprintInput := struct {
		TransportProtocol           string
		ApplicationProtocol         string
		RequestPath                 string
		RequestMethod               string
		HTTPStatus                  int
		ResponseHeaderNames         []string
		SetCookieShapes             []string
		ResponseHeaders             map[string][]string
		HeaderValueHashes           map[string][]string
		ResponseBodySHA256          string
		TCPProbeKind                string
		TCPProbeApplicationProtocol string
		TCPApplicationRequestSent   *bool
		TCPResponsePhase            string
		TCPResponseTermination      string
		TCPResponseSHA256           string
		TLS                         *targetHoneypotTLSObservation
	}{
		observation.TransportProtocol, observation.ApplicationProtocol,
		observation.RequestPath, observation.RequestMethod,
		observation.HTTPStatus, observation.ResponseHeaderNames, observation.SetCookieShapes, observation.ResponseHeaders,
		observation.ResponseHeaderValueHashes, observation.ResponseBodySHA256,
		observation.TCPProbeKind, observation.TCPProbeApplicationProtocol, observation.TCPApplicationRequestSent,
		observation.TCPResponsePhase, observation.TCPResponseTermination, observation.TCPResponseSHA256, observation.TLS,
	}
	encoded, err := json.Marshal(fingerprintInput)
	if err != nil {
		return targetHoneypotPriorObservation{}, "", err
	}
	return observation, targetHoneypotSHA256(encoded), nil
}

func targetHoneypotPriorRequestPath(rawURL string) string {
	target, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || target == nil {
		return ""
	}
	path := target.EscapedPath()
	if path == "" {
		path = "/"
	}
	keys := make([]string, 0, len(target.Query()))
	for key := range target.Query() {
		keys = append(keys, targetHoneypotLLMText(key, 64))
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		path += "?" + strings.Join(keys[:min(len(keys), 16)], "&")
	}
	return targetHoneypotLLMText(path, 512)
}

func targetHoneypotPriorHeaderNames(headers map[string][]string) []string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		name = targetHoneypotLLMText(name, 64)
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > 64 {
		names = names[:64]
	}
	return names
}

func targetHoneypotPriorHeaders(headers map[string][]string) (map[string][]string, map[string][]string) {
	if len(headers) == 0 {
		return nil, nil
	}
	safe := targetHoneypotReviewedHeaders(headers)
	if safe == nil {
		safe = make(map[string][]string)
	}
	hashes := make(map[string][]string)
	for name, values := range headers {
		if !sensitiveDeliveryField(name) && !strings.EqualFold(name, "set-cookie") && !strings.EqualFold(name, "location") && !strings.EqualFold(name, "content-location") {
			continue
		}
		key := targetHoneypotLLMText(name, 64)
		if key == "" || len(hashes) >= 16 {
			continue
		}
		for _, value := range targetHoneypotLLMTextList(values, 4, 4096) {
			hashes[key] = append(hashes[key], targetHoneypotSHA256([]byte(value)))
		}
	}
	for name, values := range headers {
		if !strings.EqualFold(name, "location") && !strings.EqualFold(name, "content-location") {
			continue
		}
		key := http.CanonicalHeaderKey(targetHoneypotLLMText(name, 64))
		for _, value := range values[:min(len(values), 4)] {
			if safeValue := targetHoneypotPriorLocation(value); safeValue != "" {
				safe[key] = append(safe[key], safeValue)
			}
		}
	}
	return safe, hashes
}

func targetHoneypotPriorLocation(raw string) string {
	target, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || target == nil {
		return ""
	}
	target.User = nil
	target.RawQuery = ""
	target.ForceQuery = false
	target.Fragment = ""
	target.RawFragment = ""
	if target.Scheme == "" && target.Host == "" {
		return targetHoneypotLLMText(target.EscapedPath(), 512)
	}
	return targetHoneypotLLMText(target.String(), 512)
}

func targetHoneypotDecodeBody(text, encoded string) ([]byte, error) {
	if encoded == "" {
		return []byte(text), nil
	}
	body, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	return body, nil
}

func targetHoneypotPriorBody(body []byte, limit int) (string, string, bool) {
	truncated := len(body) > limit
	if truncated {
		body = body[:limit]
	}
	if utf8.Valid(body) {
		return targetHoneypotUTF8Prefix(string(body), limit), "", truncated
	}
	return "", base64.StdEncoding.EncodeToString(body), truncated
}

func targetHoneypotSHA256(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func validTargetHoneypotSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validateTargetHoneypotPriorObservation(observation targetHoneypotPriorObservation) error {
	if observation.AssessmentID <= 0 || observation.ObservedAt.IsZero() ||
		(observation.TransportProtocol != "http" && observation.TransportProtocol != "https" && observation.TransportProtocol != "tcp") ||
		!validTargetHoneypotLLMApplicationProtocol(observation.ApplicationProtocol) ||
		!validTargetHoneypotLLMApplicationProtocol(observation.TCPProbeApplicationProtocol) ||
		len(observation.SignalIDs) > 8 || len(observation.RequestPath) > 512 || len(observation.RequestMethod) > 16 ||
		observation.HTTPStatus < 0 || observation.HTTPStatus > 999 || len(observation.ResponseHeaderNames) > 64 ||
		len(observation.SetCookieShapes) > targetHoneypotSetCookieLimit ||
		len(observation.ResponseHeaders) > 16 || len(observation.ResponseHeaderValueHashes) > 16 ||
		len(observation.ResponseBody) > targetHoneypotLLMPriorBodyLimit ||
		len(observation.ResponseBodyBase64) > base64.StdEncoding.EncodedLen(targetHoneypotLLMPriorBodyLimit) ||
		len(observation.TCPResponse) > targetHoneypotLLMPriorTCPBodyLimit ||
		len(observation.TCPResponseBase64) > base64.StdEncoding.EncodedLen(targetHoneypotLLMPriorTCPBodyLimit) ||
		(observation.HTTPProbeFailed && !observation.HTTPProbeAttempted) ||
		(observation.ResponseBody != "" && observation.ResponseBodyBase64 != "") ||
		(observation.TCPResponse != "" && observation.TCPResponseBase64 != "") ||
		(observation.TargetURLHash != "" && !validTargetHoneypotSHA256(observation.TargetURLHash)) ||
		(observation.ResponseBodySHA256 != "" && !validTargetHoneypotSHA256(observation.ResponseBodySHA256)) ||
		(observation.TCPResponseSHA256 != "" && !validTargetHoneypotSHA256(observation.TCPResponseSHA256)) {
		return errTargetHoneypotLLMInvalidOutput
	}
	for _, signalID := range observation.SignalIDs {
		if !validTargetHoneypotLLMSignalID(signalID) {
			return errTargetHoneypotLLMInvalidOutput
		}
	}
	if len(observation.SetCookieShapes) > 0 && observation.TransportProtocol != "http" && observation.TransportProtocol != "https" {
		return errTargetHoneypotLLMInvalidOutput
	}
	for _, shape := range observation.SetCookieShapes {
		if !validTargetHoneypotSetCookieShape(shape) {
			return errTargetHoneypotLLMInvalidOutput
		}
	}
	for _, name := range observation.ResponseHeaderNames {
		if name == "" || len(name) > 64 {
			return errTargetHoneypotLLMInvalidOutput
		}
	}
	for name, values := range observation.ResponseHeaders {
		if name == "" || len(name) > 64 || len(values) > 4 {
			return errTargetHoneypotLLMInvalidOutput
		}
		for _, value := range values {
			if len([]rune(value)) > 256 {
				return errTargetHoneypotLLMInvalidOutput
			}
		}
	}
	for name, values := range observation.ResponseHeaderValueHashes {
		if name == "" || len(name) > 64 || len(values) > 4 {
			return errTargetHoneypotLLMInvalidOutput
		}
		for _, value := range values {
			if !validTargetHoneypotSHA256(value) {
				return errTargetHoneypotLLMInvalidOutput
			}
		}
	}
	for _, value := range []string{observation.ResponseBodyBase64, observation.TCPResponseBase64} {
		if value != "" {
			if _, err := base64.StdEncoding.DecodeString(value); err != nil {
				return errTargetHoneypotLLMInvalidOutput
			}
		}
	}
	if observation.TCPProbeAvailable {
		if observation.TCPProbeKind != "" && observation.TCPProbeKind != "auto" && observation.TCPProbeKind != "banner" && observation.TCPProbeKind != "tls" && observation.TCPProbeKind != "application" {
			return errTargetHoneypotLLMInvalidOutput
		}
		if !validTargetHoneypotTCPProbeTiming(observation.TCPProbeTiming) ||
			(observation.TCPResponseTermination != "" && !validTargetHoneypotTCPResponseTermination(observation.TCPResponseTermination)) ||
			(observation.TCPResponsePhase != "" && (observation.TCPResponseTermination == "" ||
				!targetHoneypotTCPResponsePhaseConsistent(observation.TCPResponsePhase, observation.TCPApplicationRequestSent))) {
			return errTargetHoneypotLLMInvalidOutput
		}
	} else if observation.TCPProbeKind != "" || observation.TCPProbeApplicationProtocol != "" || observation.TCPApplicationRequestSent != nil || observation.TCPResponsePhase != "" || observation.TCPResponseTermination != "" || observation.TCPProbeTiming != nil || observation.TCPProbeErrorPresent || observation.TCPResponse != "" ||
		observation.TCPResponseBase64 != "" || observation.TCPResponseSHA256 != "" || observation.TCPResponseTruncated || observation.TLS != nil {
		return errTargetHoneypotLLMInvalidOutput
	}
	if tlsInfo := observation.TLS; tlsInfo != nil {
		if len([]rune(tlsInfo.Version)) > 32 || len([]rune(tlsInfo.CipherSuite)) > 128 || len([]rune(tlsInfo.ALPN)) > 128 ||
			len([]rune(tlsInfo.Subject)) > 256 || len([]rune(tlsInfo.Issuer)) > 256 || len(tlsInfo.DNSNames) > 8 ||
			len([]rune(tlsInfo.NotBefore)) > 64 || len([]rune(tlsInfo.NotAfter)) > 64 || len([]rune(tlsInfo.SHA256Fingerprint)) > 64 {
			return errTargetHoneypotLLMInvalidOutput
		}
	}
	return nil
}
