package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"mime"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	htmlparser "golang.org/x/net/html"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
)

const (
	targetHoneypotFeatureVersion          = "v14"
	targetHoneypotFeatureSchemaVersion    = 14
	targetHoneypotFeatureHashByteLimit    = 64 << 10
	targetHoneypotTCPResponseShapeLimit   = 8 << 10
	targetHoneypotFeatureHeaderLimit      = 64
	targetHoneypotFeatureListLimit        = 64
	targetHoneypotHTMLStructureTokenLimit = 128
	targetHoneypotSetCookieLimit          = 8
	targetHoneypotSetCookieValueLimit     = 4096
	targetHoneypotFeatureSnapshotBytes    = 32 << 10
	targetHoneypotReviewedFeatureLimit    = 8
	targetHoneypotReviewedFeatureBytes    = 256 << 10
)

type targetHoneypotFeatureVector struct {
	SchemaVersion              int                                 `json:"schema_version"`
	Source                     string                              `json:"source"`
	Signal                     string                              `json:"signal"`
	Confidence                 string                              `json:"confidence"`
	Endpoint                   targetHoneypotFeatureEndpoint       `json:"endpoint"`
	RedirectDestinationsSHA256 []string                            `json:"redirect_destinations_sha256,omitempty"`
	HTTP                       *targetHoneypotHTTPFeatureSnapshot  `json:"http,omitempty"`
	TCP                        *targetHoneypotTCPFeatureSnapshot   `json:"tcp,omitempty"`
	Asset                      *targetHoneypotAssetFeatureSnapshot `json:"asset,omitempty"`
}

type targetHoneypotFeatureEndpoint struct {
	Port                int    `json:"port"`
	Scheme              string `json:"scheme"`
	ApplicationProtocol string `json:"application_protocol,omitempty"`
}

type targetHoneypotHTTPFeatureSnapshot struct {
	Attempted                         bool     `json:"attempted"`
	Failed                            bool     `json:"failed"`
	Method                            string   `json:"method,omitempty"`
	PathSegmentCount                  int      `json:"path_segment_count"`
	PathSegmentShapes                 []string `json:"path_segment_shapes,omitempty"`
	PathHasTrailingSlash              bool     `json:"path_has_trailing_slash"`
	QueryPresent                      bool     `json:"query_present"`
	QueryKeyCount                     int      `json:"query_key_count"`
	RequestBodyBytes                  int      `json:"request_body_bytes"`
	RequestHeaderNames                []string `json:"request_header_names,omitempty"`
	ResponseStatus                    int      `json:"response_status,omitempty"`
	ResponseHeaderNames               []string `json:"response_header_names,omitempty"`
	ResponseHeaderValueShapesSHA256   []string `json:"response_header_value_shapes_sha256,omitempty"`
	SetCookieShapeSHA256              []string `json:"set_cookie_shape_sha256,omitempty"`
	ResponseContentType               string   `json:"response_content_type,omitempty"`
	ResponseLocationPresent           bool     `json:"response_location_present"`
	ResponseBodyBytes                 int      `json:"response_body_bytes"`
	ResponseBodySHA256                string   `json:"response_body_sha256,omitempty"`
	ResponseBodyStructureSHA256       string   `json:"response_body_structure_sha256,omitempty"`
	ResponseBodyStructureTokensSHA256 []string `json:"response_body_structure_tokens_sha256,omitempty"`
	ResponseTextShapeSHA256           string   `json:"response_text_shape_sha256,omitempty"`
	ResponseBodyHashIsComplete        bool     `json:"response_body_hash_is_complete"`
	ServerHeaderSHA256                string   `json:"server_header_sha256,omitempty"`
	PoweredByHeaderSHA256             string   `json:"powered_by_header_sha256,omitempty"`
	AuthChallengeSchemes              []string `json:"auth_challenge_schemes,omitempty"`
}

type targetHoneypotTCPFeatureSnapshot struct {
	Available                bool                `json:"available"`
	ProbeKind                string              `json:"probe_kind,omitempty"`
	ProbeApplicationProtocol string              `json:"probe_application_protocol,omitempty"`
	ApplicationRequestSent   *bool               `json:"application_request_sent,omitempty"`
	ResponsePhase            string              `json:"response_phase,omitempty"`
	ResponseTermination      string              `json:"response_termination,omitempty"`
	ResponseBytes            int                 `json:"response_bytes"`
	ResponseSHA256           string              `json:"response_sha256,omitempty"`
	ResponseShapeSHA256      string              `json:"response_shape_sha256,omitempty"`
	ResponseContentClass     string              `json:"response_content_class,omitempty"`
	ResponseLengthBucket     string              `json:"response_length_bucket,omitempty"`
	ResponseHashFull         bool                `json:"response_hash_is_complete"`
	Failed                   bool                `json:"failed"`
	TLSVersion               string              `json:"tls_version,omitempty"`
	TLSCipherSuite           string              `json:"tls_cipher_suite,omitempty"`
	TLSALPN                  string              `json:"tls_alpn,omitempty"`
	TLSCertSHA256            string              `json:"tls_certificate_sha256,omitempty"`
	Timing                   *runner.ProbeTiming `json:"timing,omitempty"`
}

type targetHoneypotAssetFeatureSnapshot struct {
	AssetTypeSHA256        string   `json:"asset_type_sha256,omitempty"`
	ServiceTypeSHA256      string   `json:"service_type_sha256,omitempty"`
	ServiceNameSHA256      string   `json:"service_name_sha256,omitempty"`
	PageTitleSHA256        string   `json:"page_title_sha256,omitempty"`
	FaviconMMH3            string   `json:"favicon_mmh3,omitempty"`
	TechnologyCount        int      `json:"technology_count"`
	TechnologiesSHA256     []string `json:"technology_sha256,omitempty"`
	OpenServiceCount       int      `json:"open_service_count"`
	OpenServicesSHA256     string   `json:"open_services_sha256,omitempty"`
	RelatedServiceCount    int      `json:"related_service_count"`
	RelatedFactCount       int      `json:"related_fact_count"`
	RelatedActivityCount   int      `json:"related_activity_count"`
	ObservedHTTPStatus     int      `json:"observed_http_status,omitempty"`
	ObservedHTTPContentLen int64    `json:"observed_http_content_length,omitempty"`
}

func targetHoneypotReviewedFeatureMatches(summary targetHoneypotLLMSummary, snapshotsJSON []byte) ([]string, int) {
	if len(snapshotsJSON) == 0 || len(snapshotsJSON) > targetHoneypotReviewedFeatureBytes {
		return nil, 0
	}
	var snapshots []json.RawMessage
	if err := json.Unmarshal(snapshotsJSON, &snapshots); err != nil || len(snapshots) == 0 || len(snapshots) > targetHoneypotReviewedFeatureLimit {
		return nil, 0
	}
	current := targetHoneypotFeatureSnapshotFromSummary(summary)
	if current == nil {
		return nil, 0
	}
	var bestKinds []string
	bestScore := 0
	for _, raw := range snapshots {
		if len(raw) == 0 || len(raw) > targetHoneypotFeatureSnapshotBytes {
			continue
		}
		var previous targetHoneypotFeatureVector
		if err := json.Unmarshal(raw, &previous); err != nil ||
			(previous.SchemaVersion < 1 || previous.SchemaVersion > targetHoneypotFeatureSchemaVersion) {
			continue
		}
		kinds, score := targetHoneypotFeatureSnapshotSimilarity(*current, previous)
		if score > bestScore {
			bestKinds, bestScore = kinds, score
		}
	}
	return bestKinds, bestScore
}

func targetHoneypotFeatureSnapshotFromSummary(summary targetHoneypotLLMSummary) *targetHoneypotFeatureVector {
	snapshot := &targetHoneypotFeatureVector{
		SchemaVersion: targetHoneypotFeatureSchemaVersion,
		Endpoint: targetHoneypotFeatureEndpoint{
			Scheme: summary.TransportProtocol, ApplicationProtocol: summary.ApplicationProtocol,
		},
	}
	if evidence, available, err := targetHoneypotAssessmentEvidenceFromSummary(summary); err == nil && available {
		snapshot.HTTP = targetHoneypotHTTPFeatures(evidence)
		snapshot.TCP = targetHoneypotTCPFeatures(evidence)
		snapshot.RedirectDestinationsSHA256 = targetHoneypotFeatureStringHashes(evidence.ObservedRedirectDestinations)
	} else if err == nil && summary.TCPProbeAvailable && (validTargetHoneypotTCPResponseTermination(summary.TCPResponseTermination) || summary.TCPProbeTiming != nil) {
		snapshot.TCP = &targetHoneypotTCPFeatureSnapshot{
			Available: true, ProbeKind: targetHoneypotFeatureSafeToken(summary.TCPProbeKind, 64),
			ProbeApplicationProtocol: targetHoneypotFeatureProtocolToken(summary.TCPProbeApplicationProtocol, 32),
			ApplicationRequestSent:   summary.TCPApplicationRequestSent,
			ResponsePhase:            targetHoneypotTCPResponsePhase(summary.TCPResponsePhase),
			ResponseHashFull:         !summary.TCPResponseTruncated,
			ResponseTermination:      summary.TCPResponseTermination,
			Failed:                   summary.TCPProbeError != "",
			Timing:                   summary.TCPProbeTiming,
		}
	}
	if summary.AssetType != "" || summary.ServiceType != "" || summary.ServiceName != "" || summary.PageTitle != "" ||
		summary.FaviconMMH3 != "" || len(summary.Technologies) > 0 {
		snapshot.Asset = &targetHoneypotAssetFeatureSnapshot{
			AssetTypeSHA256:    targetHoneypotFeatureStringHash(summary.AssetType),
			ServiceTypeSHA256:  targetHoneypotFeatureStringHash(summary.ServiceType),
			FaviconMMH3:        targetHoneypotFeatureSafeToken(summary.FaviconMMH3, 64),
			TechnologyCount:    len(summary.Technologies),
			TechnologiesSHA256: targetHoneypotFeatureStringHashes(summary.Technologies),
		}
	}
	if snapshot.HTTP == nil && snapshot.TCP == nil && snapshot.Asset == nil && len(snapshot.RedirectDestinationsSHA256) == 0 && summary.ApplicationProtocol == "" {
		return nil
	}
	return snapshot
}

func targetHoneypotFeatureSnapshotSimilarity(current, previous targetHoneypotFeatureVector) ([]string, int) {
	var kinds []string
	score := 0
	add := func(matches bool, kind string, weight int) {
		if matches && len(kinds) < 12 {
			kinds = append(kinds, kind)
			score += weight
		}
	}
	currentScheme := strings.ToLower(strings.TrimSpace(current.Endpoint.Scheme))
	previousScheme := strings.ToLower(strings.TrimSpace(previous.Endpoint.Scheme))
	add(currentScheme != "" && currentScheme != "unknown" && currentScheme == previousScheme,
		"endpoint.transport_match", 1)
	currentProtocol := strings.ToLower(strings.TrimSpace(current.Endpoint.ApplicationProtocol))
	previousProtocol := strings.ToLower(strings.TrimSpace(previous.Endpoint.ApplicationProtocol))
	add(currentProtocol != "" && currentProtocol == previousProtocol,
		"endpoint.application_protocol_match", 2)
	add(targetHoneypotFeatureHashListsOverlap(current.RedirectDestinationsSHA256, previous.RedirectDestinationsSHA256),
		"http.redirect_destination_match", 2)
	if left, right := current.HTTP, previous.HTTP; left != nil && right != nil {
		add(left.ResponseBodyHashIsComplete && right.ResponseBodyHashIsComplete && targetHoneypotFeatureHashMatch(left.ResponseBodySHA256, right.ResponseBodySHA256), "http.response_body_fingerprint_match", 5)
		structureMatch := targetHoneypotFeatureHashMatch(left.ResponseBodyStructureSHA256, right.ResponseBodyStructureSHA256)
		add(structureMatch, "http.response_body_structure_match", 3)
		add(!structureMatch && targetHoneypotFeatureHashListsSimilar(left.ResponseBodyStructureTokensSHA256, right.ResponseBodyStructureTokensSHA256), "http.response_body_structure_similar", 2)
		add(targetHoneypotFeatureHashMatch(left.ResponseTextShapeSHA256, right.ResponseTextShapeSHA256), "http.response_text_shape_match", 1)
		add(targetHoneypotFeatureStringListsOverlap(left.ResponseHeaderNames, right.ResponseHeaderNames), "http.response_header_shape_similar", 2)
		add(targetHoneypotFeatureAnyHashMatch(left.ResponseHeaderValueShapesSHA256, right.ResponseHeaderValueShapesSHA256), "http.response_header_value_shape_match", 1)
		add(targetHoneypotFeatureAnyHashMatch(left.SetCookieShapeSHA256, right.SetCookieShapeSHA256), "http.set_cookie_shape_match", 1)
		add(left.ResponseContentType != "" && left.ResponseContentType == right.ResponseContentType, "http.content_type_match", 1)
		add(left.ResponseStatus > 0 && left.ResponseStatus == right.ResponseStatus, "http.response_status_match", 1)
		add(left.PathSegmentCount == right.PathSegmentCount && left.PathSegmentCount > 0 &&
			strings.Join(left.PathSegmentShapes, ",") == strings.Join(right.PathSegmentShapes, ",") && left.PathHasTrailingSlash == right.PathHasTrailingSlash,
			"http.request_path_shape_match", 1)
		add(targetHoneypotFeatureHashMatch(left.ServerHeaderSHA256, right.ServerHeaderSHA256), "http.server_header_fingerprint_match", 1)
		add(targetHoneypotFeatureHashMatch(left.PoweredByHeaderSHA256, right.PoweredByHeaderSHA256), "http.powered_by_fingerprint_match", 1)
		add(targetHoneypotFeatureStringListsOverlap(left.AuthChallengeSchemes, right.AuthChallengeSchemes), "http.auth_challenge_match", 1)
	}
	if left, right := current.TCP, previous.TCP; left != nil && right != nil {
		probeProtocolMatches := left.ProbeApplicationProtocol == right.ProbeApplicationProtocol
		// Legacy observations without ApplicationRequestSent stay usable for phase
		// consistency checks, but an unknown request context must never corroborate
		// a response fingerprint as if both sides shared a known context.
		requestContextMatches := probeProtocolMatches && left.ApplicationRequestSent != nil && right.ApplicationRequestSent != nil &&
			*left.ApplicationRequestSent == *right.ApplicationRequestSent
		responsePhaseMatches := targetHoneypotTCPResponsePhaseMatches(left.ResponsePhase, right.ResponsePhase) &&
			targetHoneypotTCPResponsePhaseConsistent(left.ResponsePhase, left.ApplicationRequestSent) &&
			targetHoneypotTCPResponsePhaseConsistent(right.ResponsePhase, right.ApplicationRequestSent)
		shapeContextMatches := probeProtocolMatches && left.ApplicationRequestSent != nil && right.ApplicationRequestSent != nil &&
			*left.ApplicationRequestSent == *right.ApplicationRequestSent && left.ProbeKind != "" && left.ProbeKind == right.ProbeKind && responsePhaseMatches
		add(requestContextMatches && responsePhaseMatches && left.ResponseHashFull && right.ResponseHashFull && targetHoneypotFeatureHashMatch(left.ResponseSHA256, right.ResponseSHA256), "tcp.response_fingerprint_match", 5)
		add(shapeContextMatches && left.ResponseHashFull && right.ResponseHashFull &&
			left.ResponseBytes >= 8 && right.ResponseBytes >= 8 &&
			left.ResponseLengthBucket != "" && left.ResponseLengthBucket == right.ResponseLengthBucket &&
			left.ResponseContentClass != "" && left.ResponseContentClass == right.ResponseContentClass &&
			targetHoneypotFeatureHashMatch(left.ResponseShapeSHA256, right.ResponseShapeSHA256),
			"tcp.response_shape_match", 2)
		add(shapeContextMatches && left.ResponseHashFull && right.ResponseHashFull &&
			left.ResponseBytes >= 4 && left.ResponseBytes <= 7 && right.ResponseBytes >= 4 && right.ResponseBytes <= 7 &&
			left.ResponseLengthBucket != "" && left.ResponseLengthBucket == right.ResponseLengthBucket &&
			left.ResponseContentClass == "text" && right.ResponseContentClass == "text" &&
			targetHoneypotFeatureHashMatch(left.ResponseShapeSHA256, right.ResponseShapeSHA256),
			"tcp.response_short_text_shape_match", 1)
		add(shapeContextMatches && left.ResponsePhase != "" && left.ResponsePhase == right.ResponsePhase &&
			left.ResponseTermination != "" && left.ResponseTermination == right.ResponseTermination,
			"tcp.response_termination_match", 1)
		add(left.ProbeKind != "" && left.ProbeKind == right.ProbeKind, "tcp.probe_kind_match", 1)
		add(left.TLSVersion != "" && left.TLSVersion == right.TLSVersion, "tls.version_match", 1)
		add(left.TLSCipherSuite != "" && left.TLSCipherSuite == right.TLSCipherSuite, "tls.cipher_suite_match", 1)
		add(left.TLSALPN != "" && left.TLSALPN == right.TLSALPN, "tls.alpn_match", 1)
		add(targetHoneypotFeatureHashMatch(left.TLSCertSHA256, right.TLSCertSHA256), "tls.certificate_fingerprint_match", 2)
	}
	if left, right := current.Asset, previous.Asset; left != nil && right != nil {
		add(targetHoneypotFeatureHashMatch(left.AssetTypeSHA256, right.AssetTypeSHA256), "asset.type_match", 1)
		add(targetHoneypotFeatureHashMatch(left.ServiceTypeSHA256, right.ServiceTypeSHA256), "asset.service_family_match", 1)
		add(left.FaviconMMH3 != "" && left.FaviconMMH3 == right.FaviconMMH3, "asset.favicon_match", 3)
		add(targetHoneypotFeatureHashListsOverlap(left.TechnologiesSHA256, right.TechnologiesSHA256), "asset.technology_overlap", 1)
	}
	return kinds, score
}

func targetHoneypotFeatureHashMatch(left, right string) bool {
	return targetHoneypotFeatureFingerprint(left) != "" && targetHoneypotFeatureFingerprint(left) == targetHoneypotFeatureFingerprint(right)
}

func targetHoneypotFeatureStringListsOverlap(left, right []string) bool {
	return targetHoneypotFeatureListOverlap(left, right, false)
}

func targetHoneypotFeatureHashListsOverlap(left, right []string) bool {
	return targetHoneypotFeatureListOverlap(left, right, true)
}

func targetHoneypotFeatureAnyHashMatch(left, right []string) bool {
	for _, leftValue := range left {
		for _, rightValue := range right {
			if targetHoneypotFeatureHashMatch(leftValue, rightValue) {
				return true
			}
		}
	}
	return false
}

func targetHoneypotFeatureHashListsSimilar(left, right []string) bool {
	const minimumCommonTokens = 5
	if len(left) > targetHoneypotHTMLStructureTokenLimit || len(right) > targetHoneypotHTMLStructureTokenLimit {
		return false
	}
	leftSet := validTargetHoneypotFeatureHashSet(left)
	rightSet := validTargetHoneypotFeatureHashSet(right)
	if len(leftSet) < minimumCommonTokens || len(rightSet) < minimumCommonTokens {
		return false
	}
	common := 0
	for value := range leftSet {
		if _, exists := rightSet[value]; exists {
			common++
		}
	}
	union := len(leftSet) + len(rightSet) - common
	return common >= minimumCommonTokens && 3*common >= 2*union
}

func validTargetHoneypotFeatureHashSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value = targetHoneypotFeatureFingerprint(value); value != "" {
			result[value] = struct{}{}
		}
	}
	return result
}

func targetHoneypotSetCookieShapes(headers map[string][]string) []string {
	var shapes []string
	names := make([]string, 0, len(headers))
	for name := range headers {
		if strings.EqualFold(strings.TrimSpace(name), "set-cookie") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	valuesSeen := 0
	for _, name := range names {
		for _, value := range headers[name] {
			if valuesSeen >= targetHoneypotSetCookieLimit {
				return targetHoneypotFeatureUniqueStrings(shapes, targetHoneypotSetCookieLimit)
			}
			valuesSeen++
			if len(value) > targetHoneypotSetCookieValueLimit {
				continue
			}
			if shape, ok := targetHoneypotSetCookieShape(value); ok {
				shapes = append(shapes, shape)
			}
		}
	}
	return targetHoneypotFeatureUniqueStrings(shapes, targetHoneypotSetCookieLimit)
}

func targetHoneypotSetCookieShape(raw string) (string, bool) {
	pair, attributes, _ := strings.Cut(raw, ";")
	name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
	if !ok || !targetHoneypotCookieNameValid(name) {
		return "", false
	}
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	if len(value) > targetHoneypotSetCookieValueLimit {
		return "", false
	}

	valueClass := targetHoneypotCookieValueClass(value)
	lengthBucket := targetHoneypotCookieValueLengthBucket(len(value))
	knownAttributes := map[string]struct{}{}
	otherAttributes := 0
	for _, attribute := range strings.Split(attributes, ";") {
		attributeName, _, _ := strings.Cut(strings.TrimSpace(attribute), "=")
		attributeName = strings.ToLower(strings.TrimSpace(attributeName))
		if attributeName == "" {
			continue
		}
		switch attributeName {
		case "domain", "expires", "httponly", "max-age", "partitioned", "path", "samesite", "secure":
			knownAttributes[attributeName] = struct{}{}
		default:
			otherAttributes = min(otherAttributes+1, 8)
		}
	}
	attributesList := make([]string, 0, len(knownAttributes))
	for attribute := range knownAttributes {
		attributesList = append(attributesList, attribute)
	}
	sort.Strings(attributesList)
	return "value=" + valueClass + ":" + lengthBucket + ";attrs=" + strings.Join(attributesList, ",") +
		";other_attributes=" + string(rune('0'+otherAttributes)), true
}

func targetHoneypotCookieNameValid(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range []byte(value) {
		if char <= 0x20 || char >= 0x7f {
			return false
		}
		switch char {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}

func targetHoneypotCookieValueClass(value string) string {
	if value == "" {
		return "empty"
	}
	allHex, allDigits, allLetters, token := true, true, true, true
	for _, char := range []byte(value) {
		isDigit := char >= '0' && char <= '9'
		isLower := char >= 'a' && char <= 'z'
		isUpper := char >= 'A' && char <= 'Z'
		isHex := isDigit || char >= 'a' && char <= 'f' || char >= 'A' && char <= 'F'
		allHex = allHex && isHex
		allDigits = allDigits && isDigit
		allLetters = allLetters && (isLower || isUpper)
		token = token && (isDigit || isLower || isUpper || strings.ContainsRune("_-./+=", rune(char)))
	}
	switch {
	case len(value) >= 16 && allHex:
		return "hex"
	case allDigits:
		return "digits"
	case allLetters:
		return "letters"
	case token:
		return "token"
	default:
		return "other"
	}
}

func targetHoneypotCookieValueLengthBucket(length int) string {
	switch {
	case length == 0:
		return "0"
	case length < 8:
		return "1-7"
	case length < 16:
		return "8-15"
	case length < 32:
		return "16-31"
	case length < 64:
		return "32-63"
	default:
		return "64+"
	}
}

func validTargetHoneypotSetCookieShape(shape string) bool {
	if len(shape) > 256 {
		return false
	}
	parts := strings.Split(shape, ";")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "value=") ||
		!strings.HasPrefix(parts[1], "attrs=") || !strings.HasPrefix(parts[2], "other_attributes=") {
		return false
	}
	classAndLength := strings.Split(strings.TrimPrefix(parts[0], "value="), ":")
	if len(classAndLength) != 2 {
		return false
	}
	validClass, validLength := false, false
	for _, value := range []string{"empty", "hex", "digits", "letters", "token", "other"} {
		validClass = validClass || classAndLength[0] == value
	}
	for _, value := range []string{"0", "1-7", "8-15", "16-31", "32-63", "64+"} {
		validLength = validLength || classAndLength[1] == value
	}
	if !validClass || !validLength {
		return false
	}
	attributes := strings.TrimPrefix(parts[1], "attrs=")
	if attributes != "" {
		values := strings.Split(attributes, ",")
		if len(values) > 8 {
			return false
		}
		for i, value := range values {
			if value == "" || (i > 0 && values[i-1] >= value) {
				return false
			}
			switch value {
			case "domain", "expires", "httponly", "max-age", "partitioned", "path", "samesite", "secure":
			default:
				return false
			}
		}
	}
	for _, count := range []string{"0", "1", "2", "3", "4", "5", "6", "7", "8"} {
		if parts[2] == "other_attributes="+count {
			return true
		}
	}
	return false
}

func targetHoneypotFeatureListOverlap(left, right []string, hashes bool) bool {
	if len(left) == 0 || len(right) == 0 {
		return false
	}
	normalize := func(values []string) map[string]struct{} {
		unique := make(map[string]struct{}, len(values))
		for _, value := range values {
			value = strings.ToLower(strings.TrimSpace(value))
			if value == "" || (hashes && targetHoneypotFeatureFingerprint(value) == "") {
				continue
			}
			unique[value] = struct{}{}
		}
		return unique
	}
	leftValues, rightValues := normalize(left), normalize(right)
	intersection := 0
	for value := range rightValues {
		if _, ok := leftValues[value]; ok {
			intersection++
		}
	}
	union := len(leftValues) + len(rightValues) - intersection
	return intersection >= 2 && 2*intersection >= union
}

func validTargetHoneypotFeatureMatchKind(value string) bool {
	switch value {
	case "endpoint.application_protocol_match", "endpoint.transport_match",
		"http.redirect_destination_match",
		"http.response_body_fingerprint_match", "http.response_body_structure_match", "http.response_body_structure_similar", "http.response_text_shape_match", "http.response_header_shape_similar", "http.response_header_value_shape_match", "http.set_cookie_shape_match", "http.content_type_match",
		"http.response_status_match", "http.request_path_shape_match", "http.server_header_fingerprint_match",
		"http.powered_by_fingerprint_match", "http.auth_challenge_match", "tcp.response_fingerprint_match",
		"tcp.response_short_text_shape_match", "tcp.probe_kind_match", "tls.version_match", "tls.cipher_suite_match", "tls.alpn_match",
		"tcp.response_shape_match", "tcp.response_termination_match", "tls.certificate_fingerprint_match", "asset.type_match", "asset.service_family_match", "asset.favicon_match",
		"asset.technology_overlap":
		return true
	default:
		return false
	}
}

func targetHoneypotReviewedFeatureHasAnchor(kinds []string) bool {
	structureSimilar, statusMatch, contentTypeMatch := false, false, false
	for _, kind := range kinds {
		switch kind {
		case "http.response_body_fingerprint_match", "http.response_body_structure_match",
			"http.server_header_fingerprint_match", "http.powered_by_fingerprint_match",
			"tcp.response_fingerprint_match", "tcp.response_shape_match", "tls.certificate_fingerprint_match",
			"asset.favicon_match", "asset.technology_overlap":
			return true
		case "http.response_body_structure_similar":
			structureSimilar = true
		case "http.response_status_match":
			statusMatch = true
		case "http.content_type_match":
			contentTypeMatch = true
		}
	}
	return structureSimilar && statusMatch && contentTypeMatch
}

func targetHoneypotFeatureSnapshot(source string, signal agent.TargetHoneypotSignal, evidence *targetHoneypotAssessmentEvidence) ([]byte, error) {
	source = strings.ToLower(strings.TrimSpace(source))
	signal.Signal = strings.ToLower(strings.TrimSpace(signal.Signal))
	signal.Confidence = strings.ToLower(strings.TrimSpace(signal.Confidence))
	signal.Scheme = strings.ToLower(strings.TrimSpace(signal.Scheme))
	signal.ApplicationProtocol = strings.ToLower(targetHoneypotFeatureProtocolToken(signal.ApplicationProtocol, 64))
	if signal.Scheme == "" {
		signal.Scheme = "unknown"
	}
	if signal.TaskID <= 0 || signal.IntentID <= 0 || signal.AssetID <= 0 ||
		!validTargetHoneypotFeatureLabel(source, "operator", "detector", "worker", "planner", "aggregator") ||
		!validTargetHoneypotFeatureLabel(signal.Signal, "deception_fingerprint", "interaction_trap", "inconsistent_service", "malicious_file_delivery", "service_observation", "corroborated_behavior", "operator_review") ||
		!validTargetHoneypotFeatureLabel(signal.Confidence, "low", "medium", "high") || signal.Port < 0 || signal.Port > 65535 {
		return nil, db.ErrTaskTargetHoneypotInvalid
	}
	if !validTargetHoneypotFeatureLabel(signal.Scheme, "http", "https", "tcp", "unknown") {
		return nil, db.ErrTaskTargetHoneypotInvalid
	}

	snapshot := targetHoneypotFeatureVector{
		SchemaVersion: targetHoneypotFeatureSchemaVersion,
		Source:        source,
		Signal:        signal.Signal,
		Confidence:    signal.Confidence,
		Endpoint: targetHoneypotFeatureEndpoint{
			Port: signal.Port, Scheme: signal.Scheme, ApplicationProtocol: signal.ApplicationProtocol,
		},
	}
	if evidence != nil {
		snapshot.RedirectDestinationsSHA256 = targetHoneypotFeatureStringHashes(evidence.ObservedRedirectDestinations)
		if features := targetHoneypotHTTPFeatures(evidence); features != nil {
			snapshot.HTTP = features
		}
		if features := targetHoneypotTCPFeatures(evidence); features != nil {
			snapshot.TCP = features
		}
		if features := targetHoneypotAssetFeatures(evidence); features != nil {
			snapshot.Asset = features
		}
	}
	return json.Marshal(snapshot)
}

func targetHoneypotEvidenceWithAsset(evidence *targetHoneypotAssessmentEvidence, asset *db.Asset) *targetHoneypotAssessmentEvidence {
	if asset == nil || (evidence != nil && evidence.Asset != nil) {
		return evidence
	}
	if evidence == nil {
		evidence = &targetHoneypotAssessmentEvidence{}
	} else {
		copy := *evidence
		evidence = &copy
	}
	evidence.Asset = targetHoneypotAssetContextFromAsset(asset)
	return evidence
}

func validTargetHoneypotFeatureLabel(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func targetHoneypotHTTPFeatures(evidence *targetHoneypotAssessmentEvidence) *targetHoneypotHTTPFeatureSnapshot {
	if !evidence.HTTPProbeAttempted && !evidence.HTTPProbeFailed && evidence.TargetURL == "" && evidence.ResponseStatus == 0 && len(evidence.ResponseHeaders) == 0 && len(evidence.ResponseBody) == 0 {
		return nil
	}
	features := &targetHoneypotHTTPFeatureSnapshot{
		Attempted:                       evidence.HTTPProbeAttempted,
		Failed:                          evidence.HTTPProbeFailed,
		Method:                          targetHoneypotFeatureMethod(evidence.RequestMethod),
		RequestBodyBytes:                len(evidence.RequestBody),
		RequestHeaderNames:              targetHoneypotFeatureHeaderNames(evidence.RequestHeaders),
		ResponseStatus:                  evidence.ResponseStatus,
		ResponseHeaderNames:             targetHoneypotFeatureResponseHeaderNames(evidence.ResponseHeaders),
		ResponseHeaderValueShapesSHA256: targetHoneypotFeatureHeaderValueShapeHashes(evidence.ResponseHeaders),
		SetCookieShapeSHA256:            targetHoneypotFeatureStringHashes(targetHoneypotSetCookieShapes(evidence.ResponseHeaders)),
		ResponseContentType:             targetHoneypotFeatureContentType(evidence.ResponseHeaders),
		ResponseLocationPresent:         targetHoneypotFeatureHasHeader(evidence.ResponseHeaders, "location"),
		ResponseBodyBytes:               len(evidence.ResponseBody),
		ResponseBodyHashIsComplete:      !evidence.ResponseBodyTruncated && len(evidence.ResponseBody) <= targetHoneypotFeatureHashByteLimit,
		ServerHeaderSHA256:              targetHoneypotFeatureHeaderValueHash(evidence.ResponseHeaders, "server"),
		PoweredByHeaderSHA256:           targetHoneypotFeatureHeaderValueHash(evidence.ResponseHeaders, "x-powered-by"),
		AuthChallengeSchemes:            targetHoneypotFeatureAuthSchemes(evidence.ResponseHeaders),
	}
	if len(evidence.ResponseBody) > 0 {
		features.ResponseBodySHA256 = targetHoneypotFeatureBytesHash(evidence.ResponseBody)
		if features.ResponseBodyHashIsComplete {
			features.ResponseTextShapeSHA256 = targetHoneypotFeatureTextResponseShape(evidence.ResponseBody, features.ResponseContentType)
			features.ResponseBodyStructureSHA256, features.ResponseBodyStructureTokensSHA256 = targetHoneypotFeatureBodyStructure(evidence.ResponseBody, features.ResponseContentType)
		}
	}
	if targetURL, err := url.Parse(strings.TrimSpace(evidence.TargetURL)); err == nil {
		path := targetURL.Path
		features.PathHasTrailingSlash = len(path) > 1 && strings.HasSuffix(path, "/")
		for _, segment := range strings.Split(strings.Trim(path, "/"), "/") {
			if segment == "" {
				continue
			}
			features.PathSegmentCount++
			features.PathSegmentShapes = append(features.PathSegmentShapes, targetHoneypotPathSegmentShape(segment))
		}
		query := targetURL.Query()
		features.QueryPresent = targetURL.RawQuery != ""
		features.QueryKeyCount = len(query)
	}
	return features
}

func targetHoneypotFeatureBodyStructureHash(body []byte, contentType string) string {
	structureHash, _ := targetHoneypotFeatureBodyStructure(body, contentType)
	return structureHash
}

func targetHoneypotFeatureBodyStructure(body []byte, contentType string) (string, []string) {
	if len(body) == 0 || len(body) > targetHoneypotFeatureHashByteLimit {
		return "", nil
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = ""
	}
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		return targetHoneypotFeatureJSONStructureHash(body), nil
	}
	if mediaType == "text/html" || mediaType == "application/xhtml+xml" {
		return targetHoneypotFeatureHTMLStructure(body)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		return targetHoneypotFeatureJSONStructureHash(body), nil
	}
	lowerPrefix := bytes.ToLower(trimmed[:min(len(trimmed), 32)])
	if bytes.HasPrefix(lowerPrefix, []byte("<!doctype html")) || bytes.HasPrefix(lowerPrefix, []byte("<html")) ||
		bytes.HasPrefix(lowerPrefix, []byte("<head")) || bytes.HasPrefix(lowerPrefix, []byte("<body")) {
		return targetHoneypotFeatureHTMLStructure(body)
	}
	return "", nil
}

func targetHoneypotFeatureTextResponseShape(body []byte, contentType string) string {
	if len(body) < 8 || len(body) > targetHoneypotFeatureHashByteLimit || !utf8.Valid(body) {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return ""
	}
	mediaType = strings.ToLower(mediaType)
	if !strings.HasPrefix(mediaType, "text/") || mediaType == "text/html" || mediaType == "text/xhtml" || strings.HasSuffix(mediaType, "+json") {
		return ""
	}
	var shapes []string
	currentClass := ""
	currentRunes := 0
	flush := func() {
		if currentRunes > 0 {
			shapes = append(shapes, currentClass+":"+targetHoneypotCookieValueLengthBucket(currentRunes))
			currentClass = ""
			currentRunes = 0
		}
	}
	for _, r := range string(body) {
		if unicode.IsControl(r) && !unicode.IsSpace(r) {
			return ""
		}
		class := "punctuation"
		switch {
		case unicode.IsLetter(r):
			class = "letters"
		case unicode.IsDigit(r):
			class = "digits"
		case unicode.IsSpace(r):
			class = "space"
		}
		if currentRunes > 0 && class != currentClass {
			flush()
			if len(shapes) >= targetHoneypotHTMLStructureTokenLimit {
				return ""
			}
		}
		currentClass = class
		currentRunes++
	}
	flush()
	if len(shapes) < 3 || len(shapes) > targetHoneypotHTMLStructureTokenLimit {
		return ""
	}
	canonical, err := json.Marshal([]string{mediaType, strings.Join(shapes, ",")})
	if err != nil {
		return ""
	}
	return targetHoneypotFeatureBytesHash(append([]byte("text-response-shape\x00"), canonical...))
}

func targetHoneypotFeatureJSONStructureHash(body []byte) string {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil || decoder.Decode(new(any)) != io.EOF {
		return ""
	}
	nodes, fields := 0, 0
	shape, ok := targetHoneypotFeatureJSONValueShape(value, 0, &nodes, &fields)
	if !ok || fields < 2 {
		return ""
	}
	canonical, err := json.Marshal(shape)
	if err != nil {
		return ""
	}
	return targetHoneypotFeatureBytesHash(append([]byte("json\x00"), canonical...))
}

func targetHoneypotFeatureJSONValueShape(value any, depth int, nodes, fields *int) (any, bool) {
	*nodes++
	if depth > 8 || *nodes > 512 {
		return nil, false
	}
	switch typed := value.(type) {
	case map[string]any:
		if len(typed) > 128 {
			return nil, false
		}
		*fields += len(typed)
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		members := make(map[string]any, len(typed))
		for _, key := range keys {
			child, ok := targetHoneypotFeatureJSONValueShape(typed[key], depth+1, nodes, fields)
			if !ok {
				return nil, false
			}
			members[key] = child
		}
		return map[string]any{"object": members}, true
	case []any:
		if len(typed) > 128 {
			return nil, false
		}
		unique := make(map[string]any, len(typed))
		for _, item := range typed {
			child, ok := targetHoneypotFeatureJSONValueShape(item, depth+1, nodes, fields)
			if !ok {
				return nil, false
			}
			encoded, err := json.Marshal(child)
			if err != nil {
				return nil, false
			}
			unique[string(encoded)] = child
		}
		keys := make([]string, 0, len(unique))
		for key := range unique {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		items := make([]any, 0, len(keys))
		for _, key := range keys {
			items = append(items, unique[key])
		}
		return map[string]any{"array": items}, true
	case nil:
		return "null", true
	case bool:
		return "boolean", true
	case json.Number:
		return "number", true
	case string:
		return "string", true
	default:
		return nil, false
	}
}

func targetHoneypotFeatureHTMLStructureHash(body []byte) string {
	structureHash, _ := targetHoneypotFeatureHTMLStructure(body)
	return structureHash
}

func targetHoneypotFeatureHTMLStructure(body []byte) (string, []string) {
	tokenizer := htmlparser.NewTokenizer(bytes.NewReader(body))
	tagCounts := make(map[string]int)
	attributeNames := make(map[string]struct{})
	tokenCount := 0
	for {
		tokenType := tokenizer.Next()
		if tokenType == htmlparser.ErrorToken {
			if tokenizer.Err() != io.EOF {
				return "", nil
			}
			break
		}
		if tokenType != htmlparser.StartTagToken && tokenType != htmlparser.SelfClosingTagToken && tokenType != htmlparser.EndTagToken {
			continue
		}
		tagBytes, _ := tokenizer.TagName()
		tagName := strings.ToLower(string(tagBytes))
		if targetHoneypotFeatureSafeToken(tagName, 128) == "" {
			continue
		}
		tagCounts[tagName]++
		tokenCount++
		if len(tagCounts) > 64 || tokenCount > 512 {
			return "", nil
		}
		if tokenType == htmlparser.StartTagToken || tokenType == htmlparser.SelfClosingTagToken {
			for {
				key, _, more := tokenizer.TagAttr()
				if len(key) > 0 {
					name := strings.ToLower(string(key))
					if targetHoneypotFeatureSafeToken(name, 128) != "" {
						attributeNames[name] = struct{}{}
						if len(attributeNames) > 64 {
							return "", nil
						}
					}
				}
				if !more {
					break
				}
			}
		}
	}
	if len(tagCounts) < 3 || tokenCount < 5 {
		return "", nil
	}
	tags := make([]string, 0, len(tagCounts))
	for tag, count := range tagCounts {
		bucket := "1"
		if count >= 5 {
			bucket = "5+"
		} else if count >= 2 {
			bucket = "2-4"
		}
		tags = append(tags, tag+":"+bucket)
	}
	sort.Strings(tags)
	attributes := make([]string, 0, len(attributeNames))
	for name := range attributeNames {
		attributes = append(attributes, name)
	}
	sort.Strings(attributes)
	canonical, err := json.Marshal(struct {
		Tags       []string `json:"tags"`
		Attributes []string `json:"attributes"`
	}{Tags: tags, Attributes: attributes})
	if err != nil {
		return "", nil
	}
	tokens := make([]string, 0, len(tags)+len(attributes))
	for _, tag := range tags {
		tokens = append(tokens, "tag:"+tag)
	}
	for _, attribute := range attributes {
		tokens = append(tokens, "attribute:"+attribute)
	}
	tokens = targetHoneypotFeatureUniqueStrings(tokens, targetHoneypotHTMLStructureTokenLimit)
	hashes := make([]string, 0, len(tokens))
	for _, token := range tokens {
		hashes = append(hashes, targetHoneypotFeatureBytesHash(append([]byte("html-structure-token\x00"), []byte(token)...)))
	}
	sort.Strings(hashes)
	return targetHoneypotFeatureBytesHash(append([]byte("html\x00"), canonical...)), hashes
}

func targetHoneypotTCPFeatures(evidence *targetHoneypotAssessmentEvidence) *targetHoneypotTCPFeatureSnapshot {
	if !evidence.TCPProbeAvailable && evidence.TCPProbeKind == "" && len(evidence.TCPProbeResponse) == 0 &&
		evidence.TCPResponsePhase == "" && evidence.TCPResponseTermination == "" && evidence.TCPProbeError == "" && evidence.TCPProbeTLS == nil && evidence.TCPProbeTiming == nil {
		return nil
	}
	features := &targetHoneypotTCPFeatureSnapshot{
		Available: evidence.TCPProbeAvailable, ProbeKind: targetHoneypotFeatureSafeToken(evidence.TCPProbeKind, 64),
		ProbeApplicationProtocol: targetHoneypotFeatureProtocolToken(evidence.TCPProbeApplicationProtocol, 32),
		ApplicationRequestSent:   evidence.TCPApplicationRequestSent,
		ResponsePhase:            targetHoneypotTCPResponsePhase(evidence.TCPResponsePhase),
		ResponseTermination:      targetHoneypotTCPResponseTermination(evidence.TCPResponseTermination),
		ResponseBytes:            len(evidence.TCPProbeResponse), ResponseHashFull: !evidence.TCPProbeTruncated && len(evidence.TCPProbeResponse) <= targetHoneypotFeatureHashByteLimit,
		Failed: evidence.TCPProbeError != "",
		Timing: evidence.TCPProbeTiming,
	}
	if len(evidence.TCPProbeResponse) > 0 {
		features.ResponseSHA256 = targetHoneypotFeatureBytesHash(evidence.TCPProbeResponse)
		if features.ResponseHashFull {
			features.ResponseShapeSHA256, features.ResponseContentClass, features.ResponseLengthBucket =
				targetHoneypotTCPResponseShape(evidence.TCPProbeResponse)
		}
	}
	if tls := evidence.TCPProbeTLS; tls != nil {
		features.TLSVersion = targetHoneypotFeatureProtocolToken(tls.Version, 32)
		features.TLSCipherSuite = targetHoneypotFeatureProtocolToken(tls.CipherSuite, 64)
		features.TLSALPN = targetHoneypotFeatureProtocolToken(tls.ALPN, 64)
		features.TLSCertSHA256 = targetHoneypotFeatureFingerprint(tls.SHA256Fingerprint)
	}
	return features
}

func validTargetHoneypotTCPResponseTermination(value string) bool {
	switch value {
	case "frame_complete", "peer_closed", "timeout", "read_error", "size_limit":
		return true
	default:
		return false
	}
}

func validTargetHoneypotTCPResponsePhase(value string) bool {
	switch value {
	case "banner", "application_protocol":
		return true
	default:
		return false
	}
}

func targetHoneypotTCPResponsePhase(value string) string {
	if validTargetHoneypotTCPResponsePhase(value) {
		return value
	}
	return ""
}

func targetHoneypotTCPResponsePhaseConsistent(value string, requestSent *bool) bool {
	if value == "" {
		return true
	}
	if !validTargetHoneypotTCPResponsePhase(value) {
		return false
	}
	if requestSent == nil {
		// 旧 Runner 在协议无请求模板时省略该字段；这类观测只经历了 banner 读取。
		return value == "banner"
	}
	return value == "application_protocol" && *requestSent || value == "banner" && !*requestSent
}

func targetHoneypotTCPResponsePhaseMatches(left, right string) bool {
	return validTargetHoneypotTCPResponsePhase(left) && validTargetHoneypotTCPResponsePhase(right) && left == right
}

func targetHoneypotTCPResponseTermination(value string) string {
	if validTargetHoneypotTCPResponseTermination(value) {
		return value
	}
	return ""
}

func targetHoneypotTCPResponseShape(response []byte) (string, string, string) {
	if len(response) < 4 || len(response) > targetHoneypotFeatureHashByteLimit {
		return "", "", ""
	}
	responseBytes := len(response)
	classes := make([]byte, 0, len(response))
	printableRunes, runeCount := 0, 0
	for len(response) > 0 {
		r, size := utf8.DecodeRune(response)
		if r == utf8.RuneError && size == 1 {
			classes = append(classes, 'x')
			response = response[1:]
			runeCount++
			continue
		}
		switch {
		case r == '\r' || r == '\n':
			classes = append(classes, 'n')
		case unicode.IsSpace(r):
			classes = append(classes, 's')
		case unicode.IsLetter(r):
			classes = append(classes, 'a')
		case unicode.IsDigit(r):
			classes = append(classes, 'd')
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			classes = append(classes, 'p')
		case unicode.IsControl(r):
			classes = append(classes, 'c')
		default:
			classes = append(classes, 'o')
		}
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			printableRunes++
		}
		runeCount++
		response = response[size:]
	}

	contentClass := "mixed"
	if printableRunes*100 >= runeCount*85 {
		contentClass = "text"
	} else if printableRunes*100 <= runeCount*40 {
		contentClass = "binary"
	}
	lengthBucket := targetHoneypotTCPResponseLengthBucket(responseBytes)
	if responseBytes <= 7 && contentClass != "text" {
		return "", contentClass, lengthBucket
	}
	var shape strings.Builder
	shape.Grow(min(len(classes), targetHoneypotTCPResponseShapeLimit))
	for start := 0; start < len(classes); {
		end := start + 1
		for end < len(classes) && classes[end] == classes[start] {
			end++
		}
		shape.WriteByte(classes[start])
		shape.WriteByte(targetHoneypotTCPResponseRunBucket(end - start))
		if shape.Len() > targetHoneypotTCPResponseShapeLimit {
			return "", contentClass, lengthBucket
		}
		start = end
	}
	if shape.Len() == 0 {
		return "", contentClass, lengthBucket
	}
	return targetHoneypotFeatureBytesHash(append([]byte("tcp-response-shape-v1\x00"), []byte(shape.String())...)), contentClass, lengthBucket
}

func targetHoneypotTCPResponseRunBucket(length int) byte {
	switch {
	case length <= 1:
		return '1'
	case length <= 2:
		return '2'
	case length <= 4:
		return '4'
	case length <= 8:
		return '8'
	case length <= 16:
		return 'a'
	case length <= 32:
		return 'b'
	default:
		return 'c'
	}
}

func targetHoneypotTCPResponseLengthBucket(length int) string {
	switch {
	case length < 8:
		return "under_8"
	case length <= 31:
		return "8_to_31"
	case length <= 127:
		return "32_to_127"
	case length <= 511:
		return "128_to_511"
	case length <= 2047:
		return "512_to_2047"
	case length <= 8191:
		return "2048_to_8191"
	default:
		return "8192_or_more"
	}
}

func targetHoneypotAssetFeatures(evidence *targetHoneypotAssessmentEvidence) *targetHoneypotAssetFeatureSnapshot {
	asset := evidence.Asset
	if asset == nil && len(evidence.RelatedServices) == 0 && len(evidence.RelatedFacts) == 0 && len(evidence.RelatedActivity) == 0 {
		return nil
	}
	features := &targetHoneypotAssetFeatureSnapshot{
		RelatedServiceCount: len(evidence.RelatedServices), RelatedFactCount: len(evidence.RelatedFacts),
		RelatedActivityCount: len(evidence.RelatedActivity),
	}
	if asset == nil {
		return features
	}
	features.AssetTypeSHA256 = targetHoneypotFeatureStringHash(asset.AssetType)
	features.ServiceTypeSHA256 = targetHoneypotFeatureStringHash(asset.ServiceType)
	features.ServiceNameSHA256 = targetHoneypotFeatureStringHash(asset.ServiceName)
	features.PageTitleSHA256 = targetHoneypotFeatureStringHash(asset.PageTitle)
	features.FaviconMMH3 = targetHoneypotFeatureSafeToken(asset.FaviconMMH3, 64)
	features.TechnologyCount = len(asset.Technologies)
	features.TechnologiesSHA256 = targetHoneypotFeatureStringHashes(asset.Technologies)
	features.OpenServiceCount = len(asset.OpenServices)
	openServices := make([]string, 0, len(asset.OpenServices))
	for _, service := range asset.OpenServices {
		if service.Port > 0 && service.Port <= 65535 {
			openServices = append(openServices, strconv.Itoa(service.Port)+":"+strings.ToLower(strings.TrimSpace(service.Service)))
		}
	}
	features.OpenServicesSHA256 = targetHoneypotFeatureStringsHash(openServices)
	features.ObservedHTTPStatus = asset.HTTPStatusCode
	features.ObservedHTTPContentLen = asset.HTTPContentLength
	return features
}

func targetHoneypotFeatureHeaderNames(headers map[string]string) []string {
	values := make([]string, 0, len(headers))
	for name := range headers {
		if name = strings.ToLower(strings.TrimSpace(name)); targetHoneypotFeatureSafeToken(name, 128) != "" {
			values = append(values, name)
		}
	}
	return targetHoneypotFeatureUniqueStrings(values, targetHoneypotFeatureHeaderLimit)
}

func targetHoneypotFeatureResponseHeaderNames(headers map[string][]string) []string {
	values := make([]string, 0, len(headers))
	for name := range headers {
		if name = strings.ToLower(strings.TrimSpace(name)); targetHoneypotFeatureSafeToken(name, 128) != "" {
			values = append(values, name)
		}
	}
	return targetHoneypotFeatureUniqueStrings(values, targetHoneypotFeatureHeaderLimit)
}

func targetHoneypotFeatureHasHeader(headers map[string][]string, want string) bool {
	for name := range headers {
		if strings.EqualFold(strings.TrimSpace(name), want) {
			return true
		}
	}
	return false
}

func targetHoneypotFeatureHeaderValueHash(headers map[string][]string, want string) string {
	var values []string
	for name, entries := range headers {
		if !strings.EqualFold(strings.TrimSpace(name), want) {
			continue
		}
		for _, value := range entries {
			if normalized := targetHoneypotFeatureNormalizeText(value); normalized != "" {
				values = append(values, normalized)
			}
		}
	}
	return targetHoneypotFeatureStringsHash(values)
}

func targetHoneypotFeatureHeaderValueShapeHashes(headers map[string][]string) []string {
	names := targetHoneypotFeatureResponseHeaderNames(headers)
	selected := make(map[string]struct{}, len(names))
	for _, name := range names {
		selected[name] = struct{}{}
	}
	headerNames := make([]string, 0, len(headers))
	for name := range headers {
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)
	valuesByName := make(map[string][]string, len(names))
	for _, rawName := range headerNames {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if _, ok := selected[name]; !ok {
			continue
		}
		values := valuesByName[name]
		for _, value := range headers[rawName] {
			if len(values) == 16 {
				break
			}
			values = append(values, value)
		}
		valuesByName[name] = values
	}
	var hashes []string
	for _, name := range names {
		values := valuesByName[name]
		sort.Strings(values)
		seen := make(map[string]struct{}, 4)
		for _, value := range values {
			shape := targetHoneypotFeatureHeaderValueShape(value)
			if shape == "" {
				continue
			}
			if _, exists := seen[shape]; exists {
				continue
			}
			seen[shape] = struct{}{}
			token := name + "\x00" + shape
			hashes = append(hashes, targetHoneypotFeatureBytesHash(append([]byte("http-header-value-shape\x00"), []byte(token)...)))
			if len(seen) == 4 {
				break
			}
		}
	}
	return targetHoneypotFeatureUniqueStrings(hashes, targetHoneypotFeatureListLimit)
}

func targetHoneypotFeatureHeaderValueShape(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > targetHoneypotSetCookieValueLimit {
		return ""
	}
	return targetHoneypotCookieValueClass(value) + ":" + targetHoneypotCookieValueLengthBucket(len(value))
}

func targetHoneypotFeatureContentType(headers map[string][]string) string {
	for name, values := range headers {
		if !strings.EqualFold(strings.TrimSpace(name), "content-type") {
			continue
		}
		for _, value := range values {
			mediaType, _, err := mime.ParseMediaType(value)
			if err == nil {
				return strings.ToLower(mediaType)
			}
		}
	}
	return ""
}

func targetHoneypotFeatureAuthSchemes(headers map[string][]string) []string {
	var schemes []string
	for name, values := range headers {
		if !strings.EqualFold(strings.TrimSpace(name), "www-authenticate") {
			continue
		}
		for _, value := range values {
			fields := strings.Fields(value)
			if len(fields) > 0 {
				if scheme := targetHoneypotFeatureSafeToken(fields[0], 32); scheme != "" {
					schemes = append(schemes, strings.ToLower(scheme))
				}
			}
		}
	}
	return targetHoneypotFeatureUniqueStrings(schemes, 8)
}

func targetHoneypotFeatureMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if len(method) == 0 || len(method) > 32 {
		return ""
	}
	return targetHoneypotFeatureSafeToken(method, 32)
}

func targetHoneypotPathSegmentShape(segment string) string {
	if targetHoneypotFeatureAllDigits(segment) {
		return "numeric"
	}
	if targetHoneypotFeatureUUID(segment) {
		return "uuid"
	}
	if len(segment) >= 8 && targetHoneypotFeatureAllHex(segment) {
		return "hex"
	}
	return "literal"
}

func targetHoneypotFeatureAllDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func targetHoneypotFeatureAllHex(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if !(char >= '0' && char <= '9') && !(char >= 'a' && char <= 'f') && !(char >= 'A' && char <= 'F') {
			return false
		}
	}
	return true
}

func targetHoneypotFeatureUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if char != '-' {
				return false
			}
			continue
		}
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')) {
			return false
		}
	}
	return true
}

func targetHoneypotFeatureSafeToken(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) == 0 || len(value) > limit {
		return ""
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') && !(char >= '0' && char <= '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~", char) {
			return ""
		}
	}
	return value
}

func targetHoneypotFeatureProtocolToken(value string, limit int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), "_")
	if len(value) == 0 || len(value) > limit {
		return ""
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') && !(char >= '0' && char <= '9') && !strings.ContainsRune("._/+-", char) {
			return ""
		}
	}
	return value
}

func targetHoneypotFeatureFingerprint(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(value); err != nil {
		return ""
	}
	return value
}

func targetHoneypotFeatureBytesHash(value []byte) string {
	if len(value) > targetHoneypotFeatureHashByteLimit {
		value = value[:targetHoneypotFeatureHashByteLimit]
	}
	hash := sha256.Sum256(value)
	return hex.EncodeToString(hash[:])
}

func targetHoneypotFeatureStringHash(value string) string {
	value = targetHoneypotFeatureNormalizeText(value)
	if value == "" {
		return ""
	}
	return targetHoneypotFeatureBytesHash([]byte(value))
}

func targetHoneypotFeatureStringsHash(values []string) string {
	values = targetHoneypotFeatureUniqueStrings(values, targetHoneypotFeatureListLimit)
	if len(values) == 0 {
		return ""
	}
	return targetHoneypotFeatureStringHash(strings.Join(values, "\x00"))
}

func targetHoneypotFeatureStringHashes(values []string) []string {
	hashes := make([]string, 0, len(values))
	for _, value := range values {
		if fingerprint := targetHoneypotFeatureStringHash(value); fingerprint != "" {
			hashes = append(hashes, fingerprint)
		}
	}
	sort.Strings(hashes)
	if len(hashes) > targetHoneypotFeatureListLimit {
		hashes = hashes[:targetHoneypotFeatureListLimit]
	}
	return hashes
}

func targetHoneypotFeatureUniqueStrings(values []string, limit int) []string {
	if len(values) == 0 {
		return nil
	}
	sort.Strings(values)
	result := make([]string, 0, min(len(values), limit))
	previous := ""
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || value == previous {
			continue
		}
		result = append(result, value)
		previous = value
		if len(result) == limit {
			break
		}
	}
	return result
}

func targetHoneypotFeatureNormalizeText(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(value), " "))
}

func (s *Server) persistTargetHoneypotFeatureSnapshot(taskID, riskID int64, source string, signal agent.TargetHoneypotSignal, evidence *targetHoneypotAssessmentEvidence) error {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 || riskID <= 0 {
		return db.ErrTaskTargetHoneypotInvalid
	}
	if signal.TaskID != taskID {
		return db.ErrTaskTargetHoneypotInvalid
	}
	risk, err := s.m.pg.TaskTargetHoneypotByID(taskID, riskID)
	if err != nil {
		return err
	}
	if risk.AssetID != signal.AssetID {
		return db.ErrTaskTargetHoneypotInvalid
	}
	featureEvidence := evidence
	if evidence == nil || evidence.Asset == nil {
		assets, assetErr := s.m.Assets().GetByIDsInScope(taskID, []int64{risk.AssetID})
		switch {
		case assetErr != nil:
			log.Printf("[target-honeypot] task %d risk %d 读取任务范围资产特征失败: %v", taskID, riskID, assetErr)
		case len(assets) == 1 && assets[0] != nil && assets[0].ID == risk.AssetID:
			featureEvidence = targetHoneypotEvidenceWithAsset(evidence, assets[0])
		default:
			log.Printf("[target-honeypot] task %d risk %d 任务范围内缺少资产特征 (asset_count=%d)", taskID, riskID, len(assets))
		}
	}
	features, err := targetHoneypotFeatureSnapshot(source, signal, featureEvidence)
	if err != nil {
		return err
	}
	_, err = s.m.pg.CreateTaskTargetHoneypotFeatureSnapshot(db.TaskTargetHoneypotFeatureSnapshotInput{
		TaskID: taskID, RiskID: riskID, IntentID: signal.IntentID,
		FeatureVersion: targetHoneypotFeatureVersion, Features: features,
	})
	return err
}

func targetHoneypotFeatureSignalForRisk(signal agent.TargetHoneypotSignal, risk *db.TaskTargetHoneypot) agent.TargetHoneypotSignal {
	if risk == nil {
		return signal
	}
	signal.TaskID = risk.TaskID
	signal.AssetID = risk.AssetID
	if risk.Port != nil {
		signal.Port = *risk.Port
	}
	signal.Scheme = risk.Scheme
	signal.ApplicationProtocol = risk.ApplicationProtocol
	return signal
}
