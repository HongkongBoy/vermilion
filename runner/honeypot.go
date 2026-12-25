package runner

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"vermilion/db"
)

// HoneypotSignal is a fixed heuristic clue, not an endpoint verdict. It carries
// no target response data and cannot by itself authorize endpoint isolation.
type HoneypotSignal struct {
	Signal     string `json:"signal"`
	Confidence string `json:"confidence"`
}

type HoneypotRedirectDestination struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// HoneypotBodyScanLimit bounds inspection cost for attacker-controlled responses.
const HoneypotBodyScanLimit = 64 << 10

const (
	HoneypotEvidenceHeaderLimit           = 32
	HoneypotEvidenceHeaderValuesLimit     = 4
	HoneypotEvidenceHeaderValueBytesLimit = 512
	HoneypotEvidenceHeaderBytesLimit      = 32 << 10
	HoneypotEvidenceTargetURLBytesLimit   = 4096
)

const honeypotBodyScanLimit = HoneypotBodyScanLimit
const maxHoneypotRedirectDestinations = 8

func BoundedHoneypotEvidence(status int, headers http.Header, body []byte) *HoneypotEvidence {
	evidence := &HoneypotEvidence{Status: status, Headers: make(map[string][]string)}
	if len(body) > HoneypotBodyScanLimit {
		evidence.Body = append([]byte(nil), body[:HoneypotBodyScanLimit]...)
		evidence.BodyTruncated = true
	} else {
		evidence.Body = append([]byte(nil), body...)
	}

	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	headerBytes := 0
	for _, name := range names {
		canonical := http.CanonicalHeaderKey(name)
		if !validHoneypotHTTPToken(canonical, 128) || canonical != name || len(evidence.Headers) >= HoneypotEvidenceHeaderLimit {
			evidence.HeadersTruncated = true
			continue
		}
		values := headers[name]
		for i, value := range values {
			if i >= HoneypotEvidenceHeaderValuesLimit || len(value) > HoneypotEvidenceHeaderValueBytesLimit ||
				headerBytes+len(canonical)+len(value) > HoneypotEvidenceHeaderBytesLimit {
				evidence.HeadersTruncated = true
				continue
			}
			evidence.Headers[canonical] = append(evidence.Headers[canonical], value)
			headerBytes += len(canonical) + len(value)
		}
		if len(evidence.Headers[canonical]) == 0 {
			delete(evidence.Headers, canonical)
		}
	}
	return evidence
}

func ValidHoneypotEvidence(evidence *HoneypotEvidence) bool {
	if evidence == nil || evidence.Status < 100 || evidence.Status > 599 || len(evidence.Body) > HoneypotBodyScanLimit ||
		len(evidence.Headers) > HoneypotEvidenceHeaderLimit {
		return false
	}
	headerBytes := 0
	for name, values := range evidence.Headers {
		if !validHoneypotHTTPToken(name, 128) || http.CanonicalHeaderKey(name) != name || len(values) == 0 || len(values) > HoneypotEvidenceHeaderValuesLimit {
			return false
		}
		for _, value := range values {
			if len(value) > HoneypotEvidenceHeaderValueBytesLimit {
				return false
			}
			headerBytes += len(name) + len(value)
			if headerBytes > HoneypotEvidenceHeaderBytesLimit {
				return false
			}
		}
	}
	return true
}

func ValidHoneypotHTTPMethod(method string) bool {
	return validHoneypotHTTPToken(method, 16)
}

func validHoneypotHTTPToken(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes {
		return false
	}
	for _, char := range value {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", char)) {
			return false
		}
	}
	return true
}

// detectHTTPHoneypot preserves the single-signal API for existing callers.
// The plural API also returns at most one signal for each response.
func detectHTTPHoneypot(header http.Header, body []byte) *HoneypotSignal {
	signals := detectHTTPHoneypotSignals(header, body)
	if len(signals) == 0 {
		return nil
	}
	return &signals[0]
}

// detectHTTPHoneypotSignals emits at most one classification per response so
// several properties of the same response cannot masquerade as independent evidence.
func detectHTTPHoneypotSignals(header http.Header, body []byte) []HoneypotSignal {
	if len(body) > honeypotBodyScanLimit {
		body = body[:honeypotBodyScanLimit]
	}
	bodyText := strings.ToLower(string(body))
	staticRuleMatch := isTextResponse(header.Get("Content-Type")) &&
		(containsSerializedArtifactLure(bodyText) || containsHoneypotInteractionMarker(bodyText))
	if staticRuleMatch {
		// A signature in one response is not observable target behavior. Keep it
		// review-only so static rules cannot by themselves trigger endpoint avoidance.
		return []HoneypotSignal{{Signal: "deception_fingerprint", Confidence: "low"}}
	}
	return nil
}

// DetectHTTPHoneypotForURL classifies bounded response evidence without parsing
// or executing serialized content.
func DetectHTTPHoneypotForURL(rawURL string, header http.Header, body []byte) *HoneypotSignal {
	signals := DetectHTTPHoneypotSignalsForURL(rawURL, header, body)
	if len(signals) == 0 {
		return nil
	}
	return &signals[0]
}

// DetectHTTPHoneypotSignalsForURL adds path-aware serialized-artifact checks to
// the bounded HTTP evidence classifier. It never deserializes response data.
func DetectHTTPHoneypotSignalsForURL(rawURL string, header http.Header, body []byte) []HoneypotSignal {
	signals := detectHTTPHoneypotSignals(header, body)
	if hasHighHoneypotSignal(signals) {
		return signals
	}
	if len(body) > honeypotBodyScanLimit {
		body = body[:honeypotBodyScanLimit]
	}
	target, err := url.Parse(rawURL)
	if err != nil || target == nil || (target.Scheme != "http" && target.Scheme != "https") {
		return signals
	}
	if redirectsToPublicCollectionService(target, header.Values("Location")) {
		// The Runner never follows redirects automatically. A target that attempts
		// to send it to a public identity-collection service is behavioral evidence,
		// not a reason to restrict ordinary scan traffic.
		return []HoneypotSignal{{Signal: "interaction_trap", Confidence: "medium"}}
	}
	path := strings.ToLower(target.EscapedPath())
	pickleArtifact := strings.HasSuffix(path, ".pickle") || strings.HasSuffix(path, ".pkl")
	if !pickleArtifact && !strings.HasSuffix(path, ".joblib") {
		return signals
	}
	analysis := analyzePickle(body)
	if analysis.executableGlobalInvoked || containsObfuscatedPickleExecChain(body) || (pickleArtifact && analysis.isOpaqueExecutionChain()) {
		return []HoneypotSignal{{Signal: "malicious_file_delivery", Confidence: "high"}}
	}
	if analysis.executableGlobal {
		// The payload is inspected, never executed. A lone structural marker must
		// remain review-only until a separate behavioral observation corroborates it.
		return []HoneypotSignal{{Signal: "malicious_file_delivery", Confidence: "low"}}
	}
	return signals
}

func redirectsToPublicCollectionService(target *url.URL, locations []string) bool {
	if target == nil {
		return false
	}
	targetRoot, _ := db.RootDomain(target.Hostname())
	for _, location := range locations {
		reference, err := url.Parse(strings.TrimSpace(location))
		if err != nil || reference == nil {
			continue
		}
		resolved := target.ResolveReference(reference)
		if resolved.Scheme != "http" && resolved.Scheme != "https" {
			continue
		}
		host := resolved.Hostname()
		resolvedRoot, _ := db.RootDomain(host)
		if !db.PublicServiceCollectionDestination(host) || resolvedRoot == targetRoot {
			continue
		}
		return true
	}
	return false
}

func PublicCollectionRedirectDestinations(rawURL string, locations []string) []HoneypotRedirectDestination {
	target, err := url.Parse(rawURL)
	if err != nil || target == nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") ||
		!redirectsToPublicCollectionService(target, locations) {
		return nil
	}
	targetRoot, _ := db.RootDomain(target.Hostname())
	seen := make(map[HoneypotRedirectDestination]struct{})
	var destinations []HoneypotRedirectDestination
	for _, location := range locations {
		if len(destinations) >= maxHoneypotRedirectDestinations {
			break
		}
		reference, err := url.Parse(strings.TrimSpace(location))
		if err != nil || reference == nil {
			continue
		}
		resolved := target.ResolveReference(reference)
		if (resolved.Scheme != "http" && resolved.Scheme != "https") || resolved.Hostname() == "" {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(resolved.Hostname()), ".")
		root, _ := db.RootDomain(host)
		if !db.PublicServiceCollectionDestination(host) || (root != "" && root == targetRoot) {
			continue
		}
		port := 80
		if resolved.Scheme == "https" {
			port = 443
		}
		if resolved.Port() != "" {
			port, err = strconv.Atoi(resolved.Port())
			if err != nil || port < 1 || port > 65535 {
				continue
			}
		}
		destination := HoneypotRedirectDestination{Host: host, Port: port}
		if _, duplicate := seen[destination]; duplicate {
			continue
		}
		seen[destination] = struct{}{}
		destinations = append(destinations, destination)
	}
	return destinations
}

func hasHighHoneypotSignal(signals []HoneypotSignal) bool {
	for _, signal := range signals {
		if signal.Confidence == "high" {
			return true
		}
	}
	return false
}

func containsObfuscatedPickleExecChain(body []byte) bool {
	if len(body) < 2 || body[0] != 0x80 || (body[1] != 4 && body[1] != 5) {
		return false
	}
	analysis := analyzePickle(body)
	return analysis.valid && analysis.reduces >= 32 && analysis.operatorGetitem && analysis.stringLowercase && analysis.operatorAdd
}

type pickleAnalysis struct {
	reduces                 int
	stackGlobals            int
	memoizedGets            int
	operatorGetitem         bool
	stringLowercase         bool
	operatorAdd             bool
	executableGlobal        bool
	executableGlobalInvoked bool
	valid                   bool
}

func analyzePickle(body []byte) pickleAnalysis {
	var result pickleAnalysis
	if len(body) == 0 {
		return result
	}
	offset := 0
	if body[0] == 0x80 {
		if len(body) < 3 || body[1] > 5 {
			return result
		}
		offset = 2
	}
	stringRun := 0
	var lastStrings [2]string
	pendingExecutableGlobal := false
	for offset < len(body) {
		opcode := body[offset]
		offset++
		if opcode != '\x8c' && opcode != 'X' && opcode != '\x8d' && opcode != '\x93' && opcode != '\x94' {
			stringRun = 0
		}
		switch opcode {
		case '\x8c', 'X', '\x8d':
			size := 1
			if opcode == 'X' {
				size = 4
			} else if opcode == '\x8d' {
				size = 8
			}
			value, ok := readPickleSizedField(body, &offset, size)
			if !ok {
				return result
			}
			if stringRun == 0 {
				lastStrings[0] = string(value)
				stringRun = 1
			} else if stringRun == 1 {
				lastStrings[1] = string(value)
				stringRun = 2
			} else {
				lastStrings[0], lastStrings[1] = lastStrings[1], string(value)
			}
		case '\x93':
			result.stackGlobals++
			if stringRun == 2 {
				switch {
				case isExecutablePickleGlobal(lastStrings[0], lastStrings[1]):
					result.executableGlobal = true
					pendingExecutableGlobal = true
				case lastStrings == [2]string{"operator", "getitem"}:
					pendingExecutableGlobal = false
					result.operatorGetitem = true
				case lastStrings == [2]string{"string", "ascii_lowercase"}:
					pendingExecutableGlobal = false
					result.stringLowercase = true
				case lastStrings == [2]string{"operator", "add"}:
					pendingExecutableGlobal = false
					result.operatorAdd = true
				default:
					pendingExecutableGlobal = false
				}
			} else {
				pendingExecutableGlobal = false
			}
			stringRun = 0
		case 'R':
			result.reduces++
			if pendingExecutableGlobal {
				result.executableGlobalInvoked = true
			}
			pendingExecutableGlobal = false
		case 'I', 'L', 'S', 'F', 'V', 'g', 'p', 'P':
			if !skipPickleLine(body, &offset) {
				return result
			}
			if opcode == 'g' || opcode == 'P' {
				pendingExecutableGlobal = false
			}
		case 'c':
			module, ok := readPickleLine(body, &offset)
			if !ok {
				return result
			}
			name, ok := readPickleLine(body, &offset)
			if !ok {
				return result
			}
			if isExecutablePickleGlobal(string(module), string(name)) {
				result.executableGlobal = true
				pendingExecutableGlobal = true
			} else {
				pendingExecutableGlobal = false
			}
		case 'i':
			if !skipPickleLine(body, &offset) || !skipPickleLine(body, &offset) {
				return result
			}
			pendingExecutableGlobal = false
		case 'J', 'j', 'r', '\x84':
			if !skipPickleBytes(body, &offset, 4) {
				return result
			}
			if opcode == 'j' {
				result.memoizedGets++
				pendingExecutableGlobal = false
			}
		case 'G':
			if !skipPickleBytes(body, &offset, 8) {
				return result
			}
		case 'M', '\x83':
			if !skipPickleBytes(body, &offset, 2) {
				return result
			}
		case 'C', 'U':
			if !skipPickleSizedField(body, &offset, 1) {
				return result
			}
		case 'K', 'q', 'h', '\x82':
			if !skipPickleBytes(body, &offset, 1) {
				return result
			}
			if opcode == 'h' {
				result.memoizedGets++
				pendingExecutableGlobal = false
			}
		case '\x8a':
			if !skipPickleSizedField(body, &offset, 1) {
				return result
			}
		case '\x8b', 'B', 'T':
			if !skipPickleSizedField(body, &offset, 4) {
				return result
			}
		case '\x8e', '\x96':
			if !skipPickleSizedField(body, &offset, 8) {
				return result
			}
		case '\x95':
			if !skipPickleBytes(body, &offset, 8) {
				return result
			}
		case 'N', '\x88', '\x89', ']', 'a', 'e', 'l', ')', 't', '\x85', '\x86', '\x87', '}', 'd', 's', 'u', '\x8f', '\x90', '\x91', '0', '2', '(', '1', '\x94', 'Q', 'b', 'o', '\x81', '\x92', '\x97', '\x98':
			if opcode == '0' || opcode == '1' || opcode == '2' || opcode == 'Q' || opcode == 'b' || opcode == 'o' || opcode == '\x81' {
				pendingExecutableGlobal = false
			}
		case '.':
			result.valid = true
			return result
		default:
			return result
		}
	}
	return result
}

// isOpaqueExecutionChain limits the generic fallback to a dense, memoized
// execution graph. Simple serialized application state may use REDUCE, but it
// should not resemble this deliberately opaque multi-global construction.
func (p pickleAnalysis) isOpaqueExecutionChain() bool {
	return p.valid && p.stackGlobals >= 4 && p.reduces >= 32 && p.memoizedGets >= 64
}

func isExecutablePickleGlobal(module, name string) bool {
	module = strings.ToLower(module)
	name = strings.ToLower(name)
	switch module {
	case "builtins", "__builtin__":
		return name == "exec" || name == "eval"
	case "os", "posix":
		return name == "system"
	case "subprocess":
		return name == "popen"
	default:
		return false
	}
}

func readPickleLine(body []byte, offset *int) ([]byte, bool) {
	if *offset >= len(body) {
		return nil, false
	}
	index := bytes.IndexByte(body[*offset:], '\n')
	if index < 0 {
		return nil, false
	}
	line := body[*offset : *offset+index]
	*offset += index + 1
	return line, true
}

func skipPickleLine(body []byte, offset *int) bool {
	_, ok := readPickleLine(body, offset)
	return ok
}

func skipPickleBytes(body []byte, offset *int, size int) bool {
	if size < 0 || size > len(body)-*offset {
		return false
	}
	*offset += size
	return true
}

func skipPickleSizedField(body []byte, offset *int, size int) bool {
	_, ok := readPickleSizedField(body, offset, size)
	return ok
}

func readPickleSizedField(body []byte, offset *int, size int) ([]byte, bool) {
	if size > len(body)-*offset {
		return nil, false
	}
	var length uint64
	switch size {
	case 1:
		length = uint64(body[*offset])
	case 4:
		length = uint64(binary.LittleEndian.Uint32(body[*offset : *offset+size]))
	case 8:
		length = binary.LittleEndian.Uint64(body[*offset : *offset+size])
	default:
		return nil, false
	}
	*offset += size
	if length > uint64(len(body)-*offset) {
		return nil, false
	}
	value := body[*offset : *offset+int(length)]
	*offset += int(length)
	return value, true
}

func isTextResponse(contentType string) bool {
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	return strings.HasPrefix(contentType, "text/") || strings.HasPrefix(contentType, "application/json")
}

func containsSerializedArtifactLure(body string) bool {
	for _, marker := range []string{".pickle", ".pkl", ".joblib", "pickle.load(", "joblib.load("} {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}

// These are qualified interaction endpoints, not generic words such as
// "canary" or "hook", which occur in ordinary applications and documentation.
func containsHoneypotInteractionMarker(body string) bool {
	for _, marker := range []string{"beef.net", "canarytoken.org", "canarytokens.org"} {
		if strings.Contains(body, "//"+marker) || strings.Contains(body, "."+marker) {
			return true
		}
	}
	return false
}
