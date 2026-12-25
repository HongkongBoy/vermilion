package honeypotrules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

const ProxyRuleBlockingHeader = "X-Sandbox-Egress-Rule-Blocking"

// Rule exposes only the stable classifier fields needed by enforcement and audit views.
type Rule struct {
	ID     string
	Type   int
	Reason string
}

type ruleDefinition struct {
	ID      string `json:"id"`
	Type    int    `json:"type"`
	Reason  string `json:"reason"`
	Pattern string `json:"pattern"`
	Flags   string `json:"flags"`
}

type compiledRule struct {
	Rule
	domain string
	urlRE  *regexp.Regexp
}

//go:embed rules.json
var rulesJSON []byte

var (
	compiledRules []compiledRule
	rulesByID     map[string]Rule
)

func init() {
	var definitions []ruleDefinition
	if err := json.Unmarshal(rulesJSON, &definitions); err != nil {
		panic(fmt.Errorf("decode honeypot egress rules: %w", err))
	}
	compiledRules = make([]compiledRule, 0, len(definitions))
	rulesByID = make(map[string]Rule, len(definitions))
	for _, definition := range definitions {
		if definition.ID == "" || definition.Reason == "" || (definition.Type != 3 && definition.Type != 4 && definition.Type != 5) {
			panic("invalid honeypot egress rule definition")
		}
		compiled := compiledRule{Rule: Rule{ID: definition.ID, Type: definition.Type, Reason: definition.Reason}}
		if definition.Type == 4 {
			compiled.domain = strings.ToLower(strings.ReplaceAll(definition.Pattern, `\`, ""))
			if !validRuleDomain(compiled.domain) {
				panic("invalid honeypot egress domain rule")
			}
		} else {
			pattern := strings.ReplaceAll(definition.Pattern, `\-`, "-")
			pattern = strings.ReplaceAll(pattern, `\=`, "=")
			pattern = strings.ReplaceAll(pattern, `\/`, "/")
			if definition.Flags != "" {
				pattern = "(?" + definition.Flags + ")" + pattern
			}
			compiled.urlRE = regexp.MustCompile(pattern)
		}
		compiledRules = append(compiledRules, compiled)
		rulesByID[definition.ID] = compiled.Rule
	}
}

func validRuleDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

// Lookup returns the canonical rule description for a stable rule identifier.
func Lookup(id string) (Rule, bool) {
	rule, ok := rulesByID[id]
	return rule, ok
}

// MatchURL applies the provided type 3, 4, and 5 rules to a complete HTTP URL.
func MatchURL(rawURL string) (Rule, bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return Rule{}, false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	for _, rule := range compiledRules {
		if rule.domain != "" {
			if hostMatchesDomain(host, rule.domain) {
				return rule.Rule, true
			}
			continue
		}
		if rule.urlRE.MatchString(rawURL) {
			return rule.Rule, true
		}
	}
	return Rule{}, false
}

// MatchHost checks rules visible before a request URL is available, such as CONNECT and SOCKS.
func MatchHost(host string) (Rule, bool) {
	host = strings.Trim(strings.TrimSpace(strings.ToLower(host)), "[]")
	if host == "" {
		return Rule{}, false
	}
	authority := host
	if net.ParseIP(host) != nil && strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	return MatchURL((&url.URL{Scheme: "https", Host: authority, Path: "/"}).String())
}

func hostMatchesDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}
