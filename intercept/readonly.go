package intercept

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"strings"
)

const readOnlyRuleName = "确定性只读规则"

// deterministicReadOnlyDecision allows only tool calls whose direct effect is
// provably read-only under the built-in review policy. Shell operators,
// write-capable flags, unknown commands and non-GET HTTP requests fall through
// to the fallback judge or human approval.
func deterministicReadOnlyDecision(tool string, arguments json.RawMessage) (Decision, bool) {
	switch tool {
	case "WebFetch":
		return readOnlyWebFetchDecision(arguments)
	case "Bash":
		return readOnlyBashDecision(arguments)
	default:
		return Decision{}, false
	}
}

func readOnlyAllowDecision(reason string) Decision {
	return Decision{
		Action:       "allow",
		RuleName:     readOnlyRuleName,
		Message:      "确定性只读规则放行：" + reason,
		ConfigDigest: digestInput([]byte(`{"deterministic_rule":"read_only","version":1}`)),
	}
}

func decodeSingleJSON(arguments json.RawMessage, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(arguments))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return false
	}
	return decoder.Decode(&struct{}{}) == io.EOF
}

func readOnlyWebFetchDecision(arguments json.RawMessage) (Decision, bool) {
	var input struct {
		URL     string `json:"url"`
		Extract bool   `json:"extract"`
	}
	if !decodeSingleJSON(arguments, &input) {
		return Decision{}, false
	}
	target, err := url.Parse(strings.TrimSpace(input.URL))
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil {
		return Decision{}, false
	}
	return readOnlyAllowDecision("只读 WebFetch GET 请求"), true
}

// readOnlyShellCommands lists commands that only read and write to stdout.
// Commands with output-file options or code-execution hooks (including ss -K
// and file -C) are absent or rejected by readOnlyShellCommandAllowed and stay
// with the fallback judge.
var readOnlyShellCommands = map[string]bool{
	"cat": true, "ls": true, "pwd": true, "head": true, "tail": true, "wc": true,
	"grep": true, "egrep": true, "fgrep": true, "stat": true, "file": true,
	"id": true, "whoami": true, "uname": true, "which": true, "echo": true,
	"printf": true, "basename": true, "dirname": true, "realpath": true,
	"readlink": true, "du": true, "df": true, "ps": true,
	"netstat": true, "printenv": true, "jq": true, "hexdump": true, "od": true,
	"strings": true, "cut": true, "tr": true, "diff": true,
	"md5sum": true, "sha1sum": true, "sha256sum": true,
}

func readOnlyShellCommandAllowed(tokens []string) bool {
	if !readOnlyShellCommands[tokens[0]] {
		return false
	}
	if tokens[0] == "file" {
		// file -C compiles a magic file to disk instead of only printing.
		for _, arg := range tokens[1:] {
			if arg == "--compile" || (strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsRune(arg[1:], 'C')) {
				return false
			}
		}
	}
	return true
}

func readOnlyBashDecision(arguments json.RawMessage) (Decision, bool) {
	var input struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if !decodeSingleJSON(arguments, &input) {
		return Decision{}, false
	}
	tokens, ok := readOnlyShellTokens(input.Command)
	if !ok {
		return Decision{}, false
	}
	if tokens[0] == "curl" {
		if !readOnlyCurlCommand(tokens) {
			return Decision{}, false
		}
		return readOnlyAllowDecision("只读 curl GET 请求"), true
	}
	if readOnlyShellCommandAllowed(tokens) {
		return readOnlyAllowDecision("只读 shell 命令"), true
	}
	return Decision{}, false
}

// readOnlyShellTokens accepts only one simple command: no pipes, redirections,
// command substitution, variable expansion, escapes or newlines. Single-quoted
// content is literal to the shell and may contain metacharacters.
func readOnlyShellTokens(command string) ([]string, bool) {
	const (
		stateBare = iota
		stateSingle
		stateDouble
	)
	var tokens []string
	var current strings.Builder
	inToken := false
	state := stateBare
	flush := func() {
		if inToken {
			tokens = append(tokens, current.String())
			current.Reset()
			inToken = false
		}
	}
	for i := 0; i < len(command); i++ {
		c := command[i]
		if c == 0 || c == '\n' || c == '\r' {
			return nil, false
		}
		switch state {
		case stateSingle:
			if c == '\'' {
				state = stateBare
			} else {
				current.WriteByte(c)
			}
			continue
		case stateDouble:
			switch c {
			case '"':
				state = stateBare
			case '$', '`', '\\':
				return nil, false
			default:
				current.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t':
			flush()
		case '\'':
			inToken = true
			state = stateSingle
		case '"':
			inToken = true
			state = stateDouble
		case ';', '|', '&', '<', '>', '(', ')', '$', '`', '\\', '!':
			return nil, false
		default:
			inToken = true
			current.WriteByte(c)
		}
	}
	if state != stateBare {
		return nil, false
	}
	flush()
	if len(tokens) == 0 {
		return nil, false
	}
	return tokens, true
}

func readOnlyPositiveIntToken(token string) bool {
	if token == "" || len(token) > 9 {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return false
		}
	}
	return true
}

func readOnlyCurlCommand(tokens []string) bool {
	if len(tokens) < 2 {
		return false
	}
	hasURL := false
	for i := 1; i < len(tokens); i++ {
		arg := tokens[i]
		if strings.HasPrefix(arg, "-") && arg != "-" {
			switch arg {
			case "-s", "-S", "-i", "-I", "-k", "-L":
			case "-m", "--max-time", "--connect-timeout":
				if i+1 >= len(tokens) || !readOnlyPositiveIntToken(tokens[i+1]) {
					return false
				}
				i++
			case "-A", "--user-agent":
				if i+1 >= len(tokens) {
					return false
				}
				i++
			default:
				// Combined short boolean flags only, e.g. -sS or -kL.
				if strings.HasPrefix(arg, "--") || len(arg) < 3 {
					return false
				}
				for _, flag := range arg[1:] {
					if !strings.ContainsRune("sSiIkL", flag) {
						return false
					}
				}
			}
			continue
		}
		target, err := url.Parse(arg)
		if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil {
			return false
		}
		hasURL = true
	}
	return hasURL
}
