package runner

import (
	"strings"
	"testing"
)

func TestRunnerSOCKSConfigAndEnvironment(t *testing.T) {
	const proxy = "socks5h://192.0.2.2:8796"
	config, err := runnerSOCKSConfig(proxy)
	if err != nil || !strings.Contains(config, "proxy_dns\n") || !strings.Contains(config, "socks5 192.0.2.2 8796\n") {
		t.Fatalf("proxy config=%q err=%v", config, err)
	}
	env := runnerEnv("/scratch", "/scratch/tmp", "http://192.0.2.2:8792", "", "", proxy)
	counts := map[string]int{}
	values := map[string]string{}
	for _, pair := range env {
		key, value, _ := strings.Cut(pair, "=")
		counts[key]++
		values[key] = value
	}
	if counts["ALL_PROXY"] != 1 || values["ALL_PROXY"] != proxy || values["HTTP_PROXY"] != "http://192.0.2.2:8792" || values["HTTPS_PROXY"] != "http://192.0.2.2:8792" {
		t.Fatalf("proxy environment=%v", env)
	}
	for _, invalid := range []string{"http://192.0.2.2:8796", "socks5h://192.0.2.2:0", "socks5h://192.0.2.2:65536", "socks5h://user:password@192.0.2.2:8796"} {
		if _, err := runnerSOCKSConfig(invalid); err == nil {
			t.Errorf("invalid URL accepted: %q", invalid)
		}
	}
}
