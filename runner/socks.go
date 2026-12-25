package runner

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func runnerSOCKSConfig(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.Port() == "" || (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("runner SOCKS proxy must be a socks5 or socks5h URL with host and port")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || strings.ContainsAny(u.Hostname(), "\r\n\t #") {
		return "", fmt.Errorf("runner SOCKS proxy host or port is invalid")
	}
	return fmt.Sprintf("strict_chain\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n[ProxyList]\nsocks5 %s %d\n", u.Hostname(), port), nil
}
