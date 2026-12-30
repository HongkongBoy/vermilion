// webfuzz.go：WebFuzz（replayd 旁挂）的状态探测与打开入口。
// replayd 是独立回环 origin（根路径资源/WS），因此本文件不做子路径反代，
// 只负责读取 launcher 配置、探测 health、并通过一次性 token 跳转换取 Cookie。
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	webfuzzURLEnv     = "VERMILION_REPLAYD_URL"
	webfuzzTokenEnv   = "VERMILION_MCP_SECRET_REPLAYD_TOKEN"
	webfuzzDirEnv     = "VERMILION_REPLAYD_DIR"
	webfuzzMCPName    = "replayd"
	webfuzzProbeLimit = 1500 * time.Millisecond
)

type webfuzzConfig struct {
	Dir        string
	URL        string
	Token      string
	Installed  bool
	Configured bool
}

type replaydHealth struct {
	Status       string             `json:"status"`
	Version      string             `json:"version"`
	Commit       string             `json:"commit"`
	BuildTime    string             `json:"buildTime"`
	OS           string             `json:"os"`
	Arch         string             `json:"arch"`
	Listen       string             `json:"listen"`
	DataDir      string             `json:"dataDir"`
	UptimeMS     int64              `json:"uptimeMs"`
	AuthRequired bool               `json:"authRequired"`
	FlowCount    int64              `json:"flowCount"`
	Database     string             `json:"database"`
	Proxy        replaydProxyHealth `json:"proxy"`
}

type replaydProxyHealth struct {
	Running bool   `json:"running"`
	Listen  string `json:"listen"`
	CAReady bool   `json:"caReady"`
}

var replaydProbeClient = &http.Client{
	Timeout: webfuzzProbeLimit,
	Transport: &http.Transport{
		Proxy: nil, // replayd is a loopback sidecar; never route probes through a user proxy.
	},
}

func webfuzzTrimBase(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func readTextFileTrimmed(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// webfuzzDirectory returns the deployment's webfuzz folder. The executable
// directory wins in installed builds; the working directory is a source-run
// fallback. VERMILION_REPLAYD_DIR is an explicit override for tests/custom
// installs.
func webfuzzDirectory() string {
	if dir := strings.TrimSpace(os.Getenv(webfuzzDirEnv)); dir != "" {
		return dir
	}
	var candidates []string
	if exe, err := os.Executable(); err == nil && exe != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "webfuzz"))
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		candidates = append(candidates, filepath.Join(cwd, "webfuzz"))
	}
	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return "webfuzz"
}

func webfuzzRuntimeConfigFrom(dir string) webfuzzConfig {
	cfg := webfuzzConfig{
		Dir:   dir,
		URL:   webfuzzTrimBase(os.Getenv(webfuzzURLEnv)),
		Token: strings.TrimSpace(os.Getenv(webfuzzTokenEnv)),
	}
	if cfg.URL == "" {
		cfg.URL = webfuzzTrimBase(readTextFileTrimmed(filepath.Join(dir, "url.txt")))
	}
	if cfg.Token == "" {
		cfg.Token = readTextFileTrimmed(filepath.Join(dir, "token.txt"))
	}
	for _, name := range []string{"replayd.exe", "replayd"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && !info.IsDir() {
			cfg.Installed = true
			break
		}
	}
	cfg.Configured = cfg.URL != "" && cfg.Token != ""
	return cfg
}

func webfuzzRuntimeConfig() webfuzzConfig {
	return webfuzzRuntimeConfigFrom(webfuzzDirectory())
}

func webfuzzLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

func probeReplayd(ctx context.Context, baseURL, token string) (*replaydHealth, error) {
	if !webfuzzLoopbackURL(baseURL) {
		return nil, errors.New("replayd URL 必须是本机回环地址")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, webfuzzTrimBase(baseURL)+"/api/health", nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := replaydProbeClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("replayd health HTTP %d", resp.StatusCode)
	}
	var health replaydHealth
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		return nil, err
	}
	if health.Version == "" || health.Status == "" {
		return nil, errors.New("响应不是 replayd health")
	}
	return &health, nil
}

// webfuzzStatus serves the WebFuzz page. It never returns the access token.
func (s *Server) webfuzzStatus(w http.ResponseWriter, r *http.Request) {
	cfg := webfuzzRuntimeConfig()
	out := map[string]any{
		"installed": cfg.Installed, "configured": cfg.Configured, "running": false,
		"url": cfg.URL, "open_url": "/api/webfuzz/open",
		"mcp": map[string]any{"name": webfuzzMCPName, "registered": false, "enabled": false, "tools": 0},
	}
	if cfg.URL != "" && cfg.Token != "" && webfuzzLoopbackURL(cfg.URL) {
		ctx, cancel := context.WithTimeout(r.Context(), webfuzzProbeLimit)
		health, err := probeReplayd(ctx, cfg.URL, cfg.Token)
		cancel()
		if err == nil {
			out["running"] = true
			out["version"] = health.Version
			out["commit"] = health.Commit
			out["auth_required"] = health.AuthRequired
			out["flow_count"] = health.FlowCount
			out["proxy"] = map[string]any{
				"running": health.Proxy.Running, "listen": health.Proxy.Listen, "ca_ready": health.Proxy.CAReady,
			}
		}
	}
	if s.m != nil && s.m.pg != nil {
		if servers, err := s.m.pg.ListMCP(); err == nil {
			for _, m := range servers {
				if m == nil || m.Name != webfuzzMCPName {
					continue
				}
				out["mcp"] = map[string]any{
					"name": m.Name, "registered": true, "enabled": m.Enabled, "tools": len(m.Tools),
				}
				break
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// webfuzzOpen exchanges the local replayd token for its HttpOnly session via
// the normal first-visit ?token= flow, then returns to a clean replayd URL.
// The new tab uses the vermilion login cookie, so no Authorization header is
// required for this GET.
func (s *Server) webfuzzOpen(w http.ResponseWriter, r *http.Request) {
	cfg := webfuzzRuntimeConfig()
	if !cfg.Configured || cfg.URL == "" || cfg.Token == "" {
		writeErr(w, http.StatusServiceUnavailable, "WebFuzz 尚未配置：请通过 启动.bat 启动 replayd 旁挂服务")
		return
	}
	if !webfuzzLoopbackURL(cfg.URL) {
		writeErr(w, http.StatusInternalServerError, "WebFuzz 地址不是本机回环地址，已拒绝打开")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), webfuzzProbeLimit)
	_, err := probeReplayd(ctx, cfg.URL, cfg.Token)
	cancel()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "WebFuzz 正在运行但当前不可达；请确认 replayd 旁挂进程或等待启动完成")
		return
	}
	target := webfuzzTrimBase(cfg.URL) + "/?token=" + url.QueryEscape(cfg.Token)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, target, http.StatusFound)
}
