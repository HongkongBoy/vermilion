// webfuzz.go：WebFuzz（replayd 旁挂）的状态探测与打开入口。
// replayd 是独立回环 origin（根路径资源/WS），因此本文件不做子路径反代，
// 只负责读取 launcher 配置、探测 health、并通过一次性 token 跳转换取 Cookie。
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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

var replaydAPIClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		Proxy: nil, // replayd is a loopback sidecar; never route requests through a user proxy.
	},
}

var webfuzzHostHeaderLine = regexp.MustCompile(`(?im)^host\s*:`)

func webfuzzVermilionReturnURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto == "https" {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "127.0.0.1:8787"
	}
	return scheme + "://" + host + "/function/webfuzz"
}

// ensureRequestHost fills the Host header for captured origin-form requests
// that predate Host persistence. It never touches a request that already has a
// Host header, and strips CR/LF from the supplied value.
func ensureRequestHost(raw, host string) string {
	if strings.TrimSpace(raw) == "" || webfuzzHostHeaderLine.MatchString(raw) {
		return raw
	}
	host = strings.TrimSpace(host)
	if cutoff := strings.IndexAny(host, "\r\n"); cutoff >= 0 {
		host = strings.TrimSpace(host[:cutoff])
	}
	if host == "" {
		return raw
	}
	newline := "\n"
	if strings.Contains(raw, "\r\n") {
		newline = "\r\n"
	}
	firstLineEnd := strings.Index(raw, newline)
	if firstLineEnd < 0 {
		return raw + newline + "Host: " + host
	}
	insertAt := firstLineEnd + len(newline)
	return raw[:insertAt] + "Host: " + host + newline + raw[insertAt:]
}

func webfuzzTrafficTabName(raw string) string {
	line := strings.TrimSpace(strings.SplitN(strings.ReplaceAll(raw, "\r\n", "\n"), "\n", 2)[0])
	line = strings.Join(strings.Fields(line), " ")
	if line == "" {
		return "WebFuzz · captured traffic"
	}
	runes := []rune("WebFuzz · " + line)
	if len(runes) > 120 {
		runes = runes[:120]
	}
	return string(runes)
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
	query := url.Values{}
	query.Set("token", cfg.Token)
	query.Set("return", webfuzzVermilionReturnURL(r))
	if scheme := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scheme"))); scheme == "http" || scheme == "https" {
		query.Set("scheme", scheme)
	}
	if target := strings.TrimSpace(r.URL.Query().Get("target")); target != "" && len(target) <= 255 && !strings.ContainsAny(target, " \t\r\n") {
		query.Set("target", target)
	}
	target := webfuzzTrimBase(cfg.URL) + "/"
	if tab := strings.TrimSpace(r.URL.Query().Get("tab")); tab != "" {
		query.Set("tab", tab)
		target += "repeater"
	}
	target += "?" + query.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, target, http.StatusFound)
}

type webfuzzTrafficRequest struct {
	ID     string `json:"id"`
	Host   string `json:"host"`
	Scheme string `json:"scheme,omitempty"`
	Target string `json:"target,omitempty"`
}

type webfuzzTrafficResponse struct {
	TabID   string `json:"tab_id"`
	OpenURL string `json:"open_url"`
}

// webfuzzCreateTab writes a raw request into a new replayd Repeater tab.
func webfuzzCreateTab(ctx context.Context, cfg webfuzzConfig, name, rawRequest string) (string, error) {
	if !cfg.Configured || cfg.URL == "" || cfg.Token == "" {
		return "", errors.New("WebFuzz 尚未配置")
	}
	if !webfuzzLoopbackURL(cfg.URL) {
		return "", errors.New("WebFuzz 地址不是本机回环地址")
	}
	payload, err := json.Marshal(map[string]string{
		"name":       name,
		"rawRequest": rawRequest,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webfuzzTrimBase(cfg.URL)+"/api/tabs", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	resp, err := replaydAPIClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("连接 replayd 失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("replayd 创建标签 HTTP %d", resp.StatusCode)
	}
	var tab struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &tab); err != nil || strings.TrimSpace(tab.ID) == "" {
		return "", errors.New("replayd 返回的标签 ID 为空")
	}
	return tab.ID, nil
}

// webfuzzSendTraffic reads one vermilion traffic exchange and places its raw
// request into a new replayd Repeater tab. The response open_url logs in via
// the normal token bootstrap and opens that exact tab.
func (s *Server) webfuzzSendTraffic(w http.ResponseWriter, r *http.Request) {
	cfg := webfuzzRuntimeConfig()
	if !cfg.Configured || cfg.URL == "" || cfg.Token == "" {
		writeErr(w, http.StatusServiceUnavailable, "WebFuzz 尚未配置：请先启动 replayd 旁挂服务")
		return
	}
	if !webfuzzLoopbackURL(cfg.URL) {
		writeErr(w, http.StatusInternalServerError, "WebFuzz 地址不是本机回环地址，已拒绝发送")
		return
	}
	var in webfuzzTrafficRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不合法")
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" {
		writeErr(w, http.StatusBadRequest, "缺少流量 ID")
		return
	}
	if s.m == nil {
		writeErr(w, http.StatusServiceUnavailable, "流量服务未初始化")
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "流量录制未启用")
		return
	}
	raw, _, err := tr.Get(in.ID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "找不到这条流量（可能已清理）")
		return
	}
	if strings.TrimSpace(raw) == "" {
		writeErr(w, http.StatusNotFound, "这条流量没有原始请求")
		return
	}
	hostForHeader := in.Host
	if strings.TrimSpace(hostForHeader) == "" {
		hostForHeader = in.Target
	}
	raw = ensureRequestHost(raw, hostForHeader)

	ctx, cancel := context.WithTimeout(r.Context(), webfuzzProbeLimit)
	_, probeErr := probeReplayd(ctx, cfg.URL, cfg.Token)
	cancel()
	if probeErr != nil {
		writeErr(w, http.StatusServiceUnavailable, "WebFuzz 正在运行但当前不可达；请确认 replayd 旁挂进程或等待启动完成")
		return
	}

	createCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	tabID, err := webfuzzCreateTab(createCtx, cfg, webfuzzTrafficTabName(raw), raw)
	cancel()
	if err != nil {
		writeErr(w, http.StatusBadGateway, "创建 WebFuzz 标签失败："+err.Error())
		return
	}
	openQuery := url.Values{}
	openQuery.Set("tab", tabID)
	if scheme := strings.ToLower(strings.TrimSpace(in.Scheme)); scheme == "http" || scheme == "https" {
		openQuery.Set("scheme", scheme)
	}
	if target := strings.TrimSpace(in.Target); target != "" && len(target) <= 255 && !strings.ContainsAny(target, " \t\r\n") {
		openQuery.Set("target", target)
	}
	writeJSON(w, http.StatusOK, webfuzzTrafficResponse{
		TabID:   tabID,
		OpenURL: "/api/webfuzz/open?" + openQuery.Encode(),
	})
}
