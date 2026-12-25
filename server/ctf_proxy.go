// ctf_proxy.go：CTF 解题页后端的 Heimdall(sidecar) 集成。
//
// 路由（都在 vermilion 的 JWT 鉴权之后）：
//
//	ANY /api/ctf/<path>      → 转发到 Heimdall 的 http://127.0.0.1:8700/api/<path>
//	POST /api/ctf/model-sync → 把 vermilion 当前激活的 LLM 配置同步进 Heimdall 的 llm 设置
//
// Heimdall 自己的控制台没有登录，所以只允许本机访问（127.0.0.1:8700）；
// 外部只能经这里（带 vermilion JWT）访问。
package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

const ctfDefaultUpstream = "http://127.0.0.1:8700"

// ctfUpstreamURL 读 VERMILION_CTF_URL（默认 127.0.0.1:8700），供 Go 侧回源。
func ctfUpstreamURL() *url.URL {
	raw := strings.TrimSpace(os.Getenv("VERMILION_CTF_URL"))
	if raw == "" {
		raw = ctfDefaultUpstream
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		u, _ = url.Parse(ctfDefaultUpstream)
	}
	return u
}

// ctfProxyHandler 把 /api/ctf/<path> 反向代理到 Heimdall 的 /api/<path>。
func (s *Server) ctfProxyHandler() http.Handler {
	upstream := ctfUpstreamURL()
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			rest := strings.TrimPrefix(req.URL.Path, "/api/ctf")
			if rest == "" {
				rest = "/"
			}
			req.URL.Scheme = upstream.Scheme
			req.URL.Host = upstream.Host
			req.URL.Path = "/api" + rest
			req.URL.RawPath = ""
			req.Host = upstream.Host
			// 不要把 vermilion 的 JWT 带给 Heimdall
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[ctf] Heimdall 上游不可用: %v", err)
			writeErr(w, http.StatusServiceUnavailable,
				"CTF 引擎（Heimdall）未启动或不可用：请确认 vermilion-heimdall 容器已运行（127.0.0.1:8700）")
		},
	}
	return proxy
}

// ctfPutUpstream 向 Heimdall 发 JSON PUT/POST。
func ctfUpstreamJSON(method, path string, payload any) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	u := ctfUpstreamURL().String() + path
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, out, nil
}

// ctfLLMProtocol 把 vermilion 的 provider 字符串映射为 Heimdall 的 HEIMDALL_LLM_API。
func ctfLLMProtocol(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "openai":
		return "openai-completions"
	case "openai-responses":
		return "openai-responses"
	default:
		return "anthropic-messages"
	}
}

// ctfModelSync 把 vermilion 当前激活的 LLM profile 写进 Heimdall 的 llm 设置
// （solver = Pi；loop = Claude Agent SDK，都指向同一套 vermilion 模型配置）。
func (s *Server) ctfModelSync(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	cfg, ok := s.loadLLMConfig()
	if !ok {
		writeErr(w, 400, "vermilion 还没有可用的 LLM 配置；请先在「系统配置 → LLM」里配置并保存")
		return
	}
	api := ctfLLMProtocol(cfg.Provider())
	llm := map[string]any{
		"ANTHROPIC_BASE_URL":    cfg.BaseURL,
		"ANTHROPIC_MODEL":       cfg.Model,
		"ANTHROPIC_API_KEY":     cfg.APIKey,
		"HEIMDALL_AGENT_MODEL":  cfg.Model,
		"HEIMDALL_LLM_API":      api,
		"HEIMDALL_LOOP_BASE_URL": cfg.BaseURL,
		"HEIMDALL_LOOP_MODEL":    cfg.Model,
		"HEIMDALL_LOOP_API_KEY":  cfg.APIKey,
	}
	status, body, err := ctfUpstreamJSON(http.MethodPut, "/api/settings", map[string]any{"llm": llm})
	if err != nil {
		log.Printf("[ctf] model-sync 调 Heimdall 失败: %v", err)
		writeErr(w, 503, "CTF 引擎（Heimdall）未启动或不可用，无法同步模型配置")
		return
	}
	if status >= 400 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		msg := strings.TrimSpace(e.Error)
		if msg == "" {
			msg = "Heimdall 拒绝了模型配置"
		}
		writeErr(w, status, "同步模型配置失败: "+msg)
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":        true,
		"provider":  cfg.Provider(),
		"model":     cfg.Model,
		"base_url":  cfg.BaseURL,
		"llm_api":   api,
		"note":      "已把 vermilion 当前激活的 LLM 配置同步到 Heimdall（solver + loop）",
	})
}

// ctfUpstreamPing 用于健康检查（不写响应体）。
func (s *Server) ctfUpstreamPing(r *http.Request) error {
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, ctfUpstreamURL().String()+"/api/health", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return nil
}
