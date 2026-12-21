package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vermilion/db"
)

// mobsf.go：MobSF（Mobile Security Framework）REST API 客户端。
// MobSF 用 Docker 部署（127.0.0.1:8000），认证是 Authorization 头带裸 API key（非 Bearer）。
// 上传接口是同步的：上传 + 静态扫描一次完成并返回内部 hash；随后按 hash 拉评分卡与报告。

const (
	mobsfUploadTimeout     = 30 * time.Minute // 上传+扫描同步，大样本可能较久
	mobsfReportTimeout     = 2 * time.Minute
	mobsfSettingURL        = "mobsf.url"
	mobsfSettingAPIKey     = "mobsf.api_key"
	mobsfSettingEnabledKey = "mobsf.enabled"
)

type mobsfClient struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

func newMobsfClient(baseURL, apiKey string) *mobsfClient {
	return &mobsfClient{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:  strings.TrimSpace(apiKey),
		http:    &http.Client{Timeout: mobsfUploadTimeout},
	}
}

// mobsfAvailable 从全局 settings 读取 MobSF 配置，返回一个可用的客户端；未配置或未启用返回 nil。
func mobsfFromSettings(d *db.DB) *mobsfClient {
	if d == nil {
		return nil
	}
	enabled := d.GetBool(mobsfSettingEnabledKey, false)
	if !enabled {
		return nil
	}
	baseURL, ok1, err1 := d.GetSetting(mobsfSettingURL)
	apiKey, ok2, err2 := d.GetSetting(mobsfSettingAPIKey)
	if err1 != nil || err2 != nil || !ok1 || !ok2 || strings.TrimSpace(baseURL) == "" || strings.TrimSpace(apiKey) == "" {
		return nil
	}
	return newMobsfClient(baseURL, apiKey)
}

// mobsfUploadResp 是 /api/v1/upload 的成功响应。
type mobsfUploadResp struct {
	FileName    string `json:"file_name"`
	Hash        string `json:"hash"`
	ScanType    string `json:"scan_type"`
	Description string `json:"description,omitempty"`
	Status      string `json:"status,omitempty"`
}

// Upload 上传样本并触发静态扫描（同步），返回 MobSF 内部 hash 与扫描类型。
func (c *mobsfClient) Upload(ctx context.Context, filePath string) (mobsfUploadResp, error) {
	var out mobsfUploadResp
	f, err := os.Open(filePath)
	if err != nil {
		return out, fmt.Errorf("打开样本失败: %w", err)
	}
	defer f.Close()

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		return out, err
	}
	if _, err := io.Copy(part, f); err != nil {
		return out, err
	}
	if err := w.Close(); err != nil {
		return out, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/upload", &body)
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Authorization", c.apiKey)

	res, err := c.http.Do(req)
	if err != nil {
		return out, mobsfTransportError(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return out, err
	}
	if res.StatusCode != http.StatusOK {
		return out, fmt.Errorf("MobSF 上传失败（HTTP %d）: %s", res.StatusCode, truncateMobsf(raw))
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("MobSF 上传响应解析失败: %w", err)
	}
	if out.Hash == "" {
		return out, errors.New("MobSF 上传响应缺少 hash")
	}
	return out, nil
}

// Scan 触发静态扫描。MobSF 4.x 的 /api/v1/upload 只上传文件不扫描，
// 必须再调 /api/v1/scan（POST hash=xxx）才会真正做静态分析。
func (c *mobsfClient) Scan(ctx context.Context, hash string) error {
	form := url.Values{"hash": {hash}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/scan", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.apiKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return mobsfTransportError(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("MobSF 扫描触发失败（HTTP %d）: %s", res.StatusCode, truncateMobsf(raw))
	}
	return nil
}

// DeleteScan 删除 MobSF 侧一次扫描的上传文件与反编译产物。报告已拉回 vermilion 后即可
// 清理，防止 MobSF 容器因样本/产物积累而膨胀。
func (c *mobsfClient) DeleteScan(ctx context.Context, hash string) error {
	form := url.Values{"hash": {hash}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/delete_scan", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.apiKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return mobsfTransportError(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("MobSF 清理扫描失败（HTTP %d）: %s", res.StatusCode, truncateMobsf(raw))
	}
	return nil
}

// mobsfScorecard 是 /api/v1/scorecard 的结果字段（只取评分相关）。
type mobsfScorecard struct {
	SecurityScore   *float64 `json:"security_score"`
	CVSS            *float64 `json:"cvss"`
	TrackersTotal   int      `json:"tracker_total,omitempty"`
	CodeAnalysis    any      `json:"code_analysis,omitempty"`
	AppName         string   `json:"app_name,omitempty"`
	PackageName     string   `json:"package_name,omitempty"`
	TargetAppName   string   `json:"target_app_name,omitempty"`
	BinaryName      string   `json:"binary_name,omitempty"`
	VersionName     string   `json:"version_name,omitempty"`
	Signed          any      `json:"signed,omitempty"`
	PortableExE     any      `json:"portable_exe,omitempty"`
}

// Scorecard 拉取评分卡（安全分 + CVSS + 应用元信息），并保留原始 JSON 供报告摘要。
func (c *mobsfClient) Scorecard(ctx context.Context, hash string) (mobsfScorecard, json.RawMessage, error) {
	var out mobsfScorecard
	raw, err := c.postForm(ctx, "/api/v1/scorecard", hash)
	if err != nil {
		return out, nil, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, nil, fmt.Errorf("MobSF 评分卡解析失败: %w", err)
	}
	return out, raw, nil
}

// ReportJSON 拉取完整扫描报告（可能较大，由调用方决定落盘还是截断）。
func (c *mobsfClient) ReportJSON(ctx context.Context, hash string) (json.RawMessage, error) {
	return c.postForm(ctx, "/api/v1/report_json", hash)
}

// postForm 按 MobSF API 约定用 POST + x-www-form-urlencoded（hash=xxx）拉取数据。
func (c *mobsfClient) postForm(ctx context.Context, endpoint, hash string) (json.RawMessage, error) {
	form := url.Values{"hash": {hash}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", c.apiKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, mobsfTransportError(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<20)) // 报告上限 64MB
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("MobSF 请求失败（HTTP %d）: %s", res.StatusCode, truncateMobsf(raw))
	}
	return raw, nil
}

func mobsfTransportError(err error) error {
	if strings.Contains(err.Error(), "connection refused") {
		return errors.New("MobSF 服务不可达，请确认已启动并启用（start-all 会自动拉起 MobSF 容器）")
	}
	return fmt.Errorf("MobSF 请求失败: %w", err)
}

func truncateMobsf(raw []byte) string {
	s := string(raw)
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}