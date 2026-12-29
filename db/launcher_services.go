// launcher_services.go：Windows 启动脚本管理的本地可选服务（Godzilla / MobSF）的自动注册与配置。
// 这些是启动器自动化的便利能力：Godzilla 的 token 每台机器独立生成，不落库（经环境变量引用）；
// MobSF 的 API Key 由启动脚本写入 API Key 文件并通过环境变量传入，也不提交到仓库。
package db

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

const (
	godzillaMCPTokenEnv = "VERMILION_MCP_SECRET_GODZILLA_TOKEN"

	mobsfURLEnv     = "VERMILION_MOBSF_URL"
	mobsfAPIKeyEnv  = "VERMILION_MOBSF_API_KEY"
	mobsfEnabledEnv = "VERMILION_MOBSF_ENABLED"

	mobsfSettingURL        = "mobsf.url"
	mobsfSettingAPIKey     = "mobsf.api_key"
	mobsfSettingEnabledKey = "mobsf.enabled"
)

// seedLauncherServices 在主 schema/agent 种子之后运行，幂等。
func (d *DB) seedLauncherServices() error {
	if err := d.seedGodzillaMCP(); err != nil {
		return err
	}
	return d.syncLauncherMobsfSettings()
}

// seedGodzillaMCP 注册随包附带的本地 Godzilla MCP Server。
// 只有启动脚本成功生成本机 mcp.token 并注入环境变量时才注册；不覆盖已有记录与可见性。
// 这样没有 Java 的机器不会被塞入一个必然失败的 MCP 连接，也不会泄露固定 token。
func (d *DB) seedGodzillaMCP() error {
	if strings.TrimSpace(os.Getenv(godzillaMCPTokenEnv)) == "" {
		return nil
	}
	if _, err := d.Exec(`
WITH ins AS (
  INSERT INTO mcp_servers(name, transport, url, env, enabled)
  VALUES ('godzilla', 'http', 'http://127.0.0.1:9527/mcp',
          '{"Authorization":"Bearer ${VERMILION_MCP_SECRET_GODZILLA_TOKEN}"}'::jsonb, true)
  ON CONFLICT (name) DO NOTHING
  RETURNING id
)
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
SELECT a.id, 'mcp', ins.id, '', true FROM ins CROSS JOIN agents a
ON CONFLICT DO NOTHING`); err != nil {
		return fmt.Errorf("seed godzilla mcp: %w", err)
	}
	return nil
}

// syncLauncherMobsfSettings 把 Windows 启动脚本发现的本地 MobSF 地址/Key/启用状态写入设置。
// 如果用户已经把 mobsf.url 配成非本机地址（例如远程 MobSF），不覆盖其配置。
func (d *DB) syncLauncherMobsfSettings() error {
	baseURL := strings.TrimSpace(os.Getenv(mobsfURLEnv))
	apiKey := strings.TrimSpace(os.Getenv(mobsfAPIKeyEnv))
	if baseURL == "" || apiKey == "" {
		return nil
	}
	existing, ok, err := d.GetSetting(mobsfSettingURL)
	if err != nil {
		return fmt.Errorf("read mobsf.url: %w", err)
	}
	if ok && !isLocalMobsfURL(existing) {
		return nil
	}
	enabled := strings.TrimSpace(os.Getenv(mobsfEnabledEnv))
	if enabled == "" {
		enabled = "true"
	}
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin mobsf settings sync: %w", err)
	}
	defer tx.Rollback()
	for _, kv := range []struct{ key, value string }{
		{mobsfSettingURL, baseURL},
		{mobsfSettingAPIKey, apiKey},
		{mobsfSettingEnabledKey, enabled},
	} {
		if _, err := tx.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, kv.key, kv.value); err != nil {
			return fmt.Errorf("sync setting %s: %w", kv.key, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit mobsf settings sync: %w", err)
	}
	return nil
}

// isLocalMobsfURL reports whether an existing MobSF URL points at this machine
// (or is empty/unparseable, in which case the launcher-managed local default may replace it).
func isLocalMobsfURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "", "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}
