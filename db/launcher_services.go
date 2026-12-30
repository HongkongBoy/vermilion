// launcher_services.go：Windows 启动脚本管理的本地可选服务（Godzilla / MobSF）的自动注册与配置。
// 这些是启动器自动化的便利能力：Godzilla 的 token 每台机器独立生成，不落库（经环境变量引用）；
// MobSF 的 API Key 由启动脚本写入 API Key 文件并通过环境变量传入，也不提交到仓库。
package db

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
)

const (
	godzillaMCPTokenEnv = "VERMILION_MCP_SECRET_GODZILLA_TOKEN"
	replaydURLEnv       = "VERMILION_REPLAYD_URL"
	replaydMCPTokenEnv  = "VERMILION_MCP_SECRET_REPLAYD_TOKEN"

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
	if err := d.seedReplaydMCP(); err != nil {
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

// seedReplaydMCP registers the bundled WebFuzz sidecar. The control URL may
// change on every launch (the launcher chooses free ports), so an existing row
// has its URL/auth env refreshed while enabled state and visibility choices
// remain operator-owned. The token itself never enters the database.
func (d *DB) seedReplaydMCP() error {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv(replaydURLEnv)), "/")
	token := strings.TrimSpace(os.Getenv(replaydMCPTokenEnv))
	if baseURL == "" || token == "" {
		return nil
	}
	mcpURL := baseURL + "/mcp"
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin replayd mcp seed: %w", err)
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRow(`SELECT id FROM mcp_servers WHERE name='replayd' FOR UPDATE`).Scan(&id)
	switch {
	case err == sql.ErrNoRows:
		if err := tx.QueryRow(`INSERT INTO mcp_servers(name,transport,url,env,enabled)
			VALUES('replayd','http',$1,'{"Authorization":"Bearer ${VERMILION_MCP_SECRET_REPLAYD_TOKEN}"}'::jsonb,true)
			RETURNING id`, mcpURL).Scan(&id); err != nil {
			return fmt.Errorf("seed replayd mcp: %w", err)
		}
		// Replay tools can issue arbitrary HTTP requests. Default to the worker
		// only; operators may grant additional agents on the MCP page.
		if _, err := tx.Exec(`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,mcp_tool_name,enabled)
			SELECT id,'mcp',$1,'',true FROM agents WHERE key='worker'
			ON CONFLICT(agent_id,resource_kind,resource_id,mcp_tool_name) DO NOTHING`, id); err != nil {
			return fmt.Errorf("seed replayd mcp visibility: %w", err)
		}
	case err != nil:
		return fmt.Errorf("read replayd mcp: %w", err)
	default:
		if _, err := tx.Exec(`UPDATE mcp_servers
			SET transport='http',url=$2,env='{"Authorization":"Bearer ${VERMILION_MCP_SECRET_REPLAYD_TOKEN}"}'::jsonb
			WHERE id=$1`, id, mcpURL); err != nil {
			return fmt.Errorf("update replayd mcp: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit replayd mcp seed: %w", err)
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
