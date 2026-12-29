// godzilla_tool_name_migration.go：修正历史数据库里仍引用不存在的 Godzilla MCP 工具名
// （shell_test / shell_create / shell_add）的错误指令。只做精确文本替换，不重写整段提示词，
// 也不覆盖用户对当前提示词的其它修改；幂等，由 settings 标记控制一次。
package server

import (
	"fmt"

	"vermilion/db"
)

const godzillaToolNameMigrationKey = "godzilla_mcp_tool_names_v1"

func upgradeGodzillaToolNames(pg *db.DB) error {
	if _, ok, err := pg.GetSetting(godzillaToolNameMigrationKey); err != nil || ok {
		return err
	}

	pairs := [][2]string{
		{
			`shell_test success`,
			`shell_connect success`,
		},
		{
			`必要时用 shell_test 验证主机仍可连接。`,
			`必要时用 godzilla MCP 的 shell_list 找到对应 Shell，再用 shell_connect 连接验证主机仍可连接（需要执行命令时用 command_exec）。`,
		},
		{
			`**webshell 纪律**：涉及 webshell 落地时，shell 一律用 mcp__godzilla__shell_create 生成（延迟加载工具：先 SearchExtraTools 搜 "godzilla" 再 ExecuteExtraTool 调用，传参带上目标语言/加密器/过滤特征），禁止手写硬编码。生成的 shell 写到本意图工作目录再走上传链；落地后用 mcp__godzilla__shell_add 登记、shell_test 实连，有回显才按 webshell 记 finding；若另有反弹 shell 等主机命令执行证据，则按 getshell 登记。MCP 不可用就记 fact 交规划者，不得退回手写。`,
			`**webshell 纪律**：涉及 webshell 落地时，先用 SearchExtraTools 搜索可用的 webshell/文件上传工具，再用 ExecuteExtraTool 调用，禁止手写硬编码。落地后必须用 godzilla MCP 的 shell_list → shell_connect → command_exec 验证可连接并取得回显；只有文件写入成功不能登记 webshell。若另有反弹 shell 等主机命令执行证据，则按 getshell 登记。MCP 不可用就记 fact 交规划者，不得退回手写。`,
		},
		{
			`**WebShell 文件命名**：扩展名必须与目标技术栈匹配，文件名采用正常应用命名风格，优先沿用站点已有命名习惯，例如 index.jsp、home.jsp、main.php；禁止使用 shell、cmd、backdoor、hacked、test，以及随机字符、时间戳或 Base64 风格名称。上传前检查同名文件，已存在则换用其他正常名称，禁止覆盖既有文件。最终落地文件名必须与 shell_add 登记和 [投放] 事实中的绝对路径一致。`,
			`**WebShell 文件命名**：扩展名必须与目标技术栈匹配，文件名采用正常应用命名风格，优先沿用站点已有命名习惯，例如 index.jsp、home.jsp、main.php；禁止使用 shell、cmd、backdoor、hacked、test，以及随机字符、时间戳或 Base64 风格名称。上传前检查同名文件，已存在则换用其他正常名称，禁止覆盖既有文件。最终落地文件名必须与登记内容和 [投放] 事实中的绝对路径一致。`,
		},
	}

	// 当前生效提示词。历史版本保留原样，避免篡改审计轨迹。
	for _, pair := range pairs {
		if _, err := pg.Exec(`
UPDATE agent_prompts
SET template_text = replace(template_text, $1, $2)
WHERE id IN (SELECT current_prompt_id FROM agents WHERE current_prompt_id IS NOT NULL)
  AND strpos(template_text, $1) > 0`, pair[0], pair[1]); err != nil {
			return fmt.Errorf("update current agent prompts: %w", err)
		}
	}
	// 模板没有版本行，直接替换其中的错误片段。内置 Worker 模板中的否定提醒
	//（“没有 shell_create / shell_add / shell_test，别调用”）不包含这些错误指令，不会被误改。
	for _, table := range []string{"planner_templates", "worker_templates"} {
		for _, pair := range pairs {
			if _, err := pg.Exec(fmt.Sprintf(`
UPDATE %s
SET body = replace(body, $1, $2), updated_at = now()
WHERE strpos(body, $1) > 0`, table), pair[0], pair[1]); err != nil {
				return fmt.Errorf("update %s: %w", table, err)
			}
		}
	}
	return pg.SetSetting(godzillaToolNameMigrationKey, "done")
}
