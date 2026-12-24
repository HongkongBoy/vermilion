// prompt_scenario_migration.go：场景提示词一致性迁移（幂等，启动时执行一次）。
//   1) Worker 内置场景模板的词表从旧「十一类」升级为扩展后的 vulnclass 词表（与 agent/worker.go 一致）。
//   2) 「三种写回」措辞更正为「四类写回」；去掉内网渗透模板里重复的 topology 规则段。
//   3) 内置「代码审计」planner/worker 模板同步为代码最新版（省 token 纪律 / 严格 6 章节格式等）。
//   4) 外网渗透 planner 的 reverse_shell（不在词表中）改为「获取目标权限」。
package server

import (
	"fmt"
	"strings"

	"vermilion/agent"
	"vermilion/db"
)

const scenarioPromptMigrationKey = "scenario_prompt_consistency_v2"

const oldVulnclassTail = `unauthorized_api=未授权接口实际调用成功且返回敏感数据；十一类都不符才写 other。`

const newVulnclassTail = `unauthorized_api=未授权接口实际调用成功且返回敏感数据；xss=跨站脚本实证（存储型/反射型/DOM 型）；csrf=跨站请求伪造；command_injection=OS 命令注入实证；path_traversal=目录穿越/路径遍历/任意文件读取/本地文件包含 LFI；idor=越权访问他人数据（IDOR）；open_redirect=开放重定向；hardcoded_secret=源码或配置中硬编码密钥/凭据；weak_crypto=弱加密算法或不安全随机数（ECB、固定种子、弱哈希等）；tls_verify_bypass=证书或主机名校验缺失/被绕过；xxe=XML 外部实体注入；ssti=服务端模板注入；privesc=本地权限提升实证；以上都不符才写 other（常见漏洞如 XSS/LFI/CSRF 等应按上面归类，不要随手写 other）。`

const reverseShellFootholdText = "只有 webshell、reverse_shell 或 getshell 类型的确认 Finding"
const fixedFootholdText = "只有 webshell、获取目标权限 或 getshell 类型的确认 Finding"

// migrateScenarioWorkerBody applies the shared text fixes to one builtin worker template.
func migrateScenarioWorkerBody(nkey, body string) string {
	if strings.Contains(body, oldVulnclassTail) {
		body = strings.ReplaceAll(body, oldVulnclassTail, newVulnclassTail)
	}
	body = strings.ReplaceAll(body, "三种写回，别串图", "四类写回，别串图")
	if nkey == "内网渗透" {
		body = dedupeTopologyLines(body)
	}
	return body
}

// dedupeTopologyLines collapses the duplicated topology rule paragraph in the
// built-in 内网渗透 worker template (two identical consecutive lines).
func dedupeTopologyLines(body string) string {
	lines := strings.Split(body, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if n := len(out); n > 0 && out[n-1] == ln &&
			strings.HasPrefix(ln, "- 确认网卡、路由、容器网络或会话连接后") {
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

func upgradeScenarioPrompts(pg *db.DB) error {
	if _, ok, err := pg.GetSetting(scenarioPromptMigrationKey); err != nil || ok {
		return err
	}

	workerCode := map[string]string{}
	for _, seed := range agent.WorkerDomainSeeds() {
		workerCode[seed.NKey] = seed.Body
	}
	plannerCode := agent.PlannerDomainSeeds()

	rows, err := pg.Query(`SELECT id, nkey, body FROM worker_templates WHERE builtin`)
	if err != nil {
		return err
	}
	type tplRow struct {
		id   int64
		nkey string
		body string
	}
	var workers []tplRow
	for rows.Next() {
		var r tplRow
		if err := rows.Scan(&r.id, &r.nkey, &r.body); err != nil {
			rows.Close()
			return err
		}
		workers = append(workers, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, r := range workers {
		body := migrateScenarioWorkerBody(r.nkey, r.body)
		if r.nkey == "代码审计" || r.nkey == "软件安全审计" {
			if b, ok := workerCode[r.nkey]; ok && b != "" {
				body = b
			}
		}
		if body == r.body {
			continue
		}
		if _, err := pg.Exec(`UPDATE worker_templates SET body=$1, updated_at=now() WHERE id=$2`, body, r.id); err != nil {
			return fmt.Errorf("upgrade scenario worker template %s: %w", r.nkey, err)
		}
	}

	rows2, err := pg.Query(`SELECT id, nkey, body FROM planner_templates WHERE builtin`)
	if err != nil {
		return err
	}
	var planners []tplRow
	for rows2.Next() {
		var r tplRow
		if err := rows2.Scan(&r.id, &r.nkey, &r.body); err != nil {
			rows2.Close()
			return err
		}
		planners = append(planners, r)
	}
	if err := rows2.Err(); err != nil {
		rows2.Close()
		return err
	}
	rows2.Close()
	for _, r := range planners {
		body := r.body
		body = strings.ReplaceAll(body, reverseShellFootholdText, fixedFootholdText)
		if r.nkey == "代码审计" {
			if b, ok := plannerCode[r.nkey]; ok && b != "" {
				body = b
			}
		}
		if body == r.body {
			continue
		}
		if _, err := pg.Exec(`UPDATE planner_templates SET body=$1, updated_at=now() WHERE id=$2`, body, r.id); err != nil {
			return fmt.Errorf("upgrade scenario planner template %s: %w", r.nkey, err)
		}
	}

	return pg.SetSetting(scenarioPromptMigrationKey, "done")
}
