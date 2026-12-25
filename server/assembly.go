<<<<<<< ours
// assembly.go：启动装配，把数据库工具、可见技能与宿主工具注入 agent 运行时并做内置种子。
// 主要函数/类型：
//   - wireAgentAugment：装配 agent.ToolAugment，按 agent 加载可见技能、MCP 与宿主工具。
//   - wireTools：种子内置领域工具并挂接自定义工具解析。
//   - buildDomainReg：从资产存储构建领域工具注册表。
//   - seedPrompts：首次插入内置提示词种子，不覆盖用户修改。
package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"path/filepath"
	"strings"

	"vermilion/agent"
	"vermilion/db"
	"vermilion/traffic"
	"norma/skill"
	actool "norma/tool"
)

// wireAgentAugment connects the PG agent_visibility table into the agent runtime:
// an agent's visible skills are loaded from the filesystem and packed into one
// Skill meta-tool; its visible stdio MCP servers are spawned and expanded to
// mcp__server__tool. skillDir is the root directory of all skill subdirectories.
// hostTools, if set, returns runtime host tools (currently the traffic tools when
// capture is on) to add to EVERY agent's base list — the DB tools table then
// filters them per-agent binding. Empty/nil → no host tools this run (capture off).
func wireAgentAugment(pg *db.DB, skillDir string, hostTools func() ([]actool.CoreTool, map[string][]string)) {
	agent.ToolAugment = func(ctx context.Context, agentKey string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		a, err := pg.GetAgentByKey(agentKey)
		if err != nil || a == nil {
			return nil, agent.DeferredInfo{}, nil
		}
		var extra []actool.CoreTool

		// --- skills: load visible skills into reg (used for the Skill meta-tool
		// and to know which MCP servers are skill-gated). ---
		var reg *skill.Registry
		if names, _ := pg.AgentSkillNames(a.ID); len(names) > 0 {
			nameSet := make(map[string]bool, len(names))
			for _, n := range names {
				nameSet[n] = true
			}
			if allReg, err := skill.LoadDir(skillDir); err == nil && allReg != nil {
				reg = skill.NewRegistry()
				for _, s := range allReg.List() {
					// match by directory name (Base of Dir), not by skill display Name
					if s.Dir != "" && nameSet[filepath.Base(s.Dir)] {
						reg.Add(s)
					}
				}
				if len(reg.List()) == 0 {
					reg = nil
				}
			}
		}
		// A server named by any visible skill's `mcps:` is skill-gated: its tools
		// are deferred + locked (not in the global block) until that skill loads.
		gated := map[string]bool{}
		if reg != nil {
			for _, s := range reg.List() {
				for _, srv := range s.MCPs {
					gated[srv] = true
				}
			}
		}

		// --- mcp: connect enabled servers that are directly visible to this agent
		// OR skill-gated (named in a visible skill's mcps field). Directly-visible
		// and NOT gated → global (unlocked from session start). Skill-gated →
		// deferred until that skill is invoked (regardless of direct visibility).
		var closers []io.Closer
		serverTools := map[string][]string{} // server name → its tool names
		var allNames, globalNames []string
		globalSet := map[string]bool{}
		{
			mcpIDs, _ := pg.AgentVisible(a.ID, "mcp")
			want := idSet(mcpIDs)
			all, _ := pg.ListMCP()
			for _, m := range all {
				if !m.Enabled {
					continue
				}
				directVisible := want[m.ID]
				skillGated := gated[m.Name]
				if !directVisible && !skillGated {
					continue // neither directly visible nor referenced by a visible skill
				}
				cl, err := connectMCP(ctx, m)
				if err != nil {
					log.Printf("[mcp] %s 连接失败: %v", m.Name, err)
					continue
				}
				closers = append(closers, cl)
				ts, err := cl.Tools(ctx)
				if err != nil {
					log.Printf("[mcp] %s tools/list 失败: %v", m.Name, err)
					continue
				}
				for _, t := range ts {
					extra = append(extra, t)
					allNames = append(allNames, t.Name())
					serverTools[m.Name] = append(serverTools[m.Name], t.Name())
					if directVisible && !skillGated {
						// directly visible and not gated → available from session start
						globalNames = append(globalNames, t.Name())
						globalSet[t.Name()] = true
					}
					// skill-gated tools stay out of globalNames; unlocked via unlockSkill()
				}
			}
		}

		// Shared call-gate: global MCP tools are unlocked from the start; skill-gated
		// ones are unlocked when their skill loads (or replayed from history — C2).
		unlock := actool.NewUnlockSet(globalNames...)
		unlockSkill := func(skillName string) {
			if reg == nil {
				return
			}
			if s, ok := reg.Get(skillName); ok {
				for _, srv := range s.MCPs {
					unlock.Add(serverTools[srv]...)
				}
			}
		}

		// Skill meta-tool: on load, unlock the skill's MCPs and reveal their names
		// (the ones not already in the global block).
		if reg != nil {
			reg.OnInvoke = func(s skill.Skill) string {
				unlockSkill(s.Name)
				var reveal []string
				for _, srv := range s.MCPs {
					for _, n := range serverTools[srv] {
						if !globalSet[n] {
							reveal = append(reveal, n)
						}
					}
				}
				return actool.RenderDeferredToolsBlock(reveal)
			}
			// Attribution for the usage ledger: ToolAugment only gets (ctx, agentKey),
			// so the run's task/session ids ride in on the ctx (agent.RunInfo). Read it
			// once here — this closure is rebuilt per run, so the captured value always
			// belongs to this run.
			extra = append(extra, meterSkillTool(reg.Tool(), pg, reg, a.Key, agent.RunInfoFrom(ctx)))
		}

		// host tools (traffic / orchestration / custom) — added to every agent's base;
		// ToolResolve then keeps them only for agents the tool is bound to. Custom
		// tools flagged deferred contribute their names to the deferred wiring so
		// their schema is withheld (SearchExtraTools/ExecuteExtraTool), same as MCP.
		if hostTools != nil {
			ht, deferredBinds := hostTools()
			extra = append(extra, ht...)
			for name, boundAgents := range deferredBinds {
				if !contains(boundAgents, a.Key) {
					continue // only defer names this agent is actually bound to
				}
				allNames = append(allNames, name)       // schema withheld from the prompt
				globalNames = append(globalNames, name) // advertised in the deferred block
				globalSet[name] = true
				if unlock != nil {
					unlock.Add(name) // global deferred → callable from the start
				}
			}
		}

		cleanup := func() {
			for _, c := range closers {
				_ = c.Close()
			}
		}
		def := agent.DeferredInfo{
			Deferred:    allNames,
			GlobalNames: globalNames,
			Unlock:      unlock,
			UnlockSkill: unlockSkill,
		}
		return extra, def, cleanup
	}
}

func idSet(ids []int64) map[int64]bool {
	m := make(map[int64]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// seedPrompts writes each built-in agent's code-default prompt body into
// agent_prompts on startup — first-insert only (SeedPromptIfEmpty is a no-op once
// any version exists), so the DB becomes the authoritative editable source while
// user edits survive restarts. Runs after seedBuiltins has created the agent rows.
func seedPrompts(pg *db.DB) {
	for key, tmpl := range agent.BuiltinPromptSeeds() {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			log.Printf("[prompts] seed %s 跳过: agent 不存在 (%v)", key, err)
			continue
		}
		if err := pg.SeedPromptIfEmpty(a.ID, tmpl); err != nil {
			log.Printf("[prompts] seed %s 失败: %v", key, err)
		}
	}
	// 【二开·P-TPL·D11】起 —— 内置默认规划模板 seed：首插入 only，与上面 agent_prompts 的
	// SeedPromptIfEmpty 同区同模式；正文单源=agent/planner.go plannerDefaultTmpl
	// （BuiltinPromptSeeds()["planner"] 透出），db 层不复制、不反向 import agent。
	// 【二开·P-LOG·S11】INFO 仅首插记一条（排障：模板库里"外网渗透"是哪次启动进来的）。
	if inserted, err := pg.SeedPlannerTemplateIfEmpty(db.PlannerTemplateBuiltinName, db.PlannerTemplateBuiltinNKey, agent.BuiltinPromptSeeds()["planner"], true); err != nil {
		log.Printf("[prompts] seed planner_templates 内置默认模板失败: %v", err)
	} else if inserted {
		log.Printf("[tpl] planner 模板首插：外网渗透（nkey=%s）", db.PlannerTemplateBuiltinNKey)
	}
	if inserted, err := pg.SeedWorkerTemplateIfEmpty(db.WorkerTemplateBuiltinName, db.WorkerTemplateBuiltinNKey, agent.BuiltinPromptSeeds()["worker"], true); err != nil {
		log.Printf("[prompts] seed worker_templates 外网渗透默认模板失败: %v", err)
	} else if inserted {
		log.Printf("[tpl] worker 模板首插：外网渗透（nkey=%s）", db.WorkerTemplateBuiltinNKey)
	}
	// 【二开·P-TPL·D11】止
	// 【二开·P-TPL·DOMAIN】起 —— 五领域 planner 模板 seed（内网渗透/权限提升/漏洞利用/漏洞挖掘/代码审计）：
	// builtin=true、is_default=false（默认仍是「外网渗透」）；ON CONFLICT (nkey) DO NOTHING 幂等，
	// 同名自定义模板已存在时静默跳过、不覆盖用户改动。正文单源=agent/planner_domain_templates.go。
	for name, body := range agent.PlannerDomainSeeds() {
		if inserted, err := pg.SeedPlannerTemplateIfEmpty(name, name, body, false); err != nil {
			log.Printf("[prompts] seed planner 领域模板 %s 失败: %v", name, err)
		} else if inserted {
			log.Printf("[tpl] planner 领域模板首插：%s", name)
		}
	}
	// Worker 与 Planner 使用同一组场景 nkey；正文保存完整 Worker 提示词，
	// 首插后不覆盖管理员对内置场景模板的修改。
	for _, seed := range agent.WorkerDomainSeeds() {
		if inserted, err := pg.SeedWorkerTemplateIfEmpty(seed.NKey, seed.NKey, seed.Body, false); err != nil {
			log.Printf("[prompts] seed worker 场景模板 %s 失败: %v", seed.NKey, err)
		} else if inserted {
			log.Printf("[tpl] worker 场景模板首插：%s", seed.NKey)
		}
	}
	// 【二开·P-TPL·DOMAIN】止
	if err := upgradeScopeAuthorizationPrompts(pg); err != nil {
		log.Printf("[prompts] 授权范围提示词迁移失败: %v", err)
	}
	if err := upgradeWorkerDeliveryFacts(pg); err != nil {
		log.Printf("[prompts] Worker 投放事实提示词迁移失败: %v", err)
	}
	if err := upgradeInternalWorkerTopologyPrompt(pg); err != nil {
		log.Printf("[prompts] 内网 Worker 拓扑提示词迁移失败: %v", err)
	}
	if err := upgradeIntranetPlannerCredentialLoop(pg); err != nil {
		log.Printf("[prompts] 内网 Planner 凭据闭环提示词迁移失败: %v", err)
	}
	if err := upgradeScenarioPromptsV3(pg); err != nil {
		log.Printf("[prompts] 场景提示词 v3 迁移失败: %v", err)
	}
	if err := upgradeScenarioPrompts(pg); err != nil {
		log.Printf("[prompts] 场景提示词一致性迁移失败: %v", err)
	}
	if err := upgradeWorkerTopologyFactPrompt(pg); err != nil {
		log.Printf("[prompts] 内网 Worker 拓扑 fact 提示词迁移失败: %v", err)
	}
	if err := upgradePlannerGuardPrompts(pg); err != nil {
		log.Printf("[prompts] Planner Guard 提示词迁移失败: %v", err)
	}
	// 【二开·P-SCENARIO·MERGE】起 —— 外网渗透 + 内置五领域场景 seed 为「分类预设包」：
	// 模板按 nkey 解析 id（模板 seed 就在上方，天然有序）；内网渗透/权限提升/漏洞利用默认开审核，
	// 外网渗透/漏洞挖掘/代码审计默认关；种子意图默认关。ON CONFLICT (nkey) DO NOTHING 幂等：
	// 用户已有同名分类或改过预设时重启不覆盖。
	catScenarios := []struct {
		name   string
		tplKey string
		review bool
	}{
		{"外网渗透", "外网渗透", false},
		{"内网渗透", "内网渗透", true},
		{"权限提升", "权限提升", true},
		{"漏洞利用", "漏洞利用", true},
		{"漏洞挖掘", "漏洞挖掘", false},
		{"代码审计", "代码审计", false},
	}
	for _, sc := range catScenarios {
		var tplID, workerTplID int64
		if tpl, err := pg.GetPlannerTemplateByNKey(sc.tplKey); err == nil && tpl != nil {
			tplID = tpl.ID
		}
		if tpl, err := pg.GetWorkerTemplateByNKey(sc.tplKey); err == nil && tpl != nil {
			workerTplID = tpl.ID
		}
		if inserted, err := pg.SeedTaskCategoryPresetIfEmpty(sc.name, sc.review, tplID, workerTplID, false, ""); err != nil {
			log.Printf("[prompts] seed 场景分类 %s 失败: %v", sc.name, err)
		} else if inserted {
			log.Printf("[tpl] 场景分类首插：%s（review=%v）", sc.name, sc.review)
		}
	}
	// 补充二开新增场景：小程序渗透、软件安全审计（带 asset_mode + 默认描述，幂等）。
	// 这两个不在上方六场景之列，单独 seed 基础字段 + 预设 asset_mode/描述。
	for _, sc := range []struct {
		name, assetMode, desc string
	}{
		{
			"小程序渗透", "pentest",
			"对授权的微信小程序及其后端做全面漏洞测试（minihunt 引擎，mcp__minihunt__*）：先信息收集与功能点枚举，再按「功能点 × 漏洞类别」逐项验证，只证明存在、最小化危害。\n\n【测试规范】\n- 只测任务授权的那个小程序 appid 及其后端，不测试其他小程序/域名；\n- 每个漏洞验证到可复现即停，用无害 payload（XSS 弹窗、SQLi 报错/布尔/延时、只读越权）；\n- 留证：接口/参数 + 请求响应或页面快照 + 复现步骤 + 影响 + 修复建议，并按等级分级；\n- 覆盖看板「功能点 × 漏洞类别」逐项核对；未测项写明原因；同一类不重复派。\n\n【信息收集】appid/版本、路由清单、页面与交互、小程序包反编译/源码/静态扫描、storage/凭据/配置、API 域名与参数、鉴权与 signature 方案、云开发/云存储线索。\n\n【功能点】登录/注册/授权、个人信息、首页/列表/详情、搜索、表单提交、上传/下载、支付/订单/退款/优惠券、分享/邀请、客服/消息、管理员功能等。\n\n【漏洞类别（逐类核对：minihunt 17 类方法论）】\n- 越权/IDOR、未授权访问（含前端鉴权绕过 frontend-auth）、批量赋值(mass-assignment)、多端点差异(multi-endpoint)；\n- 注入（SQL/命令/模板/NoSQL）、SSRF；\n- 支付逻辑、竞态(race)、工作流(workflow)绕过；\n- 信息泄露(infoleak)、云开发/云存储配置错误(cloud)、签名/signature 校验缺陷、开放重定向；\n- WAF 绕过、认证/会话缺陷、验证码/短信逻辑缺陷等；\n- 客户端与服务端：XSS（反射/存储/DOM，WXML 渲染/rich-text/WebView）、CSRF、SSRF、XXE、SSTI、文件上传/路径遍历、反序列化、开放重定向；\n- 17 类方法论未单列的其它 Web 漏洞同样按「功能点 × 漏洞类别」逐项检查，不遗漏。\n\n【方法】按 17 类方法论 load_skill 后逐类验证；用「功能点 × 漏洞类别」看板避免遗漏和重复；每条验证到可复现即停。\n【最小化危害】只证明漏洞存在，不造成破坏：不上传文件/木马/WebShell，不删除数据，不新增/修改业务数据（不下单/不改资料/不写库），不做 DoS/不留后门；XSS 弹窗、SQLi 报错/布尔/延时、越权只读少量非敏感数据即停；支付类只 0.01 元或只做预校验、一次性验证；不批量拖数据、不扩大利用、不碰其它小程序。\n【通用红线·绝对禁止】1) 只验证漏洞是否存在，不深入利用、不扩大影响、不横向扩散；2) 严禁增删改任何业务数据/用户数据/文件/配置；3) 不做 DoS/高并发压测(并发≤20)、不关闭审计/日志、不留后门/webshell/持久化；4) 不拖库、不批量拉取、不读真实用户敏感数据；5) 金额/权限类只用最小单位验证(如0.01元、只读证明)；6) 每类漏洞验证到「可复现」即停。产出：逐条 finding 记 位置+证据+复现+影响+修复建议。",
		},
		{
			"软件安全审计", "binary_audit",
			"对授权的 Android APK/IPA/APPX/MSIX/AAB 或 Windows 可执行程序（PE/EXE/DLL）做全面的静态安全审计：MobSF/PE 工具扫描 → 逐条研判告警 → 逐类核查 → 按等级报 finding → 评估报告。\n\n【覆盖类别（逐类核查，不漏项）】\n- Android/移动端：导出组件（Activity/Service/Receiver/Provider）与 Intent 注入、权限声明与自定义权限保护、硬编码密钥/凭据/API Key、明文传输(cleartext)/证书校验、WebView(JS 接口/文件访问/URL 校验/WebView XSS)、本地存储(SharedPreferences/DB/外部存储/备份)、签名与证书、加固、调试开关(debuggable)/allowBackup、加密算法与随机数、网络安全配置、第三方 SDK、动态加载/Dex 反射、Intent/Deep Link、UI 安全(掩码/截屏)、日志泄露；\n- PE/Windows：安全特性(DEP/ASLR/CFG/GS/SEH)、危险导入（system/ShellExecute/WinExec/strcpy 等）、字符串与凭据/URL、数字签名与证书、加壳/打包、资源/版本信息、DLL 劫持/DLL 搜索顺序、安装与服务权限等。\n\n【覆盖完成标准（不漏项）】\n- 报告中的每个告警、每个类别都必须有结论：确认 → report_finding；排除/误报 → record_fact 写明依据；不得跳过；\n- 覆盖率 = 已研判告警/全部告警、已覆盖类别/全部类别，收尾前核对为 100%；\n- 未覆盖项必须写明原因；全部类别有结论、告警逐条研判完、高中危已报才能收尾。\n\n【方法】scan_binary（拿 run_id/评分/高中危计数）→ get_binary_report 读报告 → 按告警类别分批研判（逐条核实上下文、数据流、可达性，排除误报）→ 确认的高中危 report_finding，低危/信息归报告附件，误报用 record_fact 写明结论 → 全部类别都有结论 → 生成评估报告。\n【纪律】只做静态只读扫描与研判：不运行样本、不联网执行、不修改目标文件；扫描告警只是候选，须逐条研判。不遗漏、不重复：已研判的告警/类别/已报 finding 不再重复派；同类告警合并批次；同一 finding 只报一条。\n【通用红线·绝对禁止】1) 只做静态只读审计，不运行样本/不联网执行/不修改目标文件；2) 严禁增删改任何文件/数据/配置；3) 不刷屏 finding（低危/信息归报告附件）、不重复报同一问题；4) 扫描告警须逐条研判去误报；5) 不拖库、不读真实用户敏感数据。产出：逐条 finding 记 位置+证据+复现+影响+修复建议 + 评估报告。",
		},
	} {
		if inserted, err := pg.SeedTaskCategoryPresetIfEmpty(sc.name, false, 0, 0, false, ""); err != nil {
			log.Printf("[prompts] seed 场景 %s 失败: %v", sc.name, err)
			continue
		} else if inserted {
			log.Printf("[tpl] 场景分类首插：%s", sc.name)
		}
		if err := pg.SetTaskCategoryPresetByNKey(sc.name, sc.assetMode, sc.desc); err != nil {
			log.Printf("[prompts] 场景 %s 预设字段迁移失败: %v", sc.name, err)
		}
		// 小程序渗透：绑定独立 Worker 模板（含 appid 锁定纪律，防测错目标）
		if sc.name == "小程序渗透" {
			if tpl, terr := pg.GetWorkerTemplateByNKey("小程序渗透"); terr == nil && tpl != nil {
				if cat, cerr := pg.GetTaskCategoryByNKey("小程序渗透"); cerr == nil && cat != nil {
					if _, uerr := pg.UpdateTaskCategoryPresets(cat.ID, nil, nil, &tpl.ID, nil, nil, nil, nil, nil); uerr != nil {
						log.Printf("[prompts] 小程序渗透绑定 worker 模板失败: %v", uerr)
					}
				}
			}
		}
	}
	upgradeExternalPentestReviewDefault(pg)
	// 【二开·P-SCENARIO·MERGE】止
}

// wireTools seeds the built-in tool catalog (idempotent, first-insert only so page
// edits survive restart) and wires the DB tools table into the agent runtime: at
// tool-assembly time each built-in tool is filtered by its agent binding / enabled
// flag and, if kept, wrapped so the model sees the DB-overridden description/schema
// and缺省入参 get injected. MCP/skill/host tools have no row and pass through.
func wireTools(pg *db.DB, domainReg map[string]actool.CoreTool) {
	agent.FindingTrafficBindingEnabled = func() bool { return pg.GetBool(settingAgentTrafficBinding, false) }
	// Seed the built-in domain tools (first-insert only; DO NOTHING preserves edits).
	// No startup prune: rows we didn't seed are left alone so future user-defined
	// custom tools (system=false, added via the UI) survive restarts.
	for _, s := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(s.Schema)
		agents, _ := json.Marshal(s.Agents)
		if err := pg.SeedTool(s.Key, s.Desc, schema, agents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", s.Key, err)
		}
	}
	// Seed the traffic host tools so they're bindable per-agent like built-ins.
	// Default binding = worker (preserves prior behavior). Their runtime availability
	// is still gated by the global capture switch (hostTools() returns them only when
	// capture is on), so an off-capture binding simply never surfaces the tool.
	trafficAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range traffic.SeedToolMetas() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := pg.SeedTool(t.Name(), t.Description(), schema, trafficAgents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", t.Name(), err)
		}
	}
	// bashInteractiveShellNote is appended to Bash's description ONLY for agents whose
	// interactive_shell is on, so Bash points at shell_open for interactive programs
	// without ever referencing a tool that isn't injected (§14.1/§14.2).
	const bashInteractiveShellNote = "\n\n需要【交互输入】的程序（msfconsole / ssh 交互登录 / mysql、psql、python 等 REPL / 密码或 yes/no 提示 / nc 反弹 shell）不要用 Bash（它没有 stdin、会卡住），改用 shell_open 开交互会话（用完 shell_close）。一次性、非交互命令仍用 Bash。"
	agent.ToolResolve = func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		rows, err := pg.ListTools()
		if err != nil {
			log.Printf("[tools] 读取工具表失败，按代码默认放行: %v", err)
			return tools
		}
		configuredAgent, _ := pg.GetAgentByKey(agentKey)
		executorAgent := configuredAgent != nil && configuredAgent.ExecutorKey != ""
		if strings.HasPrefix(agentKey, "exec:") {
			executor, err := pg.GetAgentByExecutorKey(strings.TrimPrefix(agentKey, "exec:"))
			executorAgent = err == nil && executor != nil && executor.Enabled && !executor.Builtin
		}
		byKey := make(map[string]*db.Tool, len(rows))
		for _, t := range rows {
			byKey[t.Key] = t
		}
		runInfo := agent.RunInfoFrom(ctx)
		// 【二开·P-CLEAN】触发运行携带 taskID（RunInfo）时，懒建一个任务绑定的领域工具
		// 注册表：注入的 record_fact 等探索图工具落到该任务的图上，而不是撞上 server 级
		// 注册表的 nil store 被拒。查找失败→taskReg 为 nil→回退 domainReg（旧行为）。
		var taskReg map[string]actool.CoreTool
		taskRegLoaded := false
		taskDomain := func(key string) (actool.CoreTool, bool) {
			if runInfo.TaskID > 0 && !taskRegLoaded {
				taskRegLoaded = true
				if t, err := pg.GetTask(runInfo.TaskID); err == nil && t != nil && t.ExplorationID > 0 {
					tts := agent.NewToolSet(pg.Exploration(t.ExplorationID), agentKey)
					tts.SetExecutorChecker(pg.CheckExecutorKey)
					if as := pg.Assets(); as != nil {
						tts.SetAssetStore(as, as.Companies())
					}
					taskReg = map[string]actool.CoreTool{}
					for _, dt := range tts.AllDomainTools() {
						taskReg[dt.Name()] = dt
					}
				}
			}
			if inst, ok := taskReg[key]; ok {
				return inst, true
			}
			inst, ok := domainReg[key]
			return inst, ok
		}
		resolve := func(t actool.CoreTool, row *db.Tool) actool.CoreTool {
			var schema map[string]any
			if len(row.Schema) > 0 {
				_ = json.Unmarshal(row.Schema, &schema)
			}
			return meterTool(agent.DecorateTool(t, row.Description, schema), pg, row.Key, agentKey, runInfo)
		}
		out := tools[:0:0]
		for _, t := range tools {
			row, known := byKey[t.Name()]
			if !known { // MCP/skill/host tool: no row → untouched
				out = append(out, t)
				continue
			}
			if !row.Enabled {
				continue
			}
			// 声明 executor_key 的自定义 Agent 均可查询/自领 intent，无需逐个维护绑定。
			if (row.Key == "list_intents" || row.Key == "claim_executor_intent") && executorAgent {
				out = append(out, resolve(t, row))
				continue
			}
			if !contains(row.Agents, agentKey) {
				continue // disabled globally or not bound to this agent → drop
			}
			out = append(out, resolve(t, row))
		}
		// inject: domain tools bound to this agent in the DB but absent from the
		// incoming list. Covers agents (Auto, custom) whose base only has DefaultTools
		// and therefore never includes ToolSet-backed domain tools. Per-task instances
		// in the base always win: inList is built from the original incoming list so a
		// worker's own upsert_asset is never shadowed by the server-level registry copy.
		if len(domainReg) > 0 {
			inList := make(map[string]bool, len(tools))
			for _, t := range tools {
				inList[t.Name()] = true
			}
			for _, row := range rows {
				if row.Kind == "shell" || !row.Enabled || inList[row.Key] {
					continue
				}
				if (row.Key == "list_intents" || row.Key == "claim_executor_intent") && executorAgent {
					if inst, ok := taskDomain(row.Key); ok {
						out = append(out, resolve(inst, row))
					}
					continue
				}
				if !contains(row.Agents, agentKey) {
					continue
				}
				inst, ok := taskDomain(row.Key)
				if !ok {
					continue // not a domain tool; custom/host tools are injected via hostTools()
				}
				out = append(out, resolve(inst, row))
			}
		}
		// shell hints: user-defined kind="shell" tools are not callable — they are
		// environment declarations that tell the model which command-line tools are
		// installed. Collect the ones bound to this agent and append to Bash's description.
		var shellHints []string
		for _, row := range rows {
			if row.Kind == "shell" && row.Enabled && contains(row.Agents, agentKey) {
				shellHints = append(shellHints, "- "+row.Key+": "+row.Description)
			}
		}
		if len(shellHints) > 0 {
			note := "\n\n以下工具已安装在此 bash 环境中，可直接通过 Bash 调用：\n" + strings.Join(shellHints, "\n")
			for i, t := range out {
				if t.Name() == "Bash" {
					out[i] = agent.DecorateTool(t, t.Description()+note, t.InputSchema())
					break
				}
			}
		}
		// interactive shell: gated purely by the agent's interactive_shell flag (like
		// web_search), NOT by tools-table binding. When on, inject the 5 shell_* tools
		// and COUPLE the Bash description addendum so it points at shell_open — and never
		// dangles when off. See docs/交互式shell设计.md §14.2.
		if !actool.InteractiveShellDisabled() {
			if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil && a.InteractiveShell {
				out = append(out, actool.ShellSessionTools()...)
				for i, t := range out {
					if t.Name() == "Bash" {
						out[i] = agent.DecorateTool(t, t.Description()+bashInteractiveShellNote, t.InputSchema())
						break
					}
				}
			}
		}
		return out
	}
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// buildDomainReg builds a name→CoreTool registry from a server-level ToolSet
// (real AssetStore, nil ExplorationStore, taskID=0). Used by ToolResolve to inject
// domain tools into agents (Auto, custom) that don't own a per-task ToolSet.
// nil as → returns nil (no injection, graceful degradation).
//
// The nil ExplorationStore is deliberate — these instances are task-less by
// construction — so every tool here must tolerate it. Asset/company tools do
// (they only need the AssetStore); the exploration-graph tools refuse with a
// clear message via ToolSet.needExploration. Binding one of them to a task-less
// agent in the tools table is therefore a useless tool, not a crash.
func buildDomainReg(as *db.AssetStore) map[string]actool.CoreTool {
	if as == nil {
		return nil
	}
	serverTS := agent.NewToolSet(nil, "")
	serverTS.SetAssetStore(as, as.Companies())
	reg := make(map[string]actool.CoreTool)
	for _, t := range serverTS.AllDomainTools() {
		reg[t.Name()] = t
	}
	return reg
}

func jsonStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func jsonStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}
=======
package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/traffic"
)

// wireAgentAugment connects the PG agent_visibility table into the agent runtime:
// an agent's visible skills are loaded from the filesystem and packed into one
// Skill meta-tool; its visible stdio MCP servers are spawned and expanded to
// mcp__server__tool. skillDir is the root directory of all skill subdirectories.
// hostTools, if set, returns runtime host tools (currently the traffic tools when
// capture is on) to add to EVERY agent's base list — the DB tools table then
// filters them per-agent binding. Empty/nil → no host tools this run (capture off).
func wireAgentAugment(pg *db.DB, skillDir string, hostTools func() ([]actool.CoreTool, map[string][]string)) {
	agent.ToolAugment = func(ctx context.Context, agentKey string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		a, err := pg.GetAgentByKey(agentKey)
		if err != nil || a == nil {
			return nil, agent.DeferredInfo{}, nil
		}
		var extra []actool.CoreTool
		runInfo := agent.RunInfoFrom(ctx)

		// --- skills: load visible skills into reg (used for the Skill meta-tool
		// and to know which MCP servers are skill-gated). ---
		var reg *skill.Registry
		if names, _ := pg.AgentSkillNames(a.ID); len(names) > 0 {
			nameSet := make(map[string]bool, len(names))
			for _, n := range names {
				nameSet[n] = true
			}
			if allReg, err := skill.LoadDir(skillDir); err == nil && allReg != nil {
				reg = skill.NewRegistry()
				for _, s := range allReg.List() {
					// match by directory name (Base of Dir), not by skill display Name
					if s.Dir != "" && nameSet[filepath.Base(s.Dir)] {
						reg.Add(s)
					}
				}
				if len(reg.List()) == 0 {
					reg = nil
				}
			}
		}
		// A server named by any visible skill's `mcps:` is skill-gated: its tools
		// are deferred + locked (not in the global block) until that skill loads.
		gated := map[string]bool{}
		if reg != nil {
			for _, s := range reg.List() {
				for _, srv := range s.MCPs {
					gated[srv] = true
				}
			}
		}

		// --- mcp: connect enabled servers that are directly visible to this agent
		// OR skill-gated (named in a visible skill's mcps field). Directly-visible
		// and NOT gated → global (unlocked from session start). Skill-gated →
		// deferred until that skill is invoked (regardless of direct visibility).
		var closers []io.Closer
		serverTools := map[string][]string{} // server name → its tool names
		var allNames, globalNames []string
		globalSet := map[string]bool{}
		if allowControlPlaneMCP(runInfo) {
			{
				mcpIDs, _ := pg.AgentVisible(a.ID, "mcp")
				want := idSet(mcpIDs)
				all, _ := pg.ListMCP()
				for _, m := range all {
					if !m.Enabled {
						continue
					}
					directVisible := want[m.ID]
					skillGated := gated[m.Name]
					if !directVisible && !skillGated {
						continue // neither directly visible nor referenced by a visible skill
					}
					if validateMCPConfig(m) != nil {
						// Startup discovery reports incomplete configs once; agent runs must not retry them.
						continue
					}
					cl, err := connectMCP(ctx, m)
					if err != nil {
						log.Printf("[mcp] %s 连接失败: %v", m.Name, err)
						continue
					}
					closers = append(closers, cl)
					ts, err := cl.Tools(ctx)
					if err != nil {
						log.Printf("[mcp] %s tools/list 失败: %v", m.Name, err)
						continue
					}
					for _, t := range ts {
						extra = append(extra, meterTool(t, pg, db.MCPToolUsageKey(m.ID, t.Name()), a.Key, runInfo))
						allNames = append(allNames, t.Name())
						serverTools[m.Name] = append(serverTools[m.Name], t.Name())
						if directVisible && !skillGated {
							// directly visible and not gated → available from session start
							globalNames = append(globalNames, t.Name())
							globalSet[t.Name()] = true
						}
						// skill-gated tools stay out of globalNames; unlocked via unlockSkill()
					}
				}
			}
		}

		// Shared call-gate: global MCP tools are unlocked from the start; skill-gated
		// ones are unlocked when their skill loads (or replayed from history — C2).
		unlock := actool.NewUnlockSet(globalNames...)
		unlockSkill := func(skillName string) {
			if reg == nil {
				return
			}
			if s, ok := reg.Get(skillName); ok {
				for _, srv := range s.MCPs {
					unlock.Add(serverTools[srv]...)
				}
			}
		}

		// Skill meta-tool: on load, unlock the skill's MCPs and reveal their names
		// (the ones not already in the global block).
		if reg != nil {
			reg.OnInvoke = func(s skill.Skill) string {
				unlockSkill(s.Name)
				var reveal []string
				for _, srv := range s.MCPs {
					for _, n := range serverTools[srv] {
						if !globalSet[n] {
							reveal = append(reveal, n)
						}
					}
				}
				return actool.RenderDeferredToolsBlock(reveal)
			}
			// Attribution for the usage ledger: ToolAugment only gets (ctx, agentKey),
			// so the run's task/session ids ride in on the ctx (agent.RunInfo). Read it
			// once here — this closure is rebuilt per run, so the captured value always
			// belongs to this run.
			extra = append(extra, meterSkillTool(reg.Tool(), pg, reg, a.Key, runInfo))
		}

		// host tools (traffic / orchestration / custom) — added to every agent's base;
		// ToolResolve then keeps them only for agents the tool is bound to. Custom
		// tools flagged deferred contribute their names to the deferred wiring so
		// their schema is withheld (SearchExtraTools/ExecuteExtraTool), same as MCP.
		if hostTools != nil {
			ht, deferredBinds := hostTools()
			if taskScopedExtraTools(runInfo) {
				ht, deferredBinds = taskScopedHostTools(pg, ht, deferredBinds)
			}
			extra = append(extra, ht...)
			for name, boundAgents := range deferredBinds {
				if !contains(boundAgents, a.Key) {
					continue // only defer names this agent is actually bound to
				}
				allNames = append(allNames, name)       // schema withheld from the prompt
				globalNames = append(globalNames, name) // advertised in the deferred block
				globalSet[name] = true
				if unlock != nil {
					unlock.Add(name) // global deferred → callable from the start
				}
			}
		}

		cleanup := func() {
			for _, c := range closers {
				_ = c.Close()
			}
		}
		def := agent.DeferredInfo{
			Deferred:    allNames,
			GlobalNames: globalNames,
			Unlock:      unlock,
			UnlockSkill: unlockSkill,
		}
		return extra, def, cleanup
	}
}

func allowControlPlaneMCP(runInfo agent.RunInfo) bool {
	// MCP transports and their credentials are control-plane integrations. They are
	// not part of the signed Runner protocol, so an isolated task must not invoke
	// them through the control-plane process.
	return !runInfo.IsolatedWorkspace
}

func taskScopedExtraTools(runInfo agent.RunInfo) bool {
	return runInfo.NetworkRestricted || runInfo.IsolatedWorkspace
}

var taskScopedHostToolAllowlist = map[string]struct{}{
	"search_cyberspace_attack_surface":            {},
	"list_cyberspace_attack_surface_candidates":   {},
	"review_cyberspace_attack_surface_candidates": {},
}

func taskScopedHostTools(pg *db.DB, tools []actool.CoreTool, deferred map[string][]string) ([]actool.CoreTool, map[string][]string) {
	customHTTP := map[string]bool{}
	if pg != nil {
		rows, err := pg.ListCustomTools()
		if err != nil {
			log.Printf("[tools] 任务出口受限，读取自定义工具清单失败，拒绝装配自定义工具: %v", err)
		} else {
			for _, row := range rows {
				if row != nil && row.Enabled && row.Kind == "http" {
					customHTTP[row.Key] = true
				}
			}
		}
	}

	allowed := make(map[string]bool, len(taskScopedHostToolAllowlist)+len(customHTTP))
	filtered := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if tool == nil {
			continue
		}
		name := tool.Name()
		_, taskTool := taskScopedHostToolAllowlist[name]
		if !taskTool && !customHTTP[name] {
			continue
		}
		allowed[name] = true
		filtered = append(filtered, tool)
	}

	filteredDeferred := make(map[string][]string)
	for name, agents := range deferred {
		if allowed[name] {
			filteredDeferred[name] = agents
		}
	}
	return filtered, filteredDeferred
}

func idSet(ids []int64) map[int64]bool {
	m := make(map[int64]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// seedPrompts writes each built-in agent's code-default prompt body into
// agent_prompts on startup — first-insert only (SeedPromptIfEmpty is a no-op once
// any version exists), so the DB becomes the authoritative editable source while
// user edits survive restarts. Runs after seedBuiltins has created the agent rows.
func seedPrompts(pg *db.DB) {
	for key, tmpl := range agent.BuiltinPromptSeeds() {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			log.Printf("[prompts] seed %s 跳过: agent 不存在 (%v)", key, err)
			continue
		}
		if err := pg.SeedPromptIfEmpty(a.ID, tmpl); err != nil {
			log.Printf("[prompts] seed %s 失败: %v", key, err)
		}
	}
}

// wireTools seeds the built-in tool catalog (idempotent, first-insert only so page
// edits survive restart) and wires the DB tools table into the agent runtime: at
// tool-assembly time each built-in tool is filtered by its agent binding / enabled
// flag and, if kept, wrapped so the model sees the DB-overridden description/schema
// and缺省入参 get injected. MCP/skill/host tools have no row and pass through.
func wireTools(pg *db.DB, domainReg map[string]actool.CoreTool) {
	agent.FindingTrafficBindingEnabled = func() bool { return pg.GetBool(settingAgentTrafficBinding, false) }
	// Seed the built-in domain tools (first-insert only; DO NOTHING preserves edits).
	// No startup prune: rows we didn't seed are left alone so future user-defined
	// custom tools (system=false, added via the UI) survive restarts.
	for _, s := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(s.Schema)
		agents, _ := json.Marshal(s.Agents)
		if err := pg.SeedTool(s.Key, s.Desc, schema, agents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", s.Key, err)
		}
	}
	// Seed the traffic host tools so they're bindable per-agent like built-ins.
	// Default binding = worker (preserves prior behavior). Their runtime availability
	// is still gated by the global capture switch (hostTools() returns them only when
	// capture is on), so an off-capture binding simply never surfaces the tool.
	trafficAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range traffic.SeedToolMetas() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := pg.SeedTool(t.Name(), t.Description(), schema, trafficAgents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", t.Name(), err)
		}
	}
	// bashInteractiveShellNote is appended to Bash's description ONLY for agents whose
	// interactive_shell is on, so Bash points at shell_open for interactive programs
	// without ever referencing a tool that isn't injected (§14.1/§14.2).
	const bashInteractiveShellNote = "\n\n需要【交互输入】的程序（msfconsole / ssh 交互登录 / mysql、psql、python 等 REPL / 密码或 yes/no 提示 / nc 反弹 shell）不要用 Bash（它没有 stdin、会卡住），改用 shell_open 开交互会话（用完 shell_close）。一次性、非交互命令仍用 Bash。"
	agent.ToolResolve = func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		runInfo := agent.RunInfoFrom(ctx)
		rows, err := pg.ListTools()
		if err != nil {
			log.Printf("[tools] 读取工具表失败，按代码默认放行: %v", err)
			return tools
		}
		byKey := make(map[string]*db.Tool, len(rows))
		for _, t := range rows {
			byKey[t.Key] = t
		}
		resolve := func(t actool.CoreTool, row *db.Tool) actool.CoreTool {
			var schema map[string]any
			if len(row.Schema) > 0 {
				_ = json.Unmarshal(row.Schema, &schema)
			}
			return meterTool(agent.DecorateTool(t, row.Description, schema), pg, row.Key, agentKey, runInfo)
		}
		out := tools[:0:0]
		for _, t := range tools {
			row, known := byKey[t.Name()]
			if !known { // MCP/skill/host tool: no row → untouched
				out = append(out, t)
				continue
			}
			if !row.Enabled || !contains(row.Agents, agentKey) {
				continue // disabled globally or not bound to this agent → drop
			}
			out = append(out, resolve(t, row))
		}
		// inject: domain tools bound to this agent in the DB but absent from the
		// incoming list. Covers agents (Auto, custom) whose base only has DefaultTools
		// and therefore never includes ToolSet-backed domain tools. Per-task instances
		// in the base always win: inList is built from the original incoming list so a
		// worker's own upsert_asset is never shadowed by the server-level registry copy.
		if len(domainReg) > 0 {
			inList := make(map[string]bool, len(tools))
			for _, t := range tools {
				inList[t.Name()] = true
			}
			for _, row := range rows {
				if row.Kind == "shell" || !row.Enabled || !contains(row.Agents, agentKey) || inList[row.Key] {
					continue
				}
				inst, ok := domainReg[row.Key]
				if !ok {
					continue // not a domain tool; custom/host tools are injected via hostTools()
				}
				out = append(out, resolve(inst, row))
			}
		}
		// shell hints: user-defined kind="shell" tools are not callable — they are
		// environment declarations that tell the model which command-line tools are
		// installed. Collect the ones bound to this agent and append to Bash's description.
		var shellHints []string
		for _, row := range rows {
			if row.Kind == "shell" && row.Enabled && contains(row.Agents, agentKey) {
				shellHints = append(shellHints, "- "+row.Key+": "+row.Description)
			}
		}
		if len(shellHints) > 0 {
			note := "\n\n以下工具已安装在此 bash 环境中，可直接通过 Bash 调用：\n" + strings.Join(shellHints, "\n")
			for i, t := range out {
				if t.Name() == "Bash" {
					out[i] = agent.DecorateTool(t, t.Description()+note, t.InputSchema())
					break
				}
			}
		}
		// interactive shell: gated purely by the agent's interactive_shell flag (like
		// web_search), NOT by tools-table binding. When on, inject the 5 shell_* tools
		// and COUPLE the Bash description addendum so it points at shell_open — and never
		// dangles when off. See docs/交互式shell设计.md §14.2.
		if !actool.InteractiveShellDisabled() {
			if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil && a.InteractiveShell {
				out = append(out, actool.ShellSessionTools()...)
				for i, t := range out {
					if t.Name() == "Bash" {
						out[i] = agent.DecorateTool(t, t.Description()+bashInteractiveShellNote, t.InputSchema())
						break
					}
				}
			}
		}
		return out
	}
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// seedInstalledSkillVisibility makes filesystem-installed skills available to all
// agents while preserving visibility rows users already changed.
func seedInstalledSkillVisibility(pg *db.DB, skillDir string) {
	if pg == nil {
		return
	}
	reg, err := skill.LoadDir(skillDir)
	if err != nil {
		log.Printf("[skills] 读取已安装 Skill 失败，跳过默认授权: %v", err)
		return
	}
	if reg == nil {
		return
	}
	for _, s := range reg.List() {
		if s.Dir == "" {
			continue
		}
		name := filepath.Base(s.Dir)
		if err := pg.SeedDefaultSkillVisibility(name); err != nil {
			log.Printf("[skills] 默认授权 %s 失败: %v", name, err)
		}
	}
}

// buildDomainReg builds a name→CoreTool registry from a server-level ToolSet
// (real AssetStore, nil ExplorationStore, taskID=0). Used by ToolResolve to inject
// domain tools into agents (Auto, custom) that don't own a per-task ToolSet.
// nil as → returns nil (no injection, graceful degradation).
//
// The nil ExplorationStore is deliberate — these instances are task-less by
// construction — so every tool here must tolerate it. Asset/company tools do
// (they only need the AssetStore); the exploration-graph tools refuse with a
// clear message via ToolSet.needExploration. Binding one of them to a task-less
// agent in the tools table is therefore a useless tool, not a crash.
func buildDomainReg(as *db.AssetStore) map[string]actool.CoreTool {
	if as == nil {
		return nil
	}
	serverTS := agent.NewToolSet(nil, "")
	serverTS.SetAssetStore(as, as.Companies())
	reg := make(map[string]actool.CoreTool)
	for _, t := range serverTS.AllDomainTools() {
		reg[t.Name()] = t
	}
	return reg
}

func jsonStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func jsonStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}
>>>>>>> theirs
