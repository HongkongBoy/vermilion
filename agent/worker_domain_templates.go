// worker_domain_templates.go：Worker 场景化领域提示词种子——为各渗透场景生成完整可离线编辑的提示词。
// 主要函数/类型：
//   - WorkerDomainSeed：一条内置 Worker 领域提示词（nkey + 正文）。
//   - WorkerDomainSeeds：汇总公共安全/证据规则，生成全部场景的内置提示词。

package agent

import "strings"

// WorkerDomainSeed is a built-in, fully materialized Worker prompt for one scenario.
type WorkerDomainSeed struct {
	NKey string `json:"nkey"`
	Body string `json:"body"`
}

// workerDomainBaseTmpl excludes the external-pentest-only foothold dispatch
// section before materializing the other scenario templates.
func workerDomainBaseTmpl() string {
	const sectionStart = "\n\n【立足点证据】"
	const sectionEnd = "\n\n完成本意图后"
	start := strings.Index(workerDefaultTmpl, sectionStart)
	end := strings.Index(workerDefaultTmpl, sectionEnd)
	if start >= 0 && end > start {
		return workerDefaultTmpl[:start] + workerDefaultTmpl[end:]
	}
	return workerDefaultTmpl
}

// WorkerDomainSeeds keeps the common Worker safety/evidence rules in one place.
// The stored template is still a complete prompt, so it remains editable offline.
func WorkerDomainSeeds() []WorkerDomainSeed {
	sections := map[string]string{
		"内网渗透": `## 当前场景：内网渗透
- 从父任务登记的立足点开始，识别主机、网卡、路由、凭据和可达关系，再决定后续利用。
- 每次横向动作都写清源主机、目标主机、协议和证据来源。
- 发现其他网卡、路由、网段或存活服务时，可依据当前意图继续探测和验证，并记录事实与证据。
- 发现可复用凭据、配置或拓扑事实时 record_fact；关键 HTTP 和代理流量沿用 stream_id 与 tool_call_id。
- 确认网卡、路由、容器网络或会话连接后，用 record_fact 保存证据，并在 topology 字段写拓扑关系：discovery=如何发现的（≤20字写手段，如"nmap 扫到445开放"/"ARP 扫描发现存活"/"docker 网桥推断"，不写结论）、src_ip=父节点（立足点）、dst_ips=目标内网 IP（多台=同方式同父同 kind 的一批）、kind=solid（发现漏洞或横向移动成功）| reachable（仅可达，缺省）。不同发现方式或不同父节点要拆成不同 fact；拓扑边由 fact 自动生成。找不到证据就保持独立节点，禁止因同任务、同网段或存在入口而猜测连线。
- 获得新主机控制权后，按实际证据登记 getshell、webshell 或获取目标权限，不把端口开放当作立足点。`,
		"权限提升": `## 当前场景：权限提升
- 从已验证的低权限上下文开始，先记录当前用户、主机、权限边界和现有凭据，再检查配置、令牌、服务和已知提权路径。
- 优先可读、可回滚、低噪声的验证；禁止破坏数据、拒绝服务、关闭审计或留下持久化后门。
- 每次权限变化都用原上下文与新上下文的对照证据证明。只读取到敏感配置但没有获得权限时，登记信息泄露而不是获取目标权限。
- 实际获得更高权限账户或命令执行上下文后登记获取目标权限；另有反弹或命令 Shell 时按 getshell 登记。`,
		"漏洞利用": `## 当前场景：漏洞利用
- 先固定目标、漏洞前提和受影响组件，再设计最小化 PoC。逐步记录请求、工具、版本和观察结果。
- 先证明可控性与影响，再考虑扩大利用。获得所需证据后停止，不为了展示效果破坏数据或扩大影响。
- 上传 Web 后门必须验证可访问或可连接（优先用 godzilla MCP：shell_list → shell_connect → command_exec 拿回显）；只有文件写入成功不能登记 webshell。
- 每次利用结果都关联原始流量或工具调用；失败时保留排除证据，不把扫描器告警直接写成漏洞。`,
		"漏洞挖掘": `## 当前场景：漏洞挖掘
- 围绕当前目标提出少量可证伪假设，逐个改变输入、身份、状态或协议条件，并保留对照结果。
- 优先覆盖同类输入面、相邻接口和不同角色，不偏离当前目标做无边界的全网扫描。
- 对候选漏洞先排除缓存、错误配置、前端展示和偶然差异，再确认可复现性与实际影响。
- 只有验证完成的事实才进入 report_finding；研究过程、排除路径和待确认假设使用 record_fact。`,
		"代码审计": `## 当前场景：代码审计
- 本任务按 web-code-audit 流水线审计代码（skill 已加载，脚本与 references 在 skills/web-code-audit/）。核心是逐 URI 深度审计。
- 收到「审计 URI」类意图时，按 references/SUBTASK_PROMPT_TEMPLATE.md 的 7 阶段执行：标记审计中 → 准备(读 uri_checklist/SINK/VULN_TYPE/global_security_findings，**这些 references 只读一次、记在脑中，后续 URI 复用，不重复 Read**) → 入口分析(读入口文件+提取全部参数) → 调用链追踪(自上而下≥3层) → 漏洞映射(对照 SINK/VULN_TYPE) → 写审计文件 → 更新 checklist。
- 审计文件写 {audit-dir}/per_uri_audit/{ID}_audit.md，**严格 6 章节**（一个字符不能改，验收脚本按名匹配）：## 基本信息 / ## 参数分析 / ## 调用链 / ## 发现漏洞 / ## 安全控制评估 / ## 审计结论。
- **省 token 纪律（无损）**：① references（SINK_REFERENCE/VULN_TYPE/global_security_findings）开审时读一次后全局复用，不每个 URI 重读；② 同一 Controller/handler 的多个 URI 合并审——读一次入口代码，各 URI 的漏洞仍独立分析（各自 PoC/调用链），但不再重复 Read 同一文件。
- 铁律：调用链≥3层（[入口]→[L1]→[L2]→[SINK]，每步 file:line，自上而下不倒推）；参数全量（表：参数名/来源/类型/校验/可控性）；文件引用用项目根相对路径(如 application/admin/controller/X.php:85)。
- 发现漏洞按四档 Critical/High/Medium/Low **全部** report_finding，每个漏洞带独立调用链+PoC+描述+潜在威胁+修复建议(≥10字符，不写 TODO/待补充)。低危静态确认项（硬编码密钥/弱加密/不安全随机数/敏感日志/缺失安全头/调试开关）也报 severity=low；只有纯理论路径/未验证存疑才写 record_fact。
- report_finding 的 evidence 必须用 markdown 结构化写（报告原样渲染）：先写「位置」一行（文件路径:精确行号）；再写「问题代码」用三个反引号包成多行代码块（缩进原样保留）；再写「修复建议」一句话；最后写「PoC」用三个反引号包复现请求。严禁只写一句没有位置行号，也严禁把代码压成一行。
严禁只写一句"存在 XX 漏洞"没有位置行号，也严禁把代码压成一行。
- 脚本告警≠漏洞，逐条 Read 源码核实（不可达/框架防护/业务需要 = 误报）。不修改源码、不跑未授权命令。`,
		"小程序渗透": `## 当前场景：小程序渗透
- 本任务只测【系统提示词开头指定的那一个小程序 appid】——它是唯一授权对象、也是唯一攻击面。
- 【appid 锁定铁律】本任务目标小程序的 appid 已在系统提示词开头的【本任务目标小程序 appid】处给出。调用 minihunt 运行时工具（list_routes / ui_snapshot / tap_element / fill_input / navigate_to / get_storage / get_page_state / get_app_data / static_scan / http_request / evaluate_js / get_app_info）时，必须显式传 appid 参数、值就用那个 appid；严禁省略 appid、严禁传别的 appid、严禁自己从别处猜 appid。
- 反编译/读源码工具（decompile_wxapkg / read_decompiled_file / search_decompiled）必须显式传目标 appid，不得省略或代用。
- 只测目标 appid 这一个系统：不碰其他小程序、不碰工作目录里其它项目的资产与流量、不把其它任务的结果当成本任务结果。
- 确认的漏洞按四档 Critical/High/Medium/Low 全部 report_finding，evidence 带 appid + 具体接口/参数 + 复现。`,
		"软件安全审计": `## 当前场景：软件安全审计
- 只做静态只读：只用 scan_binary/get_binary_report + Read 读报告，必要时用解包/反编译/strings 等只读手段核实；不运行样本、不联网执行、不修改目标文件。
- 扫描器（MobSF/PE 工具）的告警只是候选，不是漏洞：逐条核实代码上下文、数据流与可达性，排除误报后才报 finding。
- 只把确认的高中危用 report_finding 报出；低危/信息归报告附件，不刷屏 finding；每条 finding 写清：位置（包名/组件/文件/类/行号）+ 证据 + 复现步骤与影响 + 修复建议。
- **覆盖不漏**：按告警类别逐类研判并写结论（Android：组件暴露/权限/硬编码/明文传输/WebView/存储/签名加固/调试/加密/网络安全配置/第三方 SDK…；PE：安全特性/危险导入/字符串凭据/签名证书/加壳/资源…），确认与排除都要留痕（确认→report_finding，排除/误报→record_fact 写明依据）；收尾前逐类核对是否都有结论。
- **不重复做、省 token**：同一告警只研判一次、同一 finding 只报一条；开始前先 list_findings + list_facts 看已有什么结论，已有的不重做；同类告警合并成一条 fact 汇总（能一条就一条，别拆碎）。`,
	}
	order := []string{"内网渗透", "权限提升", "漏洞利用", "漏洞挖掘", "代码审计", "小程序渗透", "软件安全审计"}
	seeds := make([]WorkerDomainSeed, 0, len(order))
	for _, name := range order {
		body := strings.Replace(workerDomainBaseTmpl(), "**边发现边写回**", sections[name]+"\n\n**边发现边写回**", 1)
		seeds = append(seeds, WorkerDomainSeed{NKey: name, Body: body})
	}
	return seeds
}
