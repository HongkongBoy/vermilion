package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/db"
)

const maxTargetTCPScanPortsPerCall = 2048

type targetTCPPortScanEntry struct {
	Port    int
	Allowed bool
}

func (t *ToolSet) scanAuthorizedTCPPortRange() actool.CoreTool {
	return writeTool(
		"scan_authorized_tcp_port_range",
		"对当前意图唯一锚定的 IP 资产执行低速 TCP connect-only 端口发现。不能指定主机；端口授权从当前任务已解析的结构化 TaskPortPolicy 逐端口判定，未授权端口记为 policy_skipped 且不会请求 Runner。每次范围最多 "+fmt.Sprint(maxTargetTCPScanPortsPerCall)+" 个端口；按连续小段重复调用以覆盖 1–65535。使用专用 Runner，每秒最多 10 次连接、无应用层载荷。结果证据写入 Runner scratch 并尝试保存为任务产物。connection refused 记为 closed；连接超时作为 filtered 候选，同时单独保留 timeout 计数，不能证明一定是防火墙过滤；策略拒绝及其他不可区分错误记为 unknown。发现开放端口后，必须通过 insert_assets 将该 IP 的完整开放端口清单登记到 open_ports，未知服务名留空，不要按端口号猜测服务或蜜罐结论。若 omitted_open_ports 大于 0，先用 Runner Read 按偏移读取 evidence_path 的完整 CSV，再分批登记所有开放端口。资产登记会创建中性服务候选并触发只读服务观察；随后检查 probe_target_honeypot_services 返回的行为证据，再由模型判断。",
		obj(map[string]any{
			"start_port": intp("本次范围起始端口，1–65535，包含端口"),
			"end_port":   intp("本次范围结束端口，1–65535，包含端口；与起始端口的范围最多 2048 个"),
		}, "start_port", "end_port"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var input struct {
				StartPort int `json:"start_port"`
				EndPort   int `json:"end_port"`
			}
			if err := json.Unmarshal(raw, &input); err != nil {
				return actool.Errorf("TCP 端口范围参数无效"), nil
			}
			if err := validateTargetTCPScanRange(input.StartPort, input.EndPort); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.as == nil || t.taskID <= 0 || t.ownerNode <= 0 || t.targetTCPPortRangeScan == nil {
				return actool.Errorf("TCP 范围扫描需要当前任务、意图资产和专用 Runner"), nil
			}
			policy, err := t.as.TaskPortPolicy(t.taskID)
			if err != nil {
				return actool.Errorf("读取任务端口授权策略失败"), nil
			}
			if policy.Pending() {
				return actool.Errorf("任务端口授权策略仍在等待解析，扫描已拒绝"), nil
			}
			if !policy.Explicit() {
				return actool.Errorf("任务没有已解析的结构化端口授权策略，扫描已拒绝"), nil
			}
			assets, err := t.as.IntentAssets(t.taskID)
			if err != nil {
				return actool.Errorf("读取当前意图授权资产失败"), nil
			}
			host, err := targetTCPScanHost(assets, t.ownerNode)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			entries := make([]targetTCPPortScanEntry, 0, input.EndPort-input.StartPort+1)
			for port := input.StartPort; port <= input.EndPort; port++ {
				entries = append(entries, targetTCPPortScanEntry{Port: port, Allowed: policy.Allows(port)})
			}
			result, err := t.targetTCPPortRangeScan(ctx, host, input.StartPort, input.EndPort, entries)
			if err != nil {
				return actool.Errorf("TCP 范围扫描或证据写入失败: " + err.Error()), nil
			}
			result.Target = host
			return jsonResult(result)
		},
	)
}

func validateTargetTCPScanRange(startPort, endPort int) error {
	if startPort < 1 || endPort > 65535 || endPort < startPort {
		return fmt.Errorf("TCP 端口范围必须在 1–65535 内且起始端口不大于结束端口")
	}
	if endPort-startPort+1 > maxTargetTCPScanPortsPerCall {
		return fmt.Errorf("单次最多扫描 %d 个端口，请拆分范围", maxTargetTCPScanPortsPerCall)
	}
	return nil
}

func targetTCPScanHost(assets []db.IntentAsset, intentID int64) (string, error) {
	if intentID <= 0 {
		return "", fmt.Errorf("当前意图 ID 无效，扫描已拒绝")
	}
	hosts := make(map[string]struct{})
	for _, asset := range assets {
		if asset.IntentID != intentID || asset.Inherited || asset.Type != "ip" {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(asset.Label))
		if ip == nil {
			return "", fmt.Errorf("当前意图包含无效 IP 资产，扫描已拒绝")
		}
		hosts[ip.String()] = struct{}{}
	}
	if len(hosts) != 1 {
		return "", fmt.Errorf("当前意图必须只锚定一个 IP 目标，当前为 %d 个，扫描已拒绝", len(hosts))
	}
	for host := range hosts {
		return host, nil
	}
	return "", fmt.Errorf("当前意图没有可用 IP 目标，扫描已拒绝")
}
