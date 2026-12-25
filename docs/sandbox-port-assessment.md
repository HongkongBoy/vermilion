# 沙箱隔离 / 蜜罐识别与规避：ARTEX-Pro 移植评估（2026-12-25）
> **更新（2026-12-25 晚）：本评估写于移植中期。后续已完成完整移植并实测通过——见 README §3.3。下文“阻断点”“可选路线”为当时记录，现状以 README 为准。**


> 结论先行：把 ARTEX-Pro 0.3.21 的「沙箱隔离 + 蜜罐识别与规避」完整移植到本仓库，
> 不是搬几个包就能完成的事——沙箱的控制面深度依赖 ARTEX-Pro 同期新增的
> 任务运行窗口 / Token 上限 / 端口策略 / 目标蜜罐判定 等整套 server/db 特性。
> 直接硬拷会在 `server` 包产生大量「未定义字段/方法」的级联错误。

## 已完成的移植（可编译，`go build ./...` 通过）

| 包 | 文件数 | 说明 |
|---|---:|---|
| `sandbox/` | 30 | Docker Supervisor、Egress 网关、任务网络池、Runner 绑定校验 |
| `runner/` | 27 | 隔离 Worker Runner 服务（capability 票据、文件/HTTP/探测、honeypot） |
| `transporttls/` | 2 | mTLS 配置 |
| `honeypotrules/` | 1 | `rules.json`（27KB 规则）+ `rules.go` |
| `db/egress_target_fingerprint.go` | 新增 | 从 ARTEX `task_security_events.go` 抽出的 3 个函数（`EgressTargetFingerprint` / `IsValidEgressTargetFingerprint` / `SanitizeEgressTargetPath`） |
| `db/public_service_collection.go` | 复制 | 采集类第三方服务判定 |

`cmd/vermilion` 已加入三种子进程模式（flag 已注册，`-h` 可见）：
`-runner`、`-sandbox-supervisor`、`-sandbox-egress-proxy`，以及 ~60 个对应 flag。
这些模式**尚未被控制面使用**（只是能起子进程）。

## 阻断点（round 3 实测）

把控制面文件搬过来后（`server/sandbox_egress.go`、`server/sandbox_profile.go`、
`server/task_runner_lifecycle.go`、`agent/worker_runner.go`、`agent/target_honeypot.go`、
`agent/worker_artifacts.go`、`agent/worker_process_group_other.go`、
`db/task_sandbox_metrics.go`、`db/task_sandbox_network.go`），错误迅速收敛但**全部是缺字段**：

```
server/sandbox_egress.go: state.SandboxError / task.integrityInProgress / task.windowSnapshot
server/sandbox_egress.go: task.AntiHoneypotEnabled / ... `TaskPortPolicy` / `TaskHasAssetHost`
server/sandbox_egress.go: `TaskExecutionTargetMatch` / `TargetHoneypotAvoidedAtEndpoint`
server/sandbox_egress.go: `targetHoneypotAssessmentEvidence`
```

这些符号在 ARTEX-Pro 里分别位于（均为被其深度改写的文件）：

- `server/engine.go`、`server/goals.go`、`server/manager.go`、`server/dto.go`、`server/honeypot.go`
- `db/tasks.go`、`db/constraints.go`、`db/task_port_scope.go`、`db/task_scope.go`、`db/task_target_honeypot_planner.go`
- `server/task_target_honeypot*.go`、`agent/*_honeypot*.go`

也就是说：**沙箱控制面 = 蜜罐识别/规避 + 任务运行窗口 + Token 上限 + 端口策略 + 目标蜜罐判定**
（彼此引用），不是若干孤立文件。

> WIP 已存在本地 `git stash`（`round3 wip` / `round4 wip`），可恢复继续尝试，未推远端。

## 可选路线

### A. 完整移植 ARTEX-Pro 控制面（工作量大）

需要：Task 新字段 + 对应 DB 列/迁移；AssetStore 新方法；`server/task_target_honeypot*.go`、
`db/task_target_honeypot*.go`、任务运行窗口 + Token 上限、任务端口策略等；
以及 UI（系统配置沙箱开关、任务沙箱状态/占用）。粗估数周，并且要回归 vermilion 的
场景/审核/小程序/软件审计/代码审计等二开功能。风险高。

### B. Windows 沙箱 MVP（建议，体量可控）

不追 ARTEX 的完整蜜罐引擎，先做**隔离执行**最小闭环：

- 用已移植的 `runner` 包做 Worker Runner（每任务一个容器，非 root + 只读 rootfs + 独立网络）
- 控制面把 worker 的命令执行路由到 Runner（`agent/worker_runner.go` 的核心子集）
- 用 Docker Desktop（Linux 引擎）在 Windows 上跑 Runner；网络池/证书/代理照 ARTEX 做法但简化
- 暂不接蜜罐识别与规避（后续再加）

### C. 暂缓 / 不做

保持现状：README 已标注「Sandbox/OpenSandbox 与 Worker 反蜜罐的实现不在本仓库源码中」，
沙箱相关章节仅作历史设计文档。
