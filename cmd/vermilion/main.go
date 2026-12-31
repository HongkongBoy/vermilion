// main.go：VERMILION 后端入口，组装 SQLite 存储、探索引擎与 JSON HTTP API 并启动服务。
// 主要函数/类型：
//   - main / run：进程入口与主装配流程，run 返回退出码以配合自更新重启协议。
//   - printBanner：打印启动横幅与版本/运行时信息。
//   - shutdownContext：收到退出信号后构造带期限的关闭上下文。

// Command vermilion runs the VERMILION backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"vermilion/agent"
	"vermilion/config"
	"vermilion/selfupdate"
	"vermilion/runner"
	"vermilion/sandbox"
	"vermilion/server"
	"vermilion/transporttls"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to the current release for local builds.
var version = "1.0.8"

const banner = `
__      __  _____   ____    __  __   ___   _      ___    ___    _   _
\ \    / / | ____| |  _ \  |  \/  | |_ _| | |    |_ _|  / _ \  | \ | |
 \ \  / / |  _|   | |_) | | |\/| |   | |  | |      | |  | | | | |  \| |
  \ \/ / | |___  |  _ <  | |  | |   | |  | |_     | |  | |_| | | |\  |
   \__/   |_____| |_| \_\ |_|  |_|  |___| |____|  |___|  \___/  |_| \_|
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 自主渗透测试系统")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", ":8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")

runnerMode                     = flag.Bool("runner", false, "run the isolated Worker Runner service")
		runnerAddr                     = flag.String("runner-addr", "127.0.0.1:8790", "isolated Worker Runner listen address")
		runnerPublicKey                = flag.String("runner-public-key", "", "Runner capability public-key file")
		runnerWorkspace                = flag.String("runner-workspace", "/workspace", "isolated Worker Runner scratch root")
		runnerProxy                    = flag.String("runner-proxy", "", "egress proxy reachable from the Worker Runner")
		runnerSocksProxy               = flag.String("runner-socks-proxy", "", "task-authorized SOCKS5 TCP proxy reachable from the Worker Runner")
		runnerEgressCapabilityProxy    = flag.Bool("runner-egress-capability-proxy", false, "enable signed egress capability headers for the Sandbox egress proxy")
		runnerProxyCA                  = flag.String("runner-proxy-ca", "", "CA certificate path inside the Worker Runner")
		runnerSkillsDir                = flag.String("runner-skills-dir", "", "read-only skills snapshot path inside the Worker Runner")
		runnerURL                      = flag.String("runner-url", strings.TrimSpace(os.Getenv("ARTEX_RUNNER_URL")), "dedicated Worker Runner endpoint")
		runnerPublicOut                = flag.String("runner-public-key-out", strings.TrimSpace(os.Getenv("ARTEX_RUNNER_PUBLIC_KEY")), "public-key path shared read-only with Worker Runner")
		runnerTLSCA                    = flag.String("runner-tls-ca", "", "Runner endpoint TLS CA certificate file")
		runnerTLSCert                  = flag.String("runner-tls-cert", "", "Runner endpoint mTLS client certificate file")
		runnerTLSKey                   = flag.String("runner-tls-key", "", "Runner endpoint mTLS client private-key file")
		runnerTLSServerName            = flag.String("runner-tls-server-name", "", "Runner endpoint TLS server name")
		sandboxMode                    = flag.Bool("sandbox-supervisor", false, "run the disposable Worker Sandbox Supervisor")
		sandboxAddr                    = flag.String("sandbox-addr", "127.0.0.1:8791", "Sandbox Supervisor listen address")
		sandboxInstance                = flag.String("sandbox-instance", "artex-supervisor", "unique Sandbox Supervisor instance name on this Docker host")
		sandboxPublicKey               = flag.String("sandbox-public-key", "", "capability public-key file shared read-only with Sandbox Supervisor")
		sandboxImage                   = flag.String("sandbox-image", "", "digest-pinned Worker Runner image for Sandbox Supervisor")
		sandboxNetwork                 = flag.String("sandbox-network", "", "egress-enforced Docker network for task sandboxes")
		sandboxTaskNetworkPool         = flag.String("sandbox-task-network-pool", "", "private IPv4 address pool for per-task sandbox networks")
		sandboxEgressContainer         = flag.String("sandbox-egress-container", "", "Docker container name of this deployment's sandbox egress gateway")
		sandboxProxy                   = flag.String("sandbox-egress-proxy-url", "", "egress proxy URL reachable from task sandboxes")
		sandboxSocksProxy              = flag.String("sandbox-egress-socks-proxy-url", "", "task-authorized SOCKS5 TCP proxy URL")
		sandboxProxyCA                 = flag.String("sandbox-egress-proxy-ca", "", "traffic recording MITM CA file on the Supervisor host")
		sandboxEgressAdminURL          = flag.String("sandbox-egress-admin-url", "", "protected Sandbox egress gateway admin URL")
		sandboxEgressAdminTokenFile    = flag.String("sandbox-egress-admin-token-file", "", "Sandbox egress gateway admin token file")
		sandboxSkills                  = flag.String("sandbox-skills-source", "", "read-only source skills directory copied per task sandbox")
		sandboxSkillRoot               = flag.String("sandbox-skills-snapshot-root", "", "Supervisor-owned root for per-task skills snapshots")
		sandboxCPU                     = flag.String("sandbox-cpus", "1.0", "CPU limit per task sandbox")
		sandboxMemory                  = flag.String("sandbox-memory", "1g", "memory limit per task sandbox")
		sandboxPIDs                    = flag.Int("sandbox-pids", 256, "process limit per task sandbox")
		sandboxTLSCert                 = flag.String("sandbox-tls-cert", "", "Sandbox Supervisor TLS certificate file")
		sandboxTLSKey                  = flag.String("sandbox-tls-key", "", "Sandbox Supervisor TLS private-key file")
		sandboxTLSClientCA             = flag.String("sandbox-tls-client-ca", "", "optional client CA for Sandbox Supervisor mTLS")
		sandboxEgressAdminCA           = flag.String("sandbox-egress-admin-tls-ca", "", "Sandbox egress admin TLS CA certificate file")
		sandboxEgressAdminCert         = flag.String("sandbox-egress-admin-tls-cert", "", "Sandbox egress admin mTLS client certificate file")
		sandboxEgressAdminKey          = flag.String("sandbox-egress-admin-tls-key", "", "Sandbox egress admin mTLS client private-key file")
		sandboxEgressAdminServerName   = flag.String("sandbox-egress-admin-tls-server-name", "", "Sandbox egress admin TLS server name")
		sandboxEgressMode              = flag.Bool("sandbox-egress-proxy", false, "run the Sandbox egress gateway")
		sandboxEgressAddr              = flag.String("sandbox-egress-addr", ":8792", "Sandbox egress gateway data-plane listen address")
		sandboxEgressSocksAddr         = flag.String("sandbox-egress-socks-addr", "", "Sandbox egress SOCKS5 TCP data-plane listen address")
		sandboxEgressAdminAddr         = flag.String("sandbox-egress-admin-addr", "127.0.0.1:8793", "Sandbox egress gateway admin-plane listen address")
		sandboxEgressUpstreamAddr      = flag.String("sandbox-egress-upstream-addr", "", "Sandbox egress gateway signed-upstream listen address")
		sandboxEgressUpstreamProxy     = flag.String("sandbox-egress-upstream-proxy", "", "Sandbox egress proxy URL reachable only from the traffic recorder")
		sandboxEgressPolicyURL         = flag.String("sandbox-egress-policy-url", "", "control-plane Sandbox egress policy endpoint")
		sandboxEgressTrafficProxyURL   = flag.String("sandbox-egress-traffic-proxy-url", "", "fixed control-plane traffic recording proxy URL")
		sandboxEgressPolicyTokenFile   = flag.String("sandbox-egress-policy-token-file", "", "control-plane Sandbox egress policy token file")
		sandboxEgressPolicyAddr        = flag.String("sandbox-egress-policy-addr", "", "dedicated Sandbox egress policy mTLS listen address")
		sandboxEgressPolicyTLSCert     = flag.String("sandbox-egress-policy-server-tls-cert", "", "Sandbox egress policy mTLS certificate file")
		sandboxEgressPolicyTLSKey      = flag.String("sandbox-egress-policy-server-tls-key", "", "Sandbox egress policy mTLS private-key file")
		sandboxEgressPolicyTLSClientCA = flag.String("sandbox-egress-policy-server-tls-client-ca", "", "Sandbox egress policy mTLS client CA file")
		sandboxEgressProtectedCIDRs    = flag.String("sandbox-egress-protected-cidrs", "", "comma-separated protected control-plane, database, metadata CIDRs")
		sandboxEgressAdminTLSCert      = flag.String("sandbox-egress-admin-server-tls-cert", "", "Sandbox egress admin TLS certificate file")
		sandboxEgressAdminTLSKey       = flag.String("sandbox-egress-admin-server-tls-key", "", "Sandbox egress admin TLS private-key file")
		sandboxEgressAdminTLSClientCA  = flag.String("sandbox-egress-admin-server-tls-client-ca", "", "optional client CA for Sandbox egress admin mTLS")
		sandboxEgressPolicyCA          = flag.String("sandbox-egress-policy-tls-ca", "", "Sandbox egress policy TLS CA certificate file")
		sandboxEgressPolicyCert        = flag.String("sandbox-egress-policy-tls-cert", "", "Sandbox egress policy mTLS client certificate file")
		sandboxEgressPolicyKey         = flag.String("sandbox-egress-policy-tls-key", "", "Sandbox egress policy mTLS client private-key file")
		sandboxEgressPolicyServerName  = flag.String("sandbox-egress-policy-tls-server-name", "", "Sandbox egress policy TLS server name")
		sandboxEgressRunnerPublicKey   = flag.String("sandbox-egress-runner-public-key", "", "Runner capability public-key file shared read-only with Sandbox egress")
	
	)
	flag.Parse()
	// sandbox/runner 控制面参数（server 接线用），先引用避免未使用。
	_ = []any{runnerURL, runnerPublicOut, runnerTLSCA, runnerTLSCert, runnerTLSKey, runnerTLSServerName, sandboxEgressUpstreamProxy, sandboxEgressPolicyAddr, sandboxEgressPolicyTLSCert, sandboxEgressPolicyTLSKey, sandboxEgressPolicyTLSClientCA}
	modeCount := 0
	for _, enabled := range []bool{*runnerMode, *sandboxMode, *sandboxEgressMode} {
		if enabled {
			modeCount++
		}
	}
	if modeCount > 1 {
		log.Printf("[sandbox] -runner、-sandbox-supervisor 与 -sandbox-egress-proxy 不能在同一进程运行")
		return 1
	}
	if *runnerMode {
		return runWorkerRunner(*runnerAddr, *runnerPublicKey, *runnerWorkspace, *runnerProxy, *runnerProxyCA, *runnerSkillsDir, *runnerSocksProxy, *runnerEgressCapabilityProxy)
	}
	if *sandboxMode {
		if strings.TrimSpace(*sandboxTaskNetworkPool) == "" || strings.TrimSpace(*sandboxEgressContainer) == "" {
			log.Printf("[sandbox] 启动失败: 必须配置任务网络地址池和出口容器")
			return 1
		}
		supervisorContainer, err := os.Hostname()
		if err != nil || strings.TrimSpace(supervisorContainer) == "" {
			log.Printf("[sandbox] 启动失败: 无法确定 Supervisor 容器身份")
			return 1
		}
		adminToken, err := readRequiredSandboxSecret(*sandboxEgressAdminTokenFile, "Sandbox egress 管理令牌")
		if err != nil {
			log.Printf("[sandbox] 启动失败: %v", err)
			return 1
		}
		supervisorTLS, err := (transporttls.ServerFiles{CertFile: *sandboxTLSCert, KeyFile: *sandboxTLSKey, ClientCAFile: *sandboxTLSClientCA}).Config()
		if err != nil {
			log.Printf("[sandbox] TLS 配置失败: %v", err)
			return 1
		}
		egressAdminTLS, err := (transporttls.ClientFiles{CAFile: *sandboxEgressAdminCA, CertFile: *sandboxEgressAdminCert, KeyFile: *sandboxEgressAdminKey, ServerName: *sandboxEgressAdminServerName}).Config()
		if err != nil {
			log.Printf("[sandbox] egress 管理 TLS 配置失败: %v", err)
			return 1
		}
		return runSandboxSupervisor(*sandboxAddr, sandbox.Config{
			Instance: *sandboxInstance, Image: *sandboxImage, Network: *sandboxNetwork, PublicKeyPath: *sandboxPublicKey,
			RunnerRuntime:   os.Getenv("ARTEX_SANDBOX_RUNNER_RUNTIME"),
			TaskNetworkPool: *sandboxTaskNetworkPool, SupervisorContainer: supervisorContainer, EgressContainer: *sandboxEgressContainer,
			EgressProxyURL: *sandboxProxy, EgressSocksProxyURL: *sandboxSocksProxy, EgressProxyCAPath: *sandboxProxyCA,
			EgressAdminURL: *sandboxEgressAdminURL, EgressAdminToken: adminToken, EgressAdminTLS: egressAdminTLS,
			SkillsSourcePath: *sandboxSkills, SkillsSnapshotRoot: *sandboxSkillRoot,
			CPU: *sandboxCPU, Memory: *sandboxMemory, PIDs: *sandboxPIDs,
		}, supervisorTLS)
	}
	if *sandboxEgressMode {
		adminToken, err := readRequiredSandboxSecret(*sandboxEgressAdminTokenFile, "Sandbox egress 管理令牌")
		if err != nil {
			log.Printf("[sandbox-egress] 启动失败: %v", err)
			return 1
		}
		policyToken, err := readRequiredSandboxSecret(*sandboxEgressPolicyTokenFile, "Sandbox egress 策略令牌")
		if err != nil {
			log.Printf("[sandbox-egress] 启动失败: %v", err)
			return 1
		}
		adminTLS, err := (transporttls.ServerFiles{CertFile: *sandboxEgressAdminTLSCert, KeyFile: *sandboxEgressAdminTLSKey, ClientCAFile: *sandboxEgressAdminTLSClientCA}).Config()
		if err != nil {
			log.Printf("[sandbox-egress] 管理 TLS 配置失败: %v", err)
			return 1
		}
		policyTLS, err := (transporttls.ClientFiles{CAFile: *sandboxEgressPolicyCA, CertFile: *sandboxEgressPolicyCert, KeyFile: *sandboxEgressPolicyKey, ServerName: *sandboxEgressPolicyServerName}).Config()
		if err != nil {
			log.Printf("[sandbox-egress] 策略 TLS 配置失败: %v", err)
			return 1
		}
		return runSandboxEgressProxy(sandbox.EgressProxyConfig{
			ListenAddr: *sandboxEgressAddr, SocksAddr: *sandboxEgressSocksAddr, AdminAddr: *sandboxEgressAdminAddr, UpstreamAddr: *sandboxEgressUpstreamAddr,
			AdminToken: adminToken, PolicyEndpoint: *sandboxEgressPolicyURL,
			PolicyToken: policyToken, TrafficProxyURL: *sandboxEgressTrafficProxyURL,
			ProtectedCIDRs: splitSandboxEgressCIDRs(*sandboxEgressProtectedCIDRs), PolicyTLS: policyTLS, AdminTLS: adminTLS,
			RunnerPublicKeyPath: *sandboxEgressRunnerPublicKey,
		})
	}


	policyToken, err := readOptionalSandboxSecret(*sandboxEgressPolicyTokenFile, "Sandbox egress 策略令牌")
	if err != nil {
		log.Printf("[sandbox-egress] 控制面配置失败: %v", err)
		return 1
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 VERMILION_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()
	if strings.TrimSpace(*sandboxEgressUpstreamProxy) != "" {
		trafficRecorder := mgr.Traffic()
		if trafficRecorder == nil {
			log.Printf("[sandbox-egress] 已配置出口代理，但流量记录代理未启用")
			return 1
		}
		if err := trafficRecorder.SetSandboxUpstreamProxy(*sandboxEgressUpstreamProxy); err != nil {
			log.Printf("[sandbox-egress] 出口代理配置无效: %v", err)
			return 1
		}
	}

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 目录: %s", skillDir)
	var serverOptions server.ServerOptions
	serverOptions.SandboxEgressPolicyToken = policyToken
	if strings.TrimSpace(*runnerURL) != "" {
		publicPath := strings.TrimSpace(*runnerPublicOut)
		if publicPath == "" {
			log.Printf("[runner] 未配置 -runner-public-key-out，拒绝启用远程 Runner")
			return 1
		}
		signer, signErr := runner.LoadOrCreateSigner(filepath.Join(*dataDir, "runner", "command.ed25519"), publicPath)
		if signErr != nil {
			log.Printf("[runner] 初始化能力签名器失败: %v", signErr)
			return 1
		}
		runnerTLS, tlsErr := (transporttls.ClientFiles{CAFile: *runnerTLSCA, CertFile: *runnerTLSCert, KeyFile: *runnerTLSKey, ServerName: *runnerTLSServerName}).Config()
		if tlsErr != nil {
			log.Printf("[runner] TLS 配置失败: %v", tlsErr)
			return 1
		}
		client, clientErr := runner.NewClientWithTLS(*runnerURL, signer, runnerTLS)
		if clientErr != nil {
			log.Printf("[runner] 远程 Runner 配置无效: %v", clientErr)
			return 1
		}
		remote, remoteErr := agent.NewRemoteWorkerCommandRunner(client)
		if remoteErr != nil {
			log.Printf("[runner] 初始化远程 Worker Runner 失败: %v", remoteErr)
			return 1
		}
		serverOptions.WorkerCommandRunner = remote
		log.Printf("[runner] 已配置专用 Worker Runner: %s", *runnerURL)
	}
	srv := server.NewWithOptions(ctx, mgr, skillDir, *dataDir, config.BaseDir(), serverOptions)
	handler := srv.Handler()
	var sandboxPolicySrv *http.Server
	var sandboxPolicyListener net.Listener
	if strings.TrimSpace(*sandboxEgressPolicyAddr) != "" {
		if strings.TrimSpace(policyToken) == "" {
			log.Printf("[sandbox-egress] 策略 mTLS 监听器需要配置策略令牌文件")
			srv.Close()
			return 1
		}
		policyTLS, policyTLSErr := (transporttls.ServerFiles{
			CertFile: *sandboxEgressPolicyTLSCert, KeyFile: *sandboxEgressPolicyTLSKey, ClientCAFile: *sandboxEgressPolicyTLSClientCA,
		}).Config()
		if policyTLSErr != nil {
			log.Printf("[sandbox-egress] 策略 mTLS 配置失败: %v", policyTLSErr)
			srv.Close()
			return 1
		}
		var policyListenErr error
		sandboxPolicySrv, sandboxPolicyListener, policyListenErr = newSandboxEgressPolicyServer(*sandboxEgressPolicyAddr, handler, policyTLS)
		if policyListenErr != nil {
			log.Printf("[sandbox-egress] 策略 mTLS 监听失败: %v", policyListenErr)
			srv.Close()
			return 1
		}
	}
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("vermilion %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	if sandboxPolicySrv != nil {
		go func() {
			log.Printf("[sandbox-egress] 策略 mTLS 监听于 %s", *sandboxEgressPolicyAddr)
			if err := sandboxPolicySrv.Serve(sandboxPolicyListener); err != nil && err != http.ErrServerClosed {
				log.Printf("[sandbox-egress] policy serve: %v", err)
			}
		}()
	}

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	if sandboxPolicySrv != nil {
		_ = sandboxPolicySrv.Shutdown(shutdownCtx)
	}
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
