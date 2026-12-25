package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wpsec/ARTEX-local/runner"
)

// runWorkerRunner starts the intentionally narrow command Runner. It does not
// initialize database, LLM, JWT, skills, traffic capture, or the main API.
func runWorkerRunner(addr, publicKeyPath, workspace, proxyAddr, proxyCACert, skillsDir, socksProxyAddr string, enableEgressCapabilityProxy bool) int {
	handler, err := runner.NewServer(runner.ServerConfig{
		PublicKeyPath: publicKeyPath, Workspace: workspace, ProxyAddr: proxyAddr, ProxyCACert: proxyCACert, SkillsDir: skillsDir, SocksProxyAddr: socksProxyAddr,
		EnableEgressCapabilityProxy: enableEgressCapabilityProxy, RequireNonRoot: true, RequireReadOnlyRoot: true,
	})
	if err != nil {
		log.Printf("[runner] 启动失败: %v", err)
		return 1
	}
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("[runner] 停止失败: %v", err)
			return 1
		}
		return 0
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[runner] 服务失败: %v", err)
			return 1
		}
		return 0
	}
}
