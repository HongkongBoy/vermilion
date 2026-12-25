package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/wpsec/ARTEX-local/sandbox"
)

// runSandboxEgressProxy owns the only service allowed to bridge an internal
// Sandbox network and external routes. It intentionally runs separately from
// both the control plane and Docker-owning Supervisor.
func runSandboxEgressProxy(cfg sandbox.EgressProxyConfig) int {
	proxy, err := sandbox.NewEgressProxy(cfg)
	if err != nil {
		log.Printf("[sandbox-egress] 启动失败: %v", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := proxy.Serve(ctx, cfg); err != nil {
		log.Printf("[sandbox-egress] 运行失败: %v", err)
		return 1
	}
	return 0
}

func splitSandboxEgressCIDRs(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func readOptionalSandboxSecret(path, label string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s文件路径必须为绝对路径", label)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("读取%s失败", label)
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", fmt.Errorf("%s不能为空", label)
	}
	return value, nil
}

func readRequiredSandboxSecret(path, label string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("必须配置%s文件", label)
	}
	return readOptionalSandboxSecret(path, label)
}
