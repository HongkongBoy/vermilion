// security_plugins.go：可选的 Java Chains / MemShellParty 安全 MCP 工具包。
// 镜像只在操作员点击安装时构建，容器只绑定回环地址；启动成功后自动注册
// HTTP MCP（默认仅 worker 可见），停止/卸载会同步停用或移除 MCP 配置。
package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vermilion/db"
)

const (
	securityPluginsDirEnv = "VERMILION_SECURITY_PLUGINS_DIR"
)

var errSecurityPluginBusy = errors.New("该工具包正在执行其他操作")

// securityPluginArtifact is a large upstream file downloaded on the host,
// verified by SHA-256, cached under data/security-plugins/cache/<id>, and then
// staged into the Docker build context. Keeping the download out of the image
// build makes it restartable and independent of the build container's network.
type securityPluginArtifact struct {
	FileName string
	URLs     []string
	SHA256   string
	Size     int64
}

type securityPluginSpec struct {
	ID          string
	Name        string
	Description string
	Image       string
	Container   string
	HostPort    int
	MCPName     string
	MCPPath     string
	HealthPath  string
	UIEntry     string
	BuildDir    string
	BuildArgs   map[string]string
	Memory      string
	CPUs        string
	PidsLimit   int
	AgentKeys   []string
	UpstreamURL string
	LicenseNote string
	Artifacts   []securityPluginArtifact
}

func securityPluginSpecs() []securityPluginSpec {
	return []securityPluginSpec{
		{
			ID: "java-chains", Name: "Java Chains",
			Description: "Java 反序列化利用链 payload 生成（Fastjson / Shiro / Hessian 等场景）。9 个 MCP 工具，含 inventory/preset/validate 与 CLI 透传；仅限授权测试。",
			Image:       "vermilion-plugin-java-chains:0.2.1", Container: "vermilion-java-chains",
			HostPort: 17831, MCPName: "java-chains", MCPPath: "/mcp", HealthPath: "/healthz", UIEntry: "/ui/",
			BuildDir: "java-chains",
			// Use the locally present Debian slim base and embed a verified
			// Temurin 8 JRE, avoiding slow Go/Temurin/alpine-openjdk8 pulls.
			BuildArgs: map[string]string{
				"BASE_IMAGE": "python:3.12-slim-bookworm",
			},
			Artifacts: []securityPluginArtifact{
				{
					FileName: "OpenJDK8U-jre_x64_linux_hotspot_8u514b01.tar.gz",
					URLs: []string{
						"https://gh-proxy.org/https://github.com/adoptium/temurin8-binaries/releases/download/jdk8u514-b01/OpenJDK8U-jre_x64_linux_hotspot_8u514b01.tar.gz",
						"https://gh-proxy.com/https://github.com/adoptium/temurin8-binaries/releases/download/jdk8u514-b01/OpenJDK8U-jre_x64_linux_hotspot_8u514b01.tar.gz",
						"https://github.com/adoptium/temurin8-binaries/releases/download/jdk8u514-b01/OpenJDK8U-jre_x64_linux_hotspot_8u514b01.tar.gz",
					},
					SHA256: "b3e38dc60261a548fe83d297bf6faf7880f1b84f7d48e5741f3c6f3c3021cd4d",
					Size:   41870390,
				},
				{
					FileName: "java-chains-cli-2.0.0-beta7.tar.gz",
					URLs: []string{
						"https://gh-proxy.org/https://github.com/vulhub/java-chains/releases/download/v2.0.0-beta7/java-chains-cli-2.0.0-beta7.tar.gz",
						"https://gh-proxy.com/https://github.com/vulhub/java-chains/releases/download/v2.0.0-beta7/java-chains-cli-2.0.0-beta7.tar.gz",
						"https://github.com/vulhub/java-chains/releases/download/v2.0.0-beta7/java-chains-cli-2.0.0-beta7.tar.gz",
					},
					SHA256: "ddb3a52e02ca0ca1977724421ca3196b68dba95070f629519e84a6b860085d6f",
					Size:   189957046,
				},
			},
			Memory: "1g", CPUs: "1", PidsLimit: 128, AgentKeys: []string{"worker"},
			UpstreamURL: "https://github.com/vulhub/java-chains",
			LicenseNote: "Sentinel 适配层按其 MIT 许可提供；Java Chains 上游/CLI 的许可未在来源仓库声明，由主机端下载并校验 SHA-256 后构建，仅在已授权的内部环境自行使用，对外分发前请核对上游许可。",
		},
		{
			ID: "memshell-party", Name: "MemShellParty",
			Description: "Java 内存马 / 探测马生成（Tomcat、Jetty、Spring 等）与 class 解析。5 个 MCP 工具；仅限授权测试与安全研究。",
			Image:       "vermilion-plugin-memshell-party:0.1.1", Container: "vermilion-memshell-party",
			HostPort: 17832, MCPName: "memshell-party", MCPPath: "/mcp", HealthPath: "/healthz", UIEntry: "/ui/index.html",
			BuildDir: "memshell-party",
			// node:22-alpine is already present locally; apk packages come from
			// an accessible mirror and the boot jar is cached on the host.
			BuildArgs: map[string]string{
				"BASE_IMAGE": "node:22-alpine",
				"APK_MIRROR": "mirrors.tuna.tsinghua.edu.cn",
			},
			Artifacts: []securityPluginArtifact{{
				FileName: "boot-2.10.0.jar",
				URLs: []string{
					"https://gh-proxy.org/https://github.com/ReaJason/MemShellParty/releases/download/v2.10.0/boot-2.10.0.jar",
					"https://gh-proxy.com/https://github.com/ReaJason/MemShellParty/releases/download/v2.10.0/boot-2.10.0.jar",
					"https://github.com/ReaJason/MemShellParty/releases/download/v2.10.0/boot-2.10.0.jar",
				},
				SHA256: "e2943af510a4460000c209334fb7a63134210d098faaacfe06793611fce757ce",
				Size:   75393088,
			}},
			Memory: "1g", CPUs: "1", PidsLimit: 256, AgentKeys: []string{"worker"},
			UpstreamURL: "https://github.com/ReaJason/MemShellParty",
			LicenseNote: "适配层为 Sentinel MIT；MemShellParty boot jar 由主机端下载并校验 SHA-256 后构建，请核对上游版本许可。",
		},
	}
}

func findSecurityPlugin(id string) (securityPluginSpec, bool) {
	for _, spec := range securityPluginSpecs() {
		if spec.ID == id {
			return spec, true
		}
	}
	return securityPluginSpec{}, false
}

func securityPluginsDirectory() string {
	if dir := strings.TrimSpace(os.Getenv(securityPluginsDirEnv)); dir != "" {
		return dir
	}
	var candidates []string
	if exe, err := os.Executable(); err == nil && exe != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "security-plugins"))
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		candidates = append(candidates, filepath.Join(cwd, "security-plugins"))
	}
	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return "security-plugins"
}

func securityPluginBuildContext(spec securityPluginSpec) string {
	return filepath.Join(securityPluginsDirectory(), spec.BuildDir)
}

func securityPluginBuildReady(spec securityPluginSpec) bool {
	dir := securityPluginBuildContext(spec)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "Dockerfile"))
	return err == nil && !info.IsDir()
}

// --------------------------- host artifact cache ---------------------------

const securityPluginCacheDir = ".cache"

func securityPluginArtifactCacheDir(s *Server, spec securityPluginSpec) string {
	return filepath.Join(s.dataDir, "security-plugins", "cache", spec.ID)
}

func securityPluginFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", n, err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), n, nil
}

func securityPluginArtifactValid(path string, artifact securityPluginArtifact) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if artifact.Size > 0 && info.Size() != artifact.Size {
		return false
	}
	sum, _, err := securityPluginFileSHA256(path)
	return err == nil && strings.EqualFold(sum, strings.TrimSpace(artifact.SHA256))
}

func formatSecurityPluginBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	if n >= 1024*1024 {
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	}
	if n >= 1024 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%d B", n)
}

func (s *Server) downloadSecurityPluginArtifactURL(ctx context.Context, jobID, rawURL, dest string, artifact securityPluginArtifact) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "vermilion-security-plugin/1.0")
	client := &http.Client{
		Timeout: 0,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ResponseHeaderTimeout: 45 * time.Second,
			TLSHandshakeTimeout:   20 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			DisableCompression:    true,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 256*1024)
	var written int64
	lastReport := time.Now()
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := f.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
			_, _ = h.Write(buf[:n])
			written += int64(n)
			if time.Since(lastReport) >= 3*time.Second {
				msg := "正在下载 " + artifact.FileName + "：" + formatSecurityPluginBytes(written)
				if artifact.Size > 0 {
					msg += " / " + formatSecurityPluginBytes(artifact.Size)
				}
				securityPluginJobs.setMessage(jobID, msg+" …")
				lastReport = time.Now()
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if artifact.Size > 0 && written != artifact.Size {
		return fmt.Errorf("文件大小不符：得到 %d，期望 %d", written, artifact.Size)
	}
	actual := fmt.Sprintf("%x", h.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(artifact.SHA256)) {
		return fmt.Errorf("SHA-256 校验失败：得到 %s", actual)
	}
	return nil
}

func (s *Server) ensureSecurityPluginArtifacts(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) error {
	if len(spec.Artifacts) == 0 {
		return nil
	}
	cacheDir := securityPluginArtifactCacheDir(s, spec)
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return fmt.Errorf("创建插件缓存目录失败: %w", err)
	}
	for _, artifact := range spec.Artifacts {
		name := filepath.Base(strings.TrimSpace(artifact.FileName))
		if name == "" || name == "." || name == string(filepath.Separator) {
			return errors.New("插件依赖文件名无效")
		}
		dest := filepath.Join(cacheDir, name)
		if securityPluginArtifactValid(dest, artifact) {
			logBuf.Write([]byte(fmt.Sprintf("\n依赖 %s 已缓存并通过 SHA-256 校验\n", name)))
			continue
		}
		if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("清理无效缓存失败: %w", err)
		}
		var lastErr error
		for _, rawURL := range artifact.URLs {
			if err := ctx.Err(); err != nil {
				return err
			}
			logBuf.Write([]byte(fmt.Sprintf("\n开始下载 %s: %s\n", name, rawURL)))
			securityPluginJobs.setMessage(spec.ID, "正在下载 "+name+" …")
			tmp := dest + ".part"
			_ = os.Remove(tmp)
			err := s.downloadSecurityPluginArtifactURL(ctx, spec.ID, rawURL, tmp, artifact)
			if err == nil {
				if err := os.Rename(tmp, dest); err != nil {
					_ = os.Remove(tmp)
					return fmt.Errorf("保存插件依赖失败: %w", err)
				}
				logBuf.Write([]byte(fmt.Sprintf("依赖 %s 下载完成并通过 SHA-256 校验（%s）\n", name, formatSecurityPluginBytes(artifact.Size))))
				lastErr = nil
				break
			}
			_ = os.Remove(tmp)
			lastErr = err
			logBuf.Write([]byte(fmt.Sprintf("下载失败（%s）: %v\n", rawURL, err)))
		}
		if lastErr != nil {
			return fmt.Errorf("下载插件依赖 %s 失败: %w", name, lastErr)
		}
		if !securityPluginArtifactValid(dest, artifact) {
			return fmt.Errorf("插件依赖 %s 校验失败", name)
		}
	}
	return nil
}

func copyOrLinkFile(src, dst string) error {
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// stageSecurityPluginArtifacts places verified cache files into the build
// context. Hard links are used when possible so a 190 MB tarball is not copied
// twice. The returned cleanup removes only the staged links, never the cache.
func stageSecurityPluginArtifacts(s *Server, spec securityPluginSpec) (func(), error) {
	if len(spec.Artifacts) == 0 {
		return func() {}, nil
	}
	stageDir := filepath.Join(securityPluginBuildContext(spec), securityPluginCacheDir)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建构建缓存暂存目录失败: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(stageDir) }
	for _, artifact := range spec.Artifacts {
		name := filepath.Base(strings.TrimSpace(artifact.FileName))
		src := filepath.Join(securityPluginArtifactCacheDir(s, spec), name)
		if !securityPluginArtifactValid(src, artifact) {
			cleanup()
			return nil, fmt.Errorf("插件依赖 %s 未就绪", name)
		}
		if err := copyOrLinkFile(src, filepath.Join(stageDir, name)); err != nil {
			cleanup()
			return nil, fmt.Errorf("暂存插件依赖 %s 失败: %w", name, err)
		}
	}
	return cleanup, nil
}

// ------------------------------- job state -------------------------------

type securityPluginJob struct {
	State     string    `json:"state"`
	Message   string    `json:"message"`
	Log       string    `json:"log,omitempty"`
	StartedAt time.Time `json:"started_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (j *securityPluginJob) busy() bool {
	if j == nil {
		return false
	}
	switch j.State {
	case "installing", "starting", "stopping", "uninstalling":
		return true
	}
	return false
}

type securityPluginJobManager struct {
	mu   sync.Mutex
	jobs map[string]*securityPluginJob
}

var securityPluginJobs = &securityPluginJobManager{jobs: map[string]*securityPluginJob{}}

func (m *securityPluginJobManager) snapshot(id string) *securityPluginJob {
	m.mu.Lock()
	defer m.mu.Unlock()
	job := m.jobs[id]
	if job == nil {
		return nil
	}
	copyJob := *job
	return &copyJob
}

func (m *securityPluginJobManager) begin(id, state, message string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.jobs[id].busy() {
		return errSecurityPluginBusy
	}
	now := time.Now()
	m.jobs[id] = &securityPluginJob{State: state, Message: message, StartedAt: now, UpdatedAt: now}
	return nil
}

func (m *securityPluginJobManager) setMessage(id, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if job := m.jobs[id]; job != nil && job.busy() {
		job.Message = message
		job.UpdatedAt = time.Now()
	}
}

func (m *securityPluginJobManager) finish(id, message, log string, failed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	job := m.jobs[id]
	if job == nil {
		return
	}
	if failed {
		job.State = "error"
	} else {
		job.State = "done"
	}
	job.Message = message
	job.Log = trimSecurityPluginLog(log)
	job.UpdatedAt = time.Now()
}

func (m *securityPluginJobManager) start(id, state, message string, timeout time.Duration, work func(context.Context, *dockerTailBuffer) (string, error)) error {
	if err := m.begin(id, state, message); err != nil {
		return err
	}
	go func() {
		logBuf := &dockerTailBuffer{limit: 128 * 1024}
		var (
			result string
			err    error
		)
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					err = fmt.Errorf("内部错误: %v", recovered)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			result, err = work(ctx, logBuf)
		}()
		if err != nil {
			log.Printf("[security-plugins] %s %s 失败: %v", id, state, err)
			m.finish(id, err.Error(), logBuf.String(), true)
			return
		}
		log.Printf("[security-plugins] %s %s 完成: %s", id, state, result)
		m.finish(id, result, logBuf.String(), false)
	}()
	return nil
}

func trimSecurityPluginLog(raw string) string {
	raw = strings.TrimSpace(raw)
	const max = 12000
	if len(raw) <= max {
		return raw
	}
	return "...[已截断]" + raw[len(raw)-max:]
}

// --------------------------- docker helpers ---------------------------

type dockerTailBuffer struct {
	mu    sync.Mutex
	buf   []byte
	limit int
}

func (b *dockerTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if b.limit > 0 && len(b.buf) > b.limit {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.limit:]...)
	}
	return len(p), nil
}

func (b *dockerTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func dockerErrorText(out string) string {
	out = strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n"))
	if out == "" {
		return "docker 命令失败"
	}
	lines := strings.Split(out, "\n")
	if len(lines) > 12 {
		out = strings.Join(lines[len(lines)-12:], "\n")
	}
	if len(out) > 1800 {
		out = out[len(out)-1800:]
	}
	return out
}

func dockerCommand(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	var out dockerTailBuffer
	out.limit = 128 * 1024
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func dockerServerAvailable() (string, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return "", errors.New("未找到 docker 命令，请先安装并启动 Docker Desktop")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := dockerCommand(ctx, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		return "", errors.New(dockerErrorText(out))
	}
	return strings.TrimSpace(out), nil
}

func dockerImageExists(ctx context.Context, image string) bool {
	out, err := dockerCommand(ctx, "image", "inspect", image)
	if err == nil {
		return true
	}
	_ = out
	return false
}

func dockerContainerState(ctx context.Context, name string) (exists, running bool, err error) {
	out, err := dockerCommand(ctx, "ps", "-a", "--filter", "name=^/"+name+"$", "--format", "{{.Names}}|{{.State}}")
	if err != nil {
		return false, false, fmt.Errorf("docker ps: %s", dockerErrorText(out))
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "|", 2)
		if len(parts) == 2 && parts[0] == name {
			return true, strings.EqualFold(parts[1], "running"), nil
		}
	}
	return false, false, nil
}

func securityPluginPluginDataDir(s *Server, spec securityPluginSpec) (dataDir, artifactsDir string) {
	base := filepath.Join(s.dataDir, "security-plugins", spec.ID)
	return filepath.Join(base, "data"), filepath.Join(base, "artifacts")
}

func (s *Server) prepareSecurityPluginDirs(spec securityPluginSpec) error {
	dataDir, artifactsDir := securityPluginPluginDataDir(s, spec)
	for _, dir := range []string{dataDir, artifactsDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建插件数据目录失败: %w", err)
		}
	}
	return nil
}

func (s *Server) runSecurityPluginContainer(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) error {
	if err := s.prepareSecurityPluginDirs(spec); err != nil {
		return err
	}
	dataDir, artifactsDir := securityPluginPluginDataDir(s, spec)
	out, err := dockerCommand(ctx,
		"run", "-d", "--name", spec.Container, "--restart", "unless-stopped",
		"--label", "com.vermilion.plugin="+spec.ID,
		"-p", fmt.Sprintf("127.0.0.1:%d:7801", spec.HostPort),
		"--memory", spec.Memory, "--cpus", spec.CPUs, "--pids-limit", strconv.Itoa(spec.PidsLimit),
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"-v", dataDir+":/data", "-v", artifactsDir+":/artifacts",
		spec.Image,
	)
	logBuf.Write([]byte(out))
	if err != nil {
		return fmt.Errorf("启动插件容器失败: %s", dockerErrorText(out))
	}
	return nil
}

func (s *Server) removeSecurityPluginContainer(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) error {
	exists, _, err := dockerContainerState(ctx, spec.Container)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	out, err := dockerCommand(ctx, "rm", "-f", spec.Container)
	logBuf.Write([]byte(out))
	if err != nil {
		return fmt.Errorf("移除插件容器失败: %s", dockerErrorText(out))
	}
	return nil
}

func (s *Server) waitSecurityPluginHealth(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) error {
	url := fmt.Sprintf("http://127.0.0.1:%d%s", spec.HostPort, spec.HealthPath)
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	deadline := time.Now().Add(180 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if exists, running, stateErr := dockerContainerState(ctx, spec.Container); stateErr == nil && exists && !running {
			return errors.New("插件容器启动后已退出")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(600 * time.Millisecond):
		}
	}
	out, _ := dockerCommand(ctx, "logs", "--tail", "30", spec.Container)
	logBuf.Write([]byte(out))
	return fmt.Errorf("插件健康检查超时（%s）: %s", url, dockerErrorText(out))
}

func (s *Server) registerSecurityPluginMCP(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) error {
	mcpURL := fmt.Sprintf("http://127.0.0.1:%d%s", spec.HostPort, spec.MCPPath)
	id, created, err := s.m.pg.UpsertManagedMCP(ctx, db.ManagedMCP{
		Name: spec.MCPName, URL: mcpURL, AgentKeys: spec.AgentKeys, Enabled: true,
	})
	if err != nil {
		return fmt.Errorf("注册 MCP 失败: %w", err)
	}
	mcp, err := s.m.pg.GetMCP(id)
	if err != nil {
		return fmt.Errorf("读取 MCP 配置失败: %w", err)
	}
	if mcp == nil {
		return errors.New("注册的 MCP 记录不存在")
	}
	if created {
		logBuf.Write([]byte(fmt.Sprintf("\nMCP %s 已创建；默认可见 Agent: %s\n", spec.MCPName, strings.Join(spec.AgentKeys, ", "))))
	}
	// Discovery may race the adapter's startup. Retry once after a short wait;
	// failure is a warning: the MCP row exists and can be refreshed in the UI.
	var discoverErr error
	for attempt := 0; attempt < 2; attempt++ {
		dctx, cancel := context.WithTimeout(ctx, 75*time.Second)
		discoverErr = s.discoverAndCacheMCP(dctx, mcp)
		cancel()
		if discoverErr == nil {
			break
		}
		if attempt == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1500 * time.Millisecond):
			}
		}
	}
	if discoverErr != nil {
		logBuf.Write([]byte(fmt.Sprintf("\nMCP 工具发现失败（可在 MCP 页刷新）: %v\n", discoverErr)))
		log.Printf("[security-plugins] %s MCP 工具发现失败: %v", spec.ID, discoverErr)
	}
	return nil
}

// ----------------------------- operations -----------------------------

func (s *Server) installSecurityPlugin(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) (string, error) {
	if _, err := dockerServerAvailable(); err != nil {
		return "", err
	}
	if !securityPluginBuildReady(spec) {
		return "", fmt.Errorf("缺少 %s 的 Dockerfile 构建上下文", spec.ID)
	}
	if !dockerImageExists(ctx, spec.Image) {
		if len(spec.Artifacts) > 0 {
			securityPluginJobs.setMessage(spec.ID, "正在准备并校验插件依赖…")
			if err := s.ensureSecurityPluginArtifacts(ctx, spec, logBuf); err != nil {
				return "", err
			}
			cleanup, err := stageSecurityPluginArtifacts(s, spec)
			if err != nil {
				return "", err
			}
			defer cleanup()
		}
		securityPluginJobs.setMessage(spec.ID, "正在构建镜像（仅首次需要，已使用本地依赖与基础镜像）…")
		contextDir := securityPluginBuildContext(spec)
		args := []string{"build", "--progress=plain", "-t", spec.Image, "-f", filepath.Join(contextDir, "Dockerfile")}
		keys := make([]string, 0, len(spec.BuildArgs))
		for key := range spec.BuildArgs {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			args = append(args, "--build-arg", key+"="+spec.BuildArgs[key])
		}
		args = append(args, contextDir)
		out, err := dockerCommand(ctx, args...)
		logBuf.Write([]byte(out))
		if err != nil {
			return "", fmt.Errorf("构建镜像失败: %s", dockerErrorText(out))
		}
	}
	securityPluginJobs.setMessage(spec.ID, "正在创建插件容器…")
	if err := s.removeSecurityPluginContainer(ctx, spec, logBuf); err != nil {
		return "", err
	}
	if err := s.runSecurityPluginContainer(ctx, spec, logBuf); err != nil {
		return "", err
	}
	securityPluginJobs.setMessage(spec.ID, "等待插件健康检查…")
	if err := s.waitSecurityPluginHealth(ctx, spec, logBuf); err != nil {
		return "", err
	}
	securityPluginJobs.setMessage(spec.ID, "正在注册 MCP 并发现工具…")
	if err := s.registerSecurityPluginMCP(ctx, spec, logBuf); err != nil {
		return "", err
	}
	return spec.Name + " 已安装并启动", nil
}

func (s *Server) startSecurityPlugin(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) (string, error) {
	if _, err := dockerServerAvailable(); err != nil {
		return "", err
	}
	if !dockerImageExists(ctx, spec.Image) {
		return "", errors.New("插件镜像尚未安装，请先安装")
	}
	exists, running, err := dockerContainerState(ctx, spec.Container)
	if err != nil {
		return "", err
	}
	if !exists {
		securityPluginJobs.setMessage(spec.ID, "正在创建插件容器…")
		if err := s.runSecurityPluginContainer(ctx, spec, logBuf); err != nil {
			return "", err
		}
	} else if !running {
		securityPluginJobs.setMessage(spec.ID, "正在启动插件容器…")
		out, err := dockerCommand(ctx, "start", spec.Container)
		logBuf.Write([]byte(out))
		if err != nil {
			return "", fmt.Errorf("启动容器失败: %s", dockerErrorText(out))
		}
	}
	securityPluginJobs.setMessage(spec.ID, "等待插件健康检查…")
	if err := s.waitSecurityPluginHealth(ctx, spec, logBuf); err != nil {
		return "", err
	}
	securityPluginJobs.setMessage(spec.ID, "正在注册 MCP 并发现工具…")
	if err := s.registerSecurityPluginMCP(ctx, spec, logBuf); err != nil {
		return "", err
	}
	return spec.Name + " 已启动", nil
}

func (s *Server) stopSecurityPlugin(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) (string, error) {
	if _, err := dockerServerAvailable(); err != nil {
		return "", err
	}
	exists, running, err := dockerContainerState(ctx, spec.Container)
	if err != nil {
		return "", err
	}
	if exists && running {
		out, err := dockerCommand(ctx, "stop", "-t", "20", spec.Container)
		logBuf.Write([]byte(out))
		if err != nil {
			return "", fmt.Errorf("停止容器失败: %s", dockerErrorText(out))
		}
	}
	if _, err := s.m.pg.SetMCPEnabledByName(ctx, spec.MCPName, false); err != nil {
		return "", fmt.Errorf("停用 MCP 失败: %w", err)
	}
	return spec.Name + " 已停止", nil
}

func (s *Server) uninstallSecurityPlugin(ctx context.Context, spec securityPluginSpec, logBuf *dockerTailBuffer) (string, error) {
	if _, err := dockerServerAvailable(); err != nil {
		return "", err
	}
	if err := s.removeSecurityPluginContainer(ctx, spec, logBuf); err != nil {
		return "", err
	}
	if _, err := s.m.pg.DeleteMCPByName(ctx, spec.MCPName); err != nil {
		return "", fmt.Errorf("移除 MCP 配置失败: %w", err)
	}
	securityPluginJobs.setMessage(spec.ID, "正在移除本地镜像…")
	out, err := dockerCommand(ctx, "rmi", spec.Image)
	logBuf.Write([]byte(out))
	if err != nil {
		logBuf.Write([]byte("\n镜像未能移除（可能仍被其他容器使用），可稍后手动执行 docker rmi。\n"))
	}
	return spec.Name + " 已卸载（容器与 MCP 已移除）", nil
}

// ------------------------------- HTTP -------------------------------

type securityPluginStatus struct {
	ID                string             `json:"id"`
	Name              string             `json:"name"`
	Description       string             `json:"description"`
	Image             string             `json:"image"`
	Container         string             `json:"container"`
	HostPort          int                `json:"host_port"`
	MCPName           string             `json:"mcp_name"`
	MCPURL            string             `json:"mcp_url"`
	UIURL             string             `json:"ui_url"`
	UIEntry           string             `json:"ui_entry"`
	Installed         bool               `json:"installed"`
	ImageReady        bool               `json:"image_ready"`
	ContainerExists   bool               `json:"container_exists"`
	Running           bool               `json:"running"`
	BuildContextReady bool               `json:"build_context_ready"`
	MCPRegistered     bool               `json:"mcp_registered"`
	MCPEnabled        bool               `json:"mcp_enabled"`
	MCPTools          int                `json:"mcp_tools"`
	Agents            []string           `json:"agents"`
	Memory            string             `json:"memory"`
	CPUs              string             `json:"cpus"`
	PidsLimit         int                `json:"pids_limit"`
	UpstreamURL       string             `json:"upstream_url,omitempty"`
	LicenseNote       string             `json:"license_note,omitempty"`
	Job               *securityPluginJob `json:"job,omitempty"`
}

func (s *Server) securityPluginsList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	version, dockerErr := dockerServerAvailable()
	available := dockerErr == nil
	out := map[string]any{
		"docker_available": available, "docker_version": version, "items": []securityPluginStatus{},
	}
	if dockerErr != nil {
		out["docker_error"] = dockerErr.Error()
	}
	var mcpServers []*db.MCPServer
	if s.m != nil && s.m.pg != nil {
		mcpServers, _ = s.m.pg.ListMCP()
	}
	mcpByName := map[string]*db.MCPServer{}
	for _, m := range mcpServers {
		if m != nil {
			mcpByName[m.Name] = m
		}
	}
	items := make([]securityPluginStatus, 0, len(securityPluginSpecs()))
	for _, spec := range securityPluginSpecs() {
		st := securityPluginStatus{
			ID: spec.ID, Name: spec.Name, Description: spec.Description, Image: spec.Image,
			Container: spec.Container, HostPort: spec.HostPort, MCPName: spec.MCPName,
			MCPURL: fmt.Sprintf("http://127.0.0.1:%d%s", spec.HostPort, spec.MCPPath),
			UIURL:  fmt.Sprintf("http://127.0.0.1:%d%s", spec.HostPort, spec.UIEntry), UIEntry: spec.UIEntry,
			BuildContextReady: securityPluginBuildReady(spec),
			Agents:            spec.AgentKeys, Memory: spec.Memory, CPUs: spec.CPUs, PidsLimit: spec.PidsLimit,
			UpstreamURL: spec.UpstreamURL, LicenseNote: spec.LicenseNote,
			Job: securityPluginJobs.snapshot(spec.ID),
		}
		if m := mcpByName[spec.MCPName]; m != nil {
			st.MCPRegistered = true
			st.MCPEnabled = m.Enabled
			st.MCPTools = len(m.Tools)
		}
		if available {
			st.ImageReady = dockerImageExists(ctx, spec.Image)
			exists, running, stateErr := dockerContainerState(ctx, spec.Container)
			if stateErr == nil {
				st.ContainerExists = exists
				st.Running = running
			}
		}
		st.Installed = st.ImageReady || st.ContainerExists
		items = append(items, st)
	}
	out["items"] = items
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) securityPluginAction(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		spec, ok := findSecurityPlugin(id)
		if !ok {
			writeErr(w, http.StatusNotFound, "未知的安全工具包")
			return
		}
		var (
			state, message string
			timeout        time.Duration
			work           func(context.Context, *dockerTailBuffer) (string, error)
		)
		switch kind {
		case "install":
			state, message, timeout = "installing", "准备安装…", 40*time.Minute
			work = func(ctx context.Context, logBuf *dockerTailBuffer) (string, error) {
				return s.installSecurityPlugin(ctx, spec, logBuf)
			}
		case "start":
			state, message, timeout = "starting", "准备启动…", 5*time.Minute
			work = func(ctx context.Context, logBuf *dockerTailBuffer) (string, error) {
				return s.startSecurityPlugin(ctx, spec, logBuf)
			}
		case "stop":
			state, message, timeout = "stopping", "正在停止…", 3*time.Minute
			work = func(ctx context.Context, logBuf *dockerTailBuffer) (string, error) {
				return s.stopSecurityPlugin(ctx, spec, logBuf)
			}
		case "uninstall":
			state, message, timeout = "uninstalling", "正在卸载…", 5*time.Minute
			work = func(ctx context.Context, logBuf *dockerTailBuffer) (string, error) {
				return s.uninstallSecurityPlugin(ctx, spec, logBuf)
			}
		default:
			writeErr(w, http.StatusNotFound, "未知操作")
			return
		}
		if err := securityPluginJobs.start(spec.ID, state, message, timeout, work); err != nil {
			if errors.Is(err, errSecurityPluginBusy) {
				writeErr(w, http.StatusConflict, err.Error())
				return
			}
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "id": spec.ID, "state": state})
	}
}
