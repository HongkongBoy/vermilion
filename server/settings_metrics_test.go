package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/runner"
	sandboxpkg "github.com/wpsec/ARTEX-local/sandbox"
)

type settingsMetricsRunner struct {
	agent.WorkerCommandRunner
	calls atomic.Int32
}

func TestLowYieldSettings(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec("CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}}
	check := func(minutes int, pause bool) {
		t.Helper()
		body := s.settingsPayload()
		if body["low_yield_minutes"] != minutes || body["low_yield_auto_pause"] != pause {
			t.Fatalf("expected low-yield settings (%d, %t)", minutes, pause)
		}
	}
	put := func(input string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		s.putSettings(w, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(input)))
		if w.Code != want {
			t.Fatalf("settings status = %d, want %d", w.Code, want)
		}
	}
	check(0, false)
	put(`{"low_yield_minutes":30}`, 200)
	check(30, false)
	put(`{"low_yield_auto_pause":true}`, 200)
	check(30, true)
	put(`{"low_yield_minutes":-1,"low_yield_auto_pause":false}`, 400)
	put(`{"low_yield_minutes":1.5}`, 400)
	put(`{"low_yield_minutes":999999999}`, 400)
	check(30, true)
	put(`{"low_yield_minutes":0,"low_yield_auto_pause":false}`, 200)
	check(0, false)
	if err := pg.SetSetting(settingLowYield, `{"minutes":-1,"auto_pause":true}`); err != nil {
		t.Fatal(err)
	}
	check(0, false)
	if err := pg.SetSetting(settingLowYield, "{"); err != nil {
		t.Fatal(err)
	}
	check(0, false)
	put(`{"low_yield_minutes":15,"low_yield_auto_pause":false}`, 200)
	check(15, false)
}

func TestSettingsDefaultNoaAndSandboxQuotas(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	// 临时表只在本连接可见，模拟升级前未保存过这些设置的库。
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec("CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}}
	initial := s.settingsPayload()
	if initial["noa_compaction"] != true || initial["sandbox_profile"] != runner.DefaultSandboxProfile() {
		t.Fatal("expected automatic context compression and default sandbox quotas")
	}
	if initial["honeypot_avoidance_enabled"] != true || initial["anti_honeypot_enabled"] != true || initial["honeypot_avoidance_runner_available"] != false {
		t.Fatal("missing key should default to isolation even without a dedicated Runner")
	}
	save := func(body string) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("settings update returned %d", rec.Code)
		}
	}
	save(`{"noa_compaction":false}`)
	save(`{"sandbox_profile":{"cpu_cores":2,"memory_gib":1,"pids":256,"artifact_total_gib":3,"artifact_max_files":256}}`)
	if !s.m.AntiHoneypotEnabled() {
		t.Fatal("quota update disabled isolation")
	}
	save(`{"honeypot_avoidance_enabled":false}`)
	reloaded := &Server{m: &Manager{pg: pg}}
	current := reloaded.settingsPayload()
	if current["noa_compaction"] != false || current["honeypot_avoidance_enabled"] != false || current["anti_honeypot_enabled"] != false {
		t.Fatal("explicit opt-outs were not preserved")
	}
	profile, err := reloaded.readSandboxProfile()
	if err != nil || profile.CPUCores != 2 || profile.ArtifactTotalGiB != 3 {
		t.Fatalf("quotas not persisted before Runner setup: %v", err)
	}
	save(`{"noa_compaction":true}`)
	if !reloaded.m.NoaCompactionEnabled() {
		t.Fatal("explicitly enabling noa did not take effect")
	}
	for value, want := range map[string]bool{"0": false, "1": true, "invalid": true} {
		if err := pg.SetSetting(settingAntiHoneypotEnabled, value); err != nil {
			t.Fatal(err)
		}
		if reloaded.m.AntiHoneypotEnabled() != want {
			t.Errorf("stored isolation value %q, want enabled=%t", value, want)
		}
	}
	if err := pg.Close(); err != nil {
		t.Fatal(err)
	}
	if reloaded.m.NoaCompactionEnabled() {
		t.Fatal("unreadable settings must not enable conversation archiving")
	}
	if !reloaded.m.AntiHoneypotEnabled() {
		t.Fatal("unreadable settings must not turn off isolation")
	}
}

type settingsPolicyRunner struct {
	settingsMetricsRunner
	check func() error
}

func (r *settingsPolicyRunner) CheckDedicatedRunner(context.Context) error { return r.check() }

func TestSettingsDefaultIsolationTaskSnapshot(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec("CREATE TEMP TABLE settings (LIKE public.settings INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, tasks: make(map[string]*Task)}}
	create := func() (*Task, error) {
		return s.createTaskWithOptions(t.Context(), "配置回归", "验证任务快照", db.TaskCreateOptions{})
	}
	if _, err := create(); !errors.Is(err, errAntiHoneypotRunnerUnavailable) {
		t.Fatalf("missing Runner should block creation: %v", err)
	}
	r := &settingsPolicyRunner{check: func() error { return errors.New("unhealthy") }}
	s.workerCommandRunner = r
	if _, err := create(); !errors.Is(err, errAntiHoneypotRunnerUnavailable) {
		t.Fatalf("unhealthy Runner should block creation: %v", err)
	}
	if len(s.m.tasks) != 0 {
		t.Fatal("failed checks left a task behind")
	}
	// 模拟另一实例在健康检查期间关闭默认值，已完成校验的任务仍应保存原策略。
	r.check = func() error { return pg.SetBool(settingAntiHoneypotEnabled, false) }
	task, err := create()
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() {
		if err := pg.DeleteTask(id); err != nil {
			t.Errorf("cleanup task: %v", err)
		}
	})
	stored, err := pg.GetTask(id)
	if err != nil || stored == nil || !stored.AntiHoneypotEnabled || !task.AntiHoneypotEnabled || s.m.AntiHoneypotEnabled() {
		t.Fatalf("task did not retain the checked isolation policy: %v", err)
	}
}

func (*settingsMetricsRunner) UsesDedicatedWorkerRunner() bool { return true }

func (r *settingsMetricsRunner) SandboxMetrics(context.Context) (runner.SandboxMetrics, error) {
	r.calls.Add(1)
	return runner.SandboxMetrics{}, nil
}

func TestSettingsSandboxMetricsUseBackgroundSnapshot(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	metricsRunner := &settingsMetricsRunner{}
	s := &Server{
		m:                   &Manager{pg: pg},
		workerCommandRunner: metricsRunner,
	}

	payload := s.honeypotAvoidanceMetrics()
	if metricsRunner.calls.Load() != 0 {
		t.Fatal("settings metrics requested Supervisor data synchronously")
	}
	if payload["available"] != false {
		t.Fatalf("missing sample should be unavailable: %+v", payload)
	}

	s.observeTaskRunners(runner.SandboxMetrics{
		CollectedAt:   time.Now(),
		ActiveRunners: 2,
		Tasks: []runner.SandboxTaskMetric{{
			TaskID:          41,
			CPUPercentPeak:  12.5,
			MemoryBytesPeak: 8 << 20,
		}},
	}, time.Now())
	payload = s.honeypotAvoidanceMetrics()
	if metricsRunner.calls.Load() != 0 {
		t.Fatal("settings metrics refreshed the Supervisor synchronously")
	}
	if payload["available"] != true || payload["active_runners"] != 2 || payload["cpu_percent_peak"] != 12.5 {
		t.Fatalf("fresh cached metrics missing from settings payload: %+v", payload)
	}

	stale := time.Now().Add(-sandboxMetricsCacheMaxAge - time.Second)
	s.taskRunners.Store(nil)
	s.observeTaskRunners(runner.SandboxMetrics{CollectedAt: stale}, stale)
	payload = s.honeypotAvoidanceMetrics()
	if payload["available"] != false {
		t.Fatalf("expired metrics should be unavailable: %+v", payload)
	}
}

type sandboxProfileSettingsResolver struct {
	ensureCalls atomic.Int32
	mu          sync.Mutex
	profiles    []runner.SandboxProfile
}

func (r *sandboxProfileSettingsResolver) Ensure(context.Context, int64) (string, error) {
	r.ensureCalls.Add(1)
	return "", fmt.Errorf("settings update must not start a Runner")
}

func (*sandboxProfileSettingsResolver) Lookup(context.Context, int64) (string, bool, error) {
	return "", false, nil
}

func (*sandboxProfileSettingsResolver) Stop(context.Context, int64, string) error { return nil }
func (*sandboxProfileSettingsResolver) Ready(context.Context) error               { return nil }

func (r *sandboxProfileSettingsResolver) UpdateSandboxProfile(_ context.Context, taskID int64, profile runner.SandboxProfile) (bool, error) {
	if taskID != 41 {
		return false, fmt.Errorf("unexpected task ID %d", taskID)
	}
	r.mu.Lock()
	r.profiles = append(r.profiles, profile)
	r.mu.Unlock()
	return true, nil
}

func (*sandboxProfileSettingsResolver) SandboxMetrics(context.Context) (runner.SandboxMetrics, error) {
	return runner.SandboxMetrics{Tasks: []runner.SandboxTaskMetric{{TaskID: 41, Paused: true}}}, nil
}

func TestSettingsAPIImmediatelyAppliesProfileToPausedRunner(t *testing.T) {
	pg := openSandboxIntegrationDB(t)
	previousRaw, hadPrevious, err := pg.GetSetting(settingSandboxProfile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadPrevious {
			if err := pg.SetSetting(settingSandboxProfile, previousRaw); err != nil {
				t.Errorf("restore sandbox profile setting: %v", err)
			}
			return
		}
		if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, settingSandboxProfile); err != nil {
			t.Errorf("remove test sandbox profile setting: %v", err)
		}
	})

	keyDir := t.TempDir()
	signer, err := runner.LoadOrCreateSigner(keyDir+"/private/runner.key", keyDir+"/public/runner.pub")
	if err != nil {
		t.Fatal(err)
	}
	resolver := &sandboxProfileSettingsResolver{}
	supervisor, err := sandboxpkg.NewServer(keyDir+"/public/runner.pub", resolver)
	if err != nil {
		t.Fatal(err)
	}
	supervisorHTTP := httptest.NewServer(supervisor)
	t.Cleanup(supervisorHTTP.Close)
	client, err := runner.NewClient(supervisorHTTP.URL, signer)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := agent.NewRemoteWorkerCommandRunner(client)
	if err != nil {
		t.Fatal(err)
	}
	jwtKey, err := newJWTKey()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg}, jwtKey: jwtKey, workerCommandRunner: remote}
	remote.SetSandboxProfileProvider(s.sandboxProfile)
	current, err := s.readSandboxProfile()
	if err != nil {
		t.Fatal(err)
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	requested := runner.SandboxProfile{CPUCores: 2, MemoryGiB: 2, PIDs: 512, ArtifactTotalGiB: 4, ArtifactMaxFiles: 512}
	body, err := json.Marshal(map[string]runner.SandboxProfile{"sandbox_profile": requested})
	if err != nil {
		t.Fatal(err)
	}
	put := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(string(body)))
	put.Header.Set("Authorization", "Bearer "+token)
	putResult := httptest.NewRecorder()
	s.Handler().ServeHTTP(putResult, put)
	if putResult.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings status=%d body=%s", putResult.Code, putResult.Body.String())
	}

	var response struct {
		SandboxProfile      runner.SandboxProfile           `json:"sandbox_profile"`
		SandboxProfileApply agent.SandboxProfileApplyResult `json:"sandbox_profile_apply"`
	}
	if err := json.Unmarshal(putResult.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode settings response: %v", err)
	}
	expected := requested
	expected.Revision = current.Revision + 1
	if response.SandboxProfile != expected {
		t.Fatalf("returned profile=%+v, want %+v", response.SandboxProfile, expected)
	}
	result := response.SandboxProfileApply
	if result.Revision != expected.Revision || len(result.Applied) != 1 || result.Applied[0] != 41 || len(result.Pending) != 0 || len(result.Failed) != 0 || result.DiscoveryError != "" {
		t.Fatalf("profile apply result=%+v", result)
	}
	if resolver.ensureCalls.Load() != 0 {
		t.Fatal("saving settings unexpectedly started a Runner")
	}
	resolver.mu.Lock()
	profiles := append([]runner.SandboxProfile(nil), resolver.profiles...)
	resolver.mu.Unlock()
	if len(profiles) != 1 || profiles[0] != expected {
		t.Fatalf("Supervisor applied profiles=%+v, want one profile %+v", profiles, expected)
	}

	storedRaw, ok, err := pg.GetSetting(settingSandboxProfile)
	if err != nil || !ok {
		t.Fatalf("read persisted sandbox profile: ok=%v err=%v", ok, err)
	}
	var stored runner.SandboxProfile
	if err := json.Unmarshal([]byte(storedRaw), &stored); err != nil || stored != expected {
		t.Fatalf("stored profile=%+v err=%v, want %+v", stored, err, expected)
	}

	get := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	get.Header.Set("Authorization", "Bearer "+token)
	getResult := httptest.NewRecorder()
	s.Handler().ServeHTTP(getResult, get)
	if getResult.Code != http.StatusOK {
		t.Fatalf("GET /api/settings status=%d body=%s", getResult.Code, getResult.Body.String())
	}
	var fetched struct {
		SandboxProfile runner.SandboxProfile `json:"sandbox_profile"`
	}
	if err := json.Unmarshal(getResult.Body.Bytes(), &fetched); err != nil || fetched.SandboxProfile != expected {
		t.Fatalf("fetched profile=%+v err=%v, want %+v", fetched.SandboxProfile, err, expected)
	}
}

var _ agent.DedicatedWorkerRunnerMetrics = (*settingsMetricsRunner)(nil)
