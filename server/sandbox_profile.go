package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"github.com/wpsec/ARTEX-local/agent"
	"github.com/wpsec/ARTEX-local/runner"
)

const settingSandboxProfile = "sandbox_profile"

func (s *Server) sandboxProfile() runner.SandboxProfile {
	profile, err := s.readSandboxProfile()
	if err != nil {
		log.Printf("[sandbox-settings] 读取沙箱配置失败，使用默认值: %v", err)
		return runner.DefaultSandboxProfile()
	}
	return profile
}

func (s *Server) readSandboxProfile() (runner.SandboxProfile, error) {
	profile := runner.DefaultSandboxProfile()
	if s == nil || s.m == nil || s.m.pg == nil {
		return profile, fmt.Errorf("sandbox settings database is unavailable")
	}
	raw, ok, err := s.m.pg.GetSetting(settingSandboxProfile)
	if err != nil {
		return runner.SandboxProfile{}, fmt.Errorf("read sandbox profile: %w", err)
	}
	if !ok {
		return profile, nil
	}
	if err := json.Unmarshal([]byte(raw), &profile); err != nil {
		return runner.SandboxProfile{}, fmt.Errorf("decode sandbox profile: %w", err)
	}
	if err := profile.Validate(); err != nil {
		return runner.SandboxProfile{}, fmt.Errorf("validate sandbox profile: %w", err)
	}
	return profile, nil
}

func (s *Server) saveSandboxProfile(ctx context.Context, profile runner.SandboxProfile) (*agent.SandboxProfileApplyResult, error) {
	s.sandboxProfileMu.Lock()
	defer s.sandboxProfileMu.Unlock()
	current, err := s.readSandboxProfile()
	if err != nil {
		return nil, err
	}
	profile.Revision = current.Revision + 1
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(profile)
	if err != nil {
		return nil, fmt.Errorf("encode sandbox profile: %w", err)
	}
	persist := func() error {
		if err := s.m.pg.SetSetting(settingSandboxProfile, string(encoded)); err != nil {
			return fmt.Errorf("persist sandbox profile: %w", err)
		}
		return nil
	}
	remote, ok := s.workerCommandRunner.(*agent.RemoteWorkerCommandRunner)
	if !ok {
		if err := persist(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	result, err := remote.PersistAndApplySandboxProfile(ctx, profile, persist)
	if err != nil {
		return nil, err
	}
	return &result, nil
}
