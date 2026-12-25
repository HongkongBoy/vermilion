//go:build !linux && !darwin

package runner

import "os/exec"

func prepareCommandGroup(*exec.Cmd) {}

func stopCommandGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
