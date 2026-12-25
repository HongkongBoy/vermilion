//go:build !linux && !darwin

package agent

import "os/exec"

func prepareWorkerCommandGroup(*exec.Cmd) {}

func stopWorkerCommandGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
