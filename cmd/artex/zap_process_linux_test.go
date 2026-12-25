//go:build linux

package main

import (
	"os/exec"
	"syscall"
	"testing"
)

func TestPrepareZAPCommandKillsChildWhenARTEXDies(t *testing.T) {
	cmd := exec.Command("true")
	prepareZAPCommand(cmd)
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Pdeathsig != syscall.SIGKILL {
		t.Fatal("ZAP command must receive SIGKILL when its ARTEX parent exits")
	}
}
