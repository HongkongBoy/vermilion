package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func startScriptFixture(t *testing.T, launcher, backend string) *exec.Cmd {
	t.Helper()
	dir := t.TempDir()
	script, err := os.ReadFile("../../start.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"start.sh": string(script), "artex": backend, "setsid": launcher} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "/bin/sh", "start.sh")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "TMPDIR="+dir)
	return cmd
}

func TestStartScriptReapsStubbornSidecarBeforeRestart(t *testing.T) {
	setsid, err := exec.LookPath("setsid")
	if err != nil {
		t.Skip("setsid unavailable")
	}
	help, err := exec.Command(setsid, "--help").CombinedOutput()
	if err != nil || !bytes.Contains(help, []byte("--wait")) || !bytes.Contains(help, []byte("--fork")) {
		t.Skip("setsid --wait --fork unavailable")
	}
	// Force a launcher PID distinct from the session leader, even on hosts
	// where setsid normally execs the backend in place.
	cmd := startScriptFixture(t, "#!/bin/sh\nexec \"$REAL_SETSID\" --fork \"$@\"\n", `#!/bin/sh
if [ -f sidecar.pid ]; then
    cp sidecar.pid restarted
    exit 0
fi
(trap '' TERM; touch ready; exec sleep 20) &
echo "$!" > sidecar.pid
while [ ! -e ready ]; do sleep 0.02; done
exit 1
`)
	cmd.Env = append(cmd.Env, "REAL_SETSID="+setsid)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(cmd.Dir, "restarted"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		t.Fatal("invalid sidecar PID")
	}
	if sidecarAlive(pid) {
		t.Fatal("old sidecar survived restart")
	}
}

func TestStartScriptStopsDirectChildWithoutSetsidWait(t *testing.T) {
	cmd := startScriptFixture(t, "#!/bin/sh\nexit 1\n", `#!/bin/sh
trap 'touch stopped; exit 0' TERM
touch ready
for i in 1 2 3 4 5; do sleep 1; done
`)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(cmd.Dir, "ready")); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Error(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cmd.Dir, "stopped")); err != nil {
		t.Fatal("direct child did not receive SIGTERM")
	}
}
