package sandbox

import (
	"os"
	"path/filepath"
	"strings"
)

// hostBindSource translates a path as seen inside the Supervisor container into a
// path the Docker daemon can bind-mount.
//
// On Linux hosts the two are the same and this is a no-op. On Docker Desktop for
// Windows the Supervisor runs in a Linux container that sees the shared sandbox
// directory at /run/artex/sandbox, while the daemon (in its Linux VM) only sees
// Windows drives under /run/desktop/mnt/host/<drive>/... (also accepted: /mnt/host/…,
// /host_mnt/…). The daemon rejects a Windows "D:\…" path coming from a Linux CLI.
//
// Set VERMILION_SANDBOX_HOST_DIR to the daemon-visible prefix (for example
// /run/desktop/mnt/host/d/AI/Tools/vermilion/sandbox). VERMILION_SANDBOX_CONTAINER_DIR
// optionally overrides the in-container prefix (default /run/artex/sandbox).
func hostBindSource(p string) string {
	hostDir := strings.TrimSpace(os.Getenv("VERMILION_SANDBOX_HOST_DIR"))
	if hostDir == "" {
		return p
	}
	contDir := strings.TrimSpace(os.Getenv("VERMILION_SANDBOX_CONTAINER_DIR"))
	if contDir == "" {
		contDir = "/run/artex/sandbox"
	}
	cleanCont := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(contDir)), "/")
	cleanP := filepath.ToSlash(filepath.Clean(p))
	if cleanP == cleanCont {
		return hostDir
	}
	if strings.HasPrefix(cleanP, cleanCont+"/") {
		rest := strings.TrimPrefix(cleanP, cleanCont+"/")
		return strings.TrimSuffix(hostDir, "/") + "/" + rest
	}
	return p
}
