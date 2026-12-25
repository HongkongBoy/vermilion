//go:build !linux && !darwin && !freebsd && !windows

package server

import (
	"errors"
	"io/fs"
	"os"
)

func workspaceEntryAllocation(*os.Root, string, fs.FileInfo) (workspaceAllocation, error) {
	return workspaceAllocation{}, errors.ErrUnsupported
}
