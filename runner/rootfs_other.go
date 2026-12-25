//go:build !linux && !darwin

package runner

import "fmt"

func rootFilesystemReadOnly() (bool, error) {
	return false, fmt.Errorf("root filesystem state is unsupported on this platform")
}
