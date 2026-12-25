//go:build !linux && !darwin && !freebsd && !windows

package server

import "errors"

func filesystemUsage(string) (resourceBytes, error) {
	return resourceBytes{}, errors.ErrUnsupported
}
