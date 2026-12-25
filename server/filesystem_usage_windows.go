package server

import "golang.org/x/sys/windows"

func filesystemUsage(path string) (resourceBytes, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return resourceBytes{}, err
	}
	var available, total uint64
	if err := windows.GetDiskFreeSpaceEx(name, &available, &total, nil); err != nil {
		return resourceBytes{}, err
	}
	return resourceBytes{Used: total - min(total, available), Total: total}, nil
}
