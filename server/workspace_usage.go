package server

import (
	"context"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
)

type workspaceFileID struct {
	device uint64
	inode  uint64
}

type workspaceAllocation struct {
	bytes uint64
	id    *workspaceFileID
}

func (m *Manager) workspaceDiskUsage(ctx context.Context) (uint64, error) {
	return workspaceDiskUsage(ctx, m.workspaceRoot(),
		filepath.Join(m.dir, "task-workspaces"), filepath.Join(m.dir, "tasks"))
}

func workspaceDiskUsage(ctx context.Context, paths ...string) (uint64, error) {
	var total uint64
	linkedFiles := make(map[workspaceFileID]struct{})
	for _, path := range paths {
		if err := walkWorkspaceAllocations(ctx, path, func(allocated workspaceAllocation) error {
			if allocated.id != nil {
				if _, seen := linkedFiles[*allocated.id]; seen {
					return nil
				}
				linkedFiles[*allocated.id] = struct{}{}
			}
			if allocated.bytes > math.MaxUint64-total {
				return errors.New("workspace allocation exceeds supported size")
			}
			total += allocated.bytes
			return nil
		}); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func walkWorkspaceAllocations(ctx context.Context, path string, count func(workspaceAllocation) error) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fs.ErrInvalid
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer closeWorkspaceRoot(root)
	return fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, fs.ErrNotExist) && name != "." {
			return nil
		}
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && name != "." {
				return nil
			}
			return err
		}
		allocation, err := workspaceEntryAllocation(root, name, info)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && name != "." {
				return nil
			}
			return err
		}
		return count(allocation)
	})
}
