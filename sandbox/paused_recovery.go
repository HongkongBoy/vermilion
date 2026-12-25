package sandbox

import (
	"context"
	"errors"
	"fmt"
	"time"
)

func (s *DockerSupervisor) verifyPausedRunners(ctx context.Context, runners []taskRunnerBinding) error {
	return s.verifyRunnerBindings(ctx, runners, true)
}

func (s *DockerSupervisor) rollbackPausedRegistrations(ctx context.Context, attempted []taskRunnerBinding, cause error) error {
	// 启动超时后仍需撤销本轮登记，不能据旧容器信息去断网或删除。
	cleanup := context.WithoutCancel(ctx)
	deadline := time.Now().Add(taskRunnerControlTimeout)
	failures := []error{cause}
	for i, task := range attempted {
		// 慢请求不能耗尽整批预算，提前完成的请求把剩余时间留给后续任务。
		share := time.Until(deadline) / time.Duration(len(attempted)-i)
		revoke, cancel := context.WithTimeout(cleanup, share)
		err := s.egress.UnregisterAndClose(revoke, task.taskID)
		cancel()
		if err != nil {
			failures = append(failures, fmt.Errorf("revoke task %d registration after failed recovery: %w", task.taskID, err))
		}
	}
	return errors.Join(failures...)
}
