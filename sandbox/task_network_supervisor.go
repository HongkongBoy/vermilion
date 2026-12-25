package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"vermilion/runner"
)

const taskNetworkComponentFormat = `{{.Id}}|{{.State.Running}}|{{index .Config.Labels "io.artex.component"}}|{{index .Config.Labels "io.artex.supervisor"}}`

func (s *DockerSupervisor) initializeTaskNetworks(ctx context.Context) error {
	resolve := func(name, component string) (string, error) {
		output, err := s.command.Run(ctx, "docker", "container", "inspect", "--format", taskNetworkComponentFormat, name)
		if err != nil {
			return "", fmt.Errorf("inspect task network %s: %w", component, err)
		}
		fields := strings.Split(strings.TrimSpace(string(output)), "|")
		if len(fields) != 4 || !validDockerID(fields[0]) || fields[1] != "true" || fields[2] != component || fields[3] != s.cfg.Instance {
			return "", fmt.Errorf("task network %s identity does not match deployment", component)
		}
		return fields[0], nil
	}
	supervisorID, err := resolve(s.cfg.SupervisorContainer, "sandbox-supervisor")
	if err != nil {
		return err
	}
	egressID, err := resolve(s.cfg.EgressContainer, "sandbox-egress")
	if err != nil {
		return err
	}
	manager, err := newTaskNetworkManager(s.command, s.egress, s.cfg.Instance, s.cfg.TaskNetworkPool, supervisorID, egressID)
	if err != nil {
		return err
	}
	s.taskNetworks = manager
	return nil
}

func (s *DockerSupervisor) verifyTaskNetworkRunner(ctx context.Context, taskID int64, network taskNetwork, runnerID, endpoint string) error {
	if network.TaskID != taskID || !validDockerID(network.ID) || !validDockerID(runnerID) {
		return errors.New("task network or runner ID is not tracked")
	}
	if err := s.taskNetworks.attachTrustedMembers(ctx, network, runnerID); err != nil {
		return err
	}
	info, exists, err := s.taskNetworks.inspect(ctx, network)
	if err != nil {
		return err
	}
	if !exists || len(info.Containers) != 3 {
		return errors.New("task network has unexpected members")
	}
	if _, ok := info.Containers[s.taskNetworks.supervisorID]; !ok {
		return errors.New("Supervisor is not attached to task network")
	}
	if _, ok := info.Containers[s.taskNetworks.egressID]; !ok {
		return errors.New("egress is not attached to task network")
	}
	member, ok := info.Containers[runnerID]
	if !ok {
		return errors.New("Runner is not attached to task network")
	}
	ip, err := netip.ParsePrefix(member.IPv4Address)
	if err != nil || !ip.Addr().Is4() || !network.Subnet.Contains(ip.Addr()) {
		return errors.New("Runner task network address is invalid")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() != ip.Addr().String() {
		return errors.New("Runner endpoint does not match its task network address")
	}
	return nil
}

func (s *DockerSupervisor) reconcileTaskNetworks(ctx context.Context) error {
	clear(s.ownedNetworks)
	networks, err := s.taskNetworks.discover(ctx)
	if err != nil {
		return fmt.Errorf("list orphan task networks: %w", err)
	}
	byTask := make(map[int64]taskNetwork, len(networks))
	for _, network := range networks {
		byTask[network.TaskID] = network
	}
	output, err := s.command.Run(ctx, "docker", "ps", "--all", "--no-trunc", "--format", `{{.ID}}|{{.State}}|{{.Label "io.artex.task-id"}}`,
		"--filter", "label=io.artex.sandbox=worker-runner", "--filter", "label=io.artex.supervisor="+s.cfg.Instance)
	if err != nil {
		return fmt.Errorf("list orphan task runners: %w", err)
	}
	var orphans []string
	var paused []taskRunnerBinding
	preservedTaskIDs := make(map[int64]struct{})
	for _, entry := range strings.Fields(string(output)) {
		parts := strings.Split(entry, "|")
		if len(parts) != 3 || !validDockerID(parts[0]) || parts[1] == "" {
			return errors.New("orphan task runner metadata is invalid")
		}
		taskID, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil || taskID <= 0 {
			return errors.New("orphan task runner task ID is invalid")
		}
		name, err := s.sandboxName(taskID)
		if err != nil {
			return err
		}
		id, err := s.findTaskContainer(ctx, name, taskID)
		if err != nil {
			return err
		}
		if id != parts[0] {
			return errors.New("orphan task runner ID changed")
		}
		if parts[1] == "paused" {
			network, ok := byTask[taskID]
			if ok {
				state, stateErr := s.inspectTaskRunnerState(ctx, id)
				if stateErr == nil && state.Exists && state.Running && state.Paused {
					endpoint, endpointErr := s.inspectEndpointOnNetwork(ctx, id, network.Name)
					if endpointErr != nil {
						return endpointErr
					}
					if err := s.verifyTaskNetworkRunner(ctx, taskID, network, id, endpoint); err != nil {
						return fmt.Errorf("recover paused task %d sandbox: %w", taskID, err)
					}
					paused = append(paused, taskRunnerBinding{taskID: taskID, containerID: id, endpoint: endpoint, network: &network})
					preservedTaskIDs[taskID] = struct{}{}
					continue
				}
			}
		}
		orphans = append(orphans, id)
		if network, ok := byTask[taskID]; ok && parts[1] != "created" && parts[1] != "exited" && parts[1] != "dead" {
			info, exists, err := s.taskNetworks.inspect(ctx, network)
			if err != nil {
				return err
			}
			if exists {
				if _, attached := info.Containers[id]; attached {
					if _, err := s.command.Run(ctx, "docker", "network", "disconnect", "--force", info.ID, id); err != nil {
						return fmt.Errorf("disconnect orphan task runner: %w", err)
					}
				}
			}
		}
	}
	if err := s.egress.ClearSupervisor(ctx); err != nil {
		return fmt.Errorf("clear stale sandbox egress registrations: %w", err)
	}
	for _, id := range orphans {
		if err := s.removeLocked(ctx, id); err != nil {
			return fmt.Errorf("remove orphan task runner: %w", err)
		}
	}
	for _, network := range networks {
		if _, keep := preservedTaskIDs[network.TaskID]; keep {
			continue
		}
		if err := s.taskNetworks.remove(ctx, network); err != nil {
			return fmt.Errorf("remove orphan task network: %w", err)
		}
		delete(s.ownedNetworks, network.TaskID)
	}
	if err := s.clearSkillSnapshotsExcept(pausedTaskIDs(paused)); err != nil {
		return err
	}
	return s.adoptPausedTaskRunners(ctx, paused)
}

func (s *DockerSupervisor) discoverOrphanedTaskNetworks(ctx context.Context) error {
	networks, err := s.taskNetworks.discover(ctx)
	if err != nil {
		return fmt.Errorf("discover orphan task networks: %w", err)
	}
	var failures []error
	for _, network := range networks {
		s.mu.Lock()
		if s.closing || s.knownContainers[network.TaskID] != "" || s.endpoints[network.TaskID] != "" {
			s.mu.Unlock()
			continue
		}
		if expected := s.ownedNetworks[network.TaskID]; expected.ID != "" && expected.ID != network.ID {
			failures = append(failures, fmt.Errorf("task %d: network ID changed", network.TaskID))
			s.mu.Unlock()
			continue
		}
		s.ownedNetworks[network.TaskID] = network
		if s.pendingCleanup[network.TaskID] == "" {
			s.pendingCleanup[network.TaskID] = runner.TaskDestructionCauseClosed
		}
		s.mu.Unlock()
	}
	return errors.Join(failures...)
}
