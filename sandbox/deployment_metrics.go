package sandbox

import (
	"context"
	"math"
	"sort"
	"strings"
	"time"
)

const deploymentMetricsTimeout = 3 * time.Second

type dockerResourceSample struct {
	cpu    float64
	memory uint64
}

// deploymentResources reuses the Supervisor's Docker access and returns an
// aggregate only when every selected running container has a fresh sample.
func (s *DockerSupervisor) deploymentResources(ctx context.Context) (map[string]dockerResourceSample, *uint64) {
	if !dockerName.MatchString(s.cfg.SupervisorContainer) {
		return nil, nil
	}
	// Leave time in the caller's budget for task lifecycle metrics if discovery stalls.
	ctx, cancel := context.WithTimeout(ctx, deploymentMetricsTimeout)
	defer cancel()
	self, err := s.command.Run(ctx, "docker", "inspect", "--format",
		`{{.Id}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}`, s.cfg.SupervisorContainer)
	if err != nil {
		return nil, nil
	}
	identity := strings.Split(strings.TrimSpace(string(self)), "|")
	if len(identity) != 3 || !validDockerID(identity[0]) || !dockerName.MatchString(identity[1]) || identity[2] != "sandbox-supervisor" {
		return nil, nil
	}

	services, err := s.command.Run(ctx, "docker", "ps", "--no-trunc", "--format", `{{.ID}}|{{.Label "com.docker.compose.service"}}`,
		"--filter", "label=com.docker.compose.project="+identity[1])
	if err != nil {
		return nil, nil
	}
	containers := make(map[string]bool)
	hasApp := false
	for _, line := range strings.Split(strings.TrimSpace(string(services)), "\n") {
		id, service, _ := strings.Cut(line, "|")
		switch service {
		case "artex", "postgres", "sandbox-egress", "sandbox-supervisor":
			if !validDockerID(id) {
				return nil, nil
			}
			containers[id] = true
			hasApp = hasApp || service == "artex"
		}
	}
	if !hasApp || !containers[identity[0]] {
		return nil, nil
	}

	runners, err := s.command.Run(ctx, "docker", "ps", "--no-trunc", "--format", "{{.ID}}",
		"--filter", "label=io.artex.sandbox=worker-runner", "--filter", "label=io.artex.supervisor="+s.cfg.Instance)
	if err != nil {
		return nil, nil
	}
	for _, id := range strings.Fields(string(runners)) {
		if !validDockerID(id) {
			return nil, nil
		}
		containers[id] = true
	}
	ids := make([]string, 0, len(containers))
	for id := range containers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	args := []string{"stats", "--no-stream", "--no-trunc", "--format", "{{.ID}}|{{.CPUPerc}}|{{.MemUsage}}"}
	output, err := s.command.Run(ctx, "docker", append(args, ids...)...)
	if err != nil {
		return nil, nil
	}
	samples := make(map[string]dockerResourceSample, len(ids))
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		id, values, ok := strings.Cut(line, "|")
		if !ok || !containers[id] {
			continue
		}
		if cpu, memory, ok := parseDockerStats(values); ok {
			samples[id] = dockerResourceSample{cpu: cpu, memory: memory}
		}
	}
	if len(samples) != len(containers) {
		return samples, nil
	}
	var total uint64
	for _, sample := range samples {
		if sample.memory > math.MaxUint64-total {
			return samples, nil
		}
		total += sample.memory
	}
	return samples, &total
}
