package sandbox

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"vermilion/runner"
)

type deploymentMetricsTestCommand func(context.Context, string, ...string) ([]byte, error)

func (f deploymentMetricsTestCommand) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f(ctx, name, args...)
}

func TestDeploymentMemoryDeadlinePreservesRunnerSampling(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	parentDeadline, _ := ctx.Deadline()
	command := deploymentMetricsTestCommand(func(ctx context.Context, _ string, args ...string) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("Docker command did not have a deadline")
		}
		switch args[0] {
		case "inspect":
			if !deadline.Before(parentDeadline) {
				t.Fatal("deployment memory consumed the lifecycle deadline")
			}
			return nil, context.DeadlineExceeded
		case "stats":
			if !deadline.Equal(parentDeadline) {
				t.Fatal("Runner sampling did not retain its deadline")
			}
			return []byte("2%|10MiB / 1GiB"), nil
		default:
			t.Fatalf("unexpected Docker command: %q", args)
			return nil, nil
		}
	})
	s := &DockerSupervisor{cfg: Config{SupervisorContainer: "local-supervisor"}, command: command,
		metrics: map[int64]*sandboxTaskMetric{42: {containerID: "existing-runner", metric: runner.SandboxTaskMetric{TaskID: 42, CreatedAt: time.Now()}}}}
	result, err := s.SandboxMetrics(ctx)
	if err != nil || result.DeploymentMemoryBytes != nil || len(result.Tasks) != 1 || result.Tasks[0].MemoryBytesPeak != 10<<20 {
		t.Fatalf("Runner metrics after aggregate timeout: %+v, %v", result, err)
	}
}

func TestDeploymentMemoryOnlyIncludesARTEXServicesAndInstanceRunners(t *testing.T) {
	app := strings.Repeat("a", 64)
	postgres := strings.Repeat("b", 64)
	egress := strings.Repeat("c", 64)
	supervisor := strings.Repeat("d", 64)
	taskRunner := strings.Repeat("e", 64)
	unrelated := strings.Repeat("f", 64)

	for _, incomplete := range []bool{false, true} {
		name := "complete sample"
		if incomplete {
			name = "incomplete sample"
		}
		t.Run(name, func(t *testing.T) {
			fake := &fakeCommandRunner{run: func(command string, args ...string) ([]byte, error) {
				if command != "docker" || len(args) < 2 {
					t.Fatalf("unexpected command %q %q", command, args)
				}
				switch args[0] {
				case "inspect":
					if args[len(args)-1] != "local-supervisor" {
						t.Fatalf("inspect must be scoped to the Supervisor: %q", args)
					}
					return []byte(supervisor + "|test-project|sandbox-supervisor"), nil
				case "ps":
					if slices.Contains(args, "label=com.docker.compose.project=test-project") {
						return []byte(strings.Join([]string{app + "|artex", postgres + "|postgres", egress + "|sandbox-egress",
							supervisor + "|sandbox-supervisor", unrelated + "|unrelated"}, "\n")), nil
					}
					if slices.Contains(args, "label=io.artex.supervisor=test-instance") && slices.Contains(args, "label=io.artex.sandbox=worker-runner") {
						return []byte(taskRunner), nil
					}
					t.Fatalf("unscoped Docker discovery: %q", args)
				case "stats":
					if len(args) < 5 || !reflect.DeepEqual(args[5:], []string{app, postgres, egress, supervisor, taskRunner}) {
						t.Fatalf("stats may sample only selected IDs: %q", args)
					}
					rows := []string{app + "|1%|10MiB / 1GiB", egress + "|1%|10MiB / 1GiB", supervisor + "|1%|10MiB / 1GiB",
						taskRunner + "|3%|10MiB / 1GiB", unrelated + "|1%|1GiB / 1GiB"}
					if !incomplete {
						rows = append(rows, postgres+"|1%|10MiB / 1GiB")
					}
					return []byte(strings.Join(rows, "\n")), nil
				}
				t.Fatalf("unexpected Docker invocation: %q", args)
				return nil, nil
			}}
			s := &DockerSupervisor{cfg: Config{Instance: "test-instance", SupervisorContainer: "local-supervisor"}, command: fake,
				metrics: map[int64]*sandboxTaskMetric{42: {containerID: taskRunner, metric: runner.SandboxTaskMetric{TaskID: 42, CreatedAt: time.Now()}}}}
			result, err := s.SandboxMetrics(t.Context())
			if err != nil || len(result.Tasks) != 1 || result.Tasks[0].MemoryBytesPeak != 10<<20 || result.ActiveRunners != 1 {
				t.Fatalf("deployment stats broke Runner metrics: %+v, %v", result, err)
			}
			if incomplete {
				if result.DeploymentMemoryBytes != nil {
					t.Fatalf("an incomplete sample must not publish a partial total: %d", *result.DeploymentMemoryBytes)
				}
			} else if result.DeploymentMemoryBytes == nil || *result.DeploymentMemoryBytes != 50<<20 {
				t.Fatalf("expected 50 MiB of ARTEX memory, got %+v", result)
			}
		})
	}
}
