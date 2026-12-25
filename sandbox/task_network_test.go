package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

type taskNetworkDockerFixture struct {
	info       *dockerNetworkInfo
	calls      [][]string
	fail       string
	failOutput string
	failMember string
	uncertain  bool
	supervisor string
	egress     string
}

type overlappingTaskScopeEgress struct{ fakeEgressAdmin }

func (overlappingTaskScopeEgress) AuthorizeNetworkPool(context.Context, int64, string) error {
	return errors.New("task network pool overlaps task target scope")
}

func (f *taskNetworkDockerFixture) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	operation := args[0] + " " + args[1]
	if operation == f.fail {
		return []byte(f.failOutput), errors.New("fixture Docker failure")
	}
	switch operation {
	case "network inspect":
		if f.info == nil || f.info.Name != args[len(args)-1] {
			return []byte("Error response from daemon: network " + args[len(args)-1] + " not found"), errors.New("not found")
		}
		return json.Marshal(f.info)
	case "network ls":
		if f.info == nil {
			return nil, nil
		}
		return []byte(f.info.ID + "|" + f.info.Labels["io.artex.task-id"] + "\n"), nil
	case "network create":
		labels := make(map[string]string)
		var subnet string
		for i, arg := range args {
			if arg == "--label" {
				key, value, _ := strings.Cut(args[i+1], "=")
				labels[key] = value
			}
			if arg == "--subnet" {
				subnet = args[i+1]
			}
		}
		f.info = &dockerNetworkInfo{ID: strings.Repeat("a", 64), Name: args[len(args)-1], Driver: "bridge", Internal: true,
			Labels: labels, Options: map[string]string{"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
			Containers: make(map[string]struct {
				IPv4Address string `json:"IPv4Address"`
			})}
		f.info.IPAM.Config = append(f.info.IPAM.Config, struct {
			Subnet string `json:"Subnet"`
		}{Subnet: subnet})
		if f.uncertain {
			return nil, context.DeadlineExceeded
		}
		return []byte(f.info.ID), nil
	case "network connect":
		if f.info == nil || args[2] != f.info.ID {
			return nil, errors.New("network ID mismatch")
		}
		if args[3] == f.failMember {
			return nil, errors.New("fixture member connection failed")
		}
		prefix, err := netip.ParsePrefix(f.info.IPAM.Config[0].Subnet)
		if err != nil {
			return nil, err
		}
		ip := prefix.Addr().Next().Next()
		if args[3] == f.supervisor {
			ip = ip.Next()
		}
		f.info.Containers[args[3]] = struct {
			IPv4Address string `json:"IPv4Address"`
		}{IPv4Address: ip.String() + "/29"}
		return nil, nil
	case "network disconnect":
		if f.info == nil || args[2] != f.info.ID {
			return nil, errors.New("network ID mismatch")
		}
		delete(f.info.Containers, args[3])
		return nil, nil
	case "network rm":
		if f.info == nil || args[2] != f.info.ID || len(f.info.Containers) != 0 {
			return nil, errors.New("network is not empty")
		}
		f.info = nil
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected Docker operation %s", operation)
	}
}

func newTaskNetworkFixture(t *testing.T) (*taskNetworkManager, *taskNetworkDockerFixture) {
	t.Helper()
	f := &taskNetworkDockerFixture{supervisor: strings.Repeat("b", 64), egress: strings.Repeat("c", 64)}
	m, err := newTaskNetworkManager(f, fakeEgressAdmin{}, "fixture", "10.128.0.0/16", f.supervisor, f.egress)
	if err != nil {
		t.Fatal(err)
	}
	return m, f
}

func TestTaskNetworkLifecycle(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	ctx := context.Background()
	network, err := m.create(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := m.connect(ctx, network)
	if err != nil || !network.Subnet.Contains(ip) {
		t.Fatalf("connect: ip=%s err=%v", ip, err)
	}
	if err := m.remove(ctx, network); err != nil {
		t.Fatal(err)
	}
	if f.info != nil {
		t.Fatal("owned network remains")
	}
}

func TestTaskNetworkRefusesUnknownMemberOrChangedOwnership(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	ctx := context.Background()
	network, err := m.create(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.connect(ctx, network); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("d", 64)
	f.info.Containers[other] = struct {
		IPv4Address string `json:"IPv4Address"`
	}{IPv4Address: "10.128.0.4/29"}
	before := len(f.calls)
	if err := m.remove(ctx, network); err == nil {
		t.Fatal("network with unknown member was removed")
	}
	if len(f.calls) != before+1 {
		t.Fatal("cleanup changed a network with an unknown member")
	}
	delete(f.info.Containers, other)
	f.info.Labels["io.artex.supervisor"] = "other"
	if err := m.remove(ctx, network); err == nil {
		t.Fatal("network owned by another instance was removed")
	}
}

func TestTaskNetworkPartialConnectionCanBeCleaned(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	ctx := context.Background()
	network, err := m.create(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.failMember = f.egress
	if _, err := m.connect(ctx, network); err == nil {
		t.Fatal("failed connection was ignored")
	}
	if _, ok := f.info.Containers[f.supervisor]; !ok {
		t.Fatal("fixture did not reach partial connection state")
	}
	f.failMember = ""
	if err := m.remove(ctx, network); err != nil || f.info != nil {
		t.Fatalf("clean up partial network: %v", err)
	}
}

func TestTaskNetworkReconcilesUncertainCreate(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	f.uncertain = true
	network, err := m.create(context.Background(), 1)
	if !errors.Is(err, context.DeadlineExceeded) || network.Name == "" || network.ID != "" {
		t.Fatalf("uncertain create returned network=%+v err=%v", network, err)
	}
	discovered, err := m.discover(context.Background())
	if err != nil || len(discovered) != 1 || discovered[0].ID != f.info.ID {
		t.Fatalf("discover uncertain network: %v, %v", discovered, err)
	}
	if err := m.remove(context.Background(), network); err != nil || f.info != nil {
		t.Fatalf("reconcile uncertain create: %v", err)
	}
}

func TestTaskNetworkRemovalRejectsReplacedID(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	network, err := m.create(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	f.info.ID = strings.Repeat("e", 64)
	if err := m.remove(context.Background(), network); err == nil {
		t.Fatal("network with a replaced ID was removed")
	}
}

func TestTaskNetworkRequiresProtectedAddressPool(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	m.egress = &recordingEgressAdmin{err: errors.New("pool is not protected")}
	if _, err := m.create(context.Background(), 1); err == nil {
		t.Fatal("unprotected pool was accepted")
	}
	if len(f.calls) != 0 {
		t.Fatalf("Docker was called before pool verification: %#v", f.calls)
	}
}

func TestTaskNetworkReportsDockerSubnetOverlap(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	f.fail = "network create"
	f.failOutput = "Error response from daemon: Pool overlaps with other one on this address space"
	network, err := m.create(context.Background(), 1)
	if err == nil || !strings.Contains(err.Error(), "overlaps an existing Docker network") || network.Name == "" {
		t.Fatalf("overlap error does not explain the conflict: %v", err)
	}
}

func TestTaskNetworkRejectsTargetScopeOverlapBeforeDocker(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	m.egress = overlappingTaskScopeEgress{}
	if _, err := m.create(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("overlap was not rejected: %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatal("Docker was invoked for an overlapping task scope")
	}
}

func TestTaskNetworkPoolValidationAndCollision(t *testing.T) {
	m, f := newTaskNetworkFixture(t)
	for _, pool := range []string{"192.0.2.0/24", "10.0.0.1/16", "10.0.0.0/30", "2001:db8::/32"} {
		if _, err := newTaskNetworkManager(f, fakeEgressAdmin{}, "fixture", pool, f.supervisor, f.egress); err == nil {
			t.Fatalf("invalid pool %q accepted", pool)
		}
	}
	first, err := m.network(1)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := m.network(2)
	collision, _ := m.network(8193)
	if first.Subnet == second.Subnet || first.Subnet != collision.Subnet || first.Name == collision.Name {
		t.Fatalf("unexpected subnet selection: %v, %v, %v", first, second, collision)
	}
}
