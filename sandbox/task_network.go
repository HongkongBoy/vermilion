package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const taskNetworkInspectFormat = `{{json .}}`

type taskNetwork struct {
	TaskID int64
	Name   string
	ID     string
	Subnet netip.Prefix
}

type taskNetworkManager struct {
	command      commandRunner
	egress       egressAdmin
	instance     string
	pool         netip.Prefix
	supervisorID string
	egressID     string
}

type dockerNetworkInfo struct {
	ID         string            `json:"Id"`
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Internal   bool              `json:"Internal"`
	EnableIPv6 bool              `json:"EnableIPv6"`
	Labels     map[string]string `json:"Labels"`
	Options    map[string]string `json:"Options"`
	IPAM       struct {
		Config []struct {
			Subnet string `json:"Subnet"`
		} `json:"Config"`
	} `json:"IPAM"`
	Containers map[string]struct {
		IPv4Address string `json:"IPv4Address"`
	} `json:"Containers"`
}

func newTaskNetworkManager(command commandRunner, egress egressAdmin, instance, pool, supervisorID, egressID string) (*taskNetworkManager, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(pool))
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 12 || prefix.Bits() > 29 || prefix != prefix.Masked() {
		return nil, errors.New("task network pool must be a canonical IPv4 CIDR between /12 and /29")
	}
	privateRanges := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	private := false
	for _, privateRange := range privateRanges {
		if privateRange.Bits() <= prefix.Bits() && privateRange.Contains(prefix.Addr()) {
			private = true
			break
		}
	}
	if !private {
		return nil, errors.New("task network pool must be entirely within private IPv4 space")
	}
	if command == nil || egress == nil || !dockerName.MatchString(instance) || !validDockerID(supervisorID) || !validDockerID(egressID) || supervisorID == egressID {
		return nil, errors.New("task network manager identity is invalid")
	}
	return &taskNetworkManager{command: command, egress: egress, instance: instance, pool: prefix, supervisorID: supervisorID, egressID: egressID}, nil
}

func validDockerID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for _, char := range id {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func proxyURLWithHost(raw string, ip netip.Addr) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || !ip.Is4() {
		return "", errors.New("task network proxy URL is invalid")
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", errors.New("task network proxy port is required")
		}
	}
	u.Host = net.JoinHostPort(ip.String(), port)
	return u.String(), nil
}

func (m *taskNetworkManager) network(taskID int64) (taskNetwork, error) {
	if taskID <= 0 {
		return taskNetwork{}, errors.New("task network requires a positive task ID")
	}
	address := m.pool.Addr().As4()
	base := binary.BigEndian.Uint32(address[:])
	count := uint64(1) << uint(29-m.pool.Bits())
	offset := uint32((uint64(taskID-1) % count) * 8)
	binary.BigEndian.PutUint32(address[:], base+offset)
	return taskNetwork{
		TaskID: taskID,
		Name:   fmt.Sprintf("artex-tasknet-%s-%d", m.instance, taskID),
		Subnet: netip.PrefixFrom(netip.AddrFrom4(address), 29),
	}, nil
}

func (m *taskNetworkManager) inspect(ctx context.Context, network taskNetwork) (dockerNetworkInfo, bool, error) {
	var info dockerNetworkInfo
	expected, err := m.network(network.TaskID)
	if err != nil || network.Name != expected.Name || network.Subnet != expected.Subnet || (network.ID != "" && !validDockerID(network.ID)) {
		return info, false, errors.New("task network identity is invalid")
	}
	output, err := m.command.Run(ctx, "docker", "network", "inspect", "--format", taskNetworkInspectFormat, network.Name)
	if err != nil {
		message := strings.ToLower(string(output))
		if strings.Contains(message, "no such network") || strings.Contains(message, "network "+strings.ToLower(network.Name)+" not found") {
			return info, false, nil
		}
		return info, false, fmt.Errorf("inspect task network: %w", err)
	}
	if err := json.Unmarshal(output, &info); err != nil {
		return info, false, fmt.Errorf("decode task network: %w", err)
	}
	if !validDockerID(info.ID) || info.Name != network.Name || info.Driver != "bridge" || !info.Internal || info.EnableIPv6 ||
		info.Options["com.docker.network.bridge.gateway_mode_ipv4"] != "isolated" ||
		info.Labels["io.artex.sandbox"] != "task-network" || info.Labels["io.artex.supervisor"] != m.instance ||
		info.Labels["io.artex.task-id"] != strconv.FormatInt(network.TaskID, 10) ||
		len(info.IPAM.Config) != 1 || info.IPAM.Config[0].Subnet != network.Subnet.String() ||
		(network.ID != "" && info.ID != network.ID) {
		return info, false, errors.New("task network ownership or isolation does not match")
	}
	return info, true, nil
}

// create returns the expected name even on an uncertain Docker response, so
// callers can reconcile a network that appears after the request times out.
func (m *taskNetworkManager) create(ctx context.Context, taskID int64) (taskNetwork, error) {
	network, err := m.network(taskID)
	if err != nil {
		return network, err
	}
	if err := m.egress.VerifyNetwork(ctx, m.pool.String()); err != nil {
		return taskNetwork{}, fmt.Errorf("task network pool is not protected by the egress gateway: %w", err)
	}
	if err := m.egress.AuthorizeNetworkPool(ctx, taskID, m.pool.String()); err != nil {
		return taskNetwork{}, fmt.Errorf("check task network pool against task scope: %w", err)
	}
	_, exists, err := m.inspect(ctx, network)
	if err != nil {
		return taskNetwork{}, err
	}
	if exists {
		return taskNetwork{}, errors.New("task network already exists and requires reconciliation")
	}
	output, err := m.command.Run(ctx, "docker", "network", "create", "--driver", "bridge", "--internal", "--ipv6=false",
		"--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
		"--subnet", network.Subnet.String(),
		"--label", "io.artex.sandbox=task-network",
		"--label", "io.artex.supervisor="+m.instance,
		"--label", "io.artex.task-id="+strconv.FormatInt(taskID, 10), network.Name)
	if err != nil {
		if strings.Contains(strings.ToLower(string(output)), "pool overlaps") {
			return network, fmt.Errorf("task network subnet overlaps an existing Docker network; use a larger or non-overlapping task network pool: %w", err)
		}
		return network, fmt.Errorf("create task network: %w", err)
	}
	network.ID = strings.TrimSpace(string(output))
	if !validDockerID(network.ID) {
		network.ID = ""
		return network, errors.New("Docker returned an invalid task network ID")
	}
	if _, exists, err := m.inspect(ctx, network); err != nil || !exists {
		if err == nil {
			err = errors.New("created task network is missing")
		}
		return network, err
	}
	return network, nil
}

func (m *taskNetworkManager) connect(ctx context.Context, network taskNetwork) (netip.Addr, error) {
	if !validDockerID(network.ID) {
		return netip.Addr{}, errors.New("task network ID is required before connecting members")
	}
	info, exists, err := m.inspect(ctx, network)
	if err != nil || !exists {
		if err == nil {
			err = errors.New("task network is missing")
		}
		return netip.Addr{}, err
	}
	if len(info.Containers) != 0 {
		return netip.Addr{}, errors.New("task network unexpectedly has members")
	}
	for _, id := range []string{m.supervisorID, m.egressID} {
		if _, err := m.command.Run(ctx, "docker", "network", "connect", network.ID, id); err != nil {
			return netip.Addr{}, fmt.Errorf("connect task network member: %w", err)
		}
	}
	info, exists, err = m.inspect(ctx, network)
	if err != nil || !exists {
		if err == nil {
			err = errors.New("task network disappeared")
		}
		return netip.Addr{}, err
	}
	if len(info.Containers) != 2 {
		return netip.Addr{}, errors.New("task network has unexpected members")
	}
	if _, ok := info.Containers[m.supervisorID]; !ok {
		return netip.Addr{}, errors.New("Supervisor is not attached to task network")
	}
	egress, ok := info.Containers[m.egressID]
	if !ok {
		return netip.Addr{}, errors.New("egress is not attached to task network")
	}
	ip, err := netip.ParsePrefix(egress.IPv4Address)
	if err != nil || !ip.Addr().Is4() || !network.Subnet.Contains(ip.Addr()) {
		return netip.Addr{}, errors.New("task network egress address is invalid")
	}
	return ip.Addr(), nil
}

func (m *taskNetworkManager) attachTrustedMembers(ctx context.Context, network taskNetwork, runnerID string) error {
	if !validDockerID(runnerID) {
		return errors.New("task Runner identity is invalid")
	}
	info, exists, err := m.inspect(ctx, network)
	if err != nil || !exists {
		if err == nil {
			err = errors.New("task network is missing")
		}
		return err
	}
	for id := range info.Containers {
		if id != runnerID && id != m.supervisorID && id != m.egressID {
			return errors.New("task network has an unexpected member")
		}
	}
	if _, ok := info.Containers[runnerID]; !ok {
		return errors.New("Runner is not attached to task network")
	}
	for _, id := range []string{m.supervisorID, m.egressID} {
		if _, attached := info.Containers[id]; attached {
			continue
		}
		if _, err := m.command.Run(ctx, "docker", "network", "connect", info.ID, id); err != nil {
			return fmt.Errorf("reattach trusted task network member: %w", err)
		}
	}
	info, exists, err = m.inspect(ctx, network)
	if err != nil || !exists {
		if err == nil {
			err = errors.New("task network disappeared during recovery")
		}
		return err
	}
	if len(info.Containers) != 3 {
		return errors.New("task network has unexpected members")
	}
	for _, id := range []string{runnerID, m.supervisorID, m.egressID} {
		member, ok := info.Containers[id]
		if !ok {
			return errors.New("trusted task network member is missing")
		}
		ip, err := netip.ParsePrefix(member.IPv4Address)
		if err != nil || !ip.Addr().Is4() || !network.Subnet.Contains(ip.Addr()) {
			return errors.New("trusted task network address is invalid")
		}
	}
	return nil
}

// discover rechecks the name, ID and labels after listing so a replacement
// cannot be mistaken for the resource observed by the listing operation.
func (m *taskNetworkManager) discover(ctx context.Context) ([]taskNetwork, error) {
	output, err := m.command.Run(ctx, "docker", "network", "ls", "--no-trunc", "--format", `{{.ID}}|{{.Label "io.artex.task-id"}}`,
		"--filter", "label=io.artex.sandbox=task-network", "--filter", "label=io.artex.supervisor="+m.instance)
	if err != nil {
		return nil, fmt.Errorf("list task networks: %w", err)
	}
	var networks []taskNetwork
	seen := make(map[int64]struct{})
	for _, entry := range strings.Fields(string(output)) {
		id, rawTaskID, ok := strings.Cut(entry, "|")
		taskID, parseErr := strconv.ParseInt(rawTaskID, 10, 64)
		if !ok || !validDockerID(id) || parseErr != nil || taskID <= 0 {
			return nil, errors.New("task network listing has invalid metadata")
		}
		if _, duplicate := seen[taskID]; duplicate {
			return nil, errors.New("task network listing has duplicate task IDs")
		}
		seen[taskID] = struct{}{}
		network, err := m.network(taskID)
		if err != nil {
			return nil, err
		}
		network.ID = id
		_, exists, err := m.inspect(ctx, network)
		if err != nil {
			return nil, err
		}
		if exists {
			networks = append(networks, network)
		}
	}
	return networks, nil
}

// remove requires the Runner to be gone before detaching the two trusted
// members. Unknown members prevent cleanup rather than disconnecting them.
func (m *taskNetworkManager) remove(ctx context.Context, network taskNetwork) error {
	info, exists, err := m.inspect(ctx, network)
	if err != nil || !exists {
		return err
	}
	for id := range info.Containers {
		if id != m.supervisorID && id != m.egressID {
			return errors.New("task network has an unexpected member")
		}
	}
	for _, id := range []string{m.supervisorID, m.egressID} {
		if _, ok := info.Containers[id]; !ok {
			continue
		}
		if _, err := m.command.Run(ctx, "docker", "network", "disconnect", info.ID, id); err != nil {
			return fmt.Errorf("disconnect task network member: %w", err)
		}
	}
	if _, err := m.command.Run(ctx, "docker", "network", "rm", info.ID); err != nil {
		return fmt.Errorf("remove task network: %w", err)
	}
	return nil
}
