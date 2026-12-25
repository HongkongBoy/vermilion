package agent

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wpsec/ARTEX-local/runner"
)

const (
	tcpPortScanMaxProbeRate = 10
	tcpPortScanFlushRows    = 50
	tcpPortScanTimeoutMS    = 1000
	tcpPortScanOpenListMax  = 256
)

type targetTCPPortRangeScanResult struct {
	Target            string `json:"target,omitempty"`
	StartPort         int    `json:"start_port"`
	EndPort           int    `json:"end_port"`
	Attempted         int    `json:"attempted"`
	Open              int    `json:"open"`
	Closed            int    `json:"closed"`
	Filtered          int    `json:"filtered"`
	Timeout           int    `json:"timeout"`
	Unknown           int    `json:"unknown"`
	PolicySkipped     int    `json:"policy_skipped"`
	Interrupted       int    `json:"interrupted"`
	OpenPorts         []int  `json:"open_ports,omitempty"`
	OmittedOpenPorts  int    `json:"omitted_open_ports,omitempty"`
	EvidencePath      string `json:"evidence_path"`
	ArtifactName      string `json:"artifact_name,omitempty"`
	ArtifactLink      string `json:"artifact_link,omitempty"`
	ArtifactSHA256    string `json:"artifact_sha256,omitempty"`
	ArtifactSaveError string `json:"artifact_save_error,omitempty"`
}

func (r *RemoteWorkerCommandRunner) ScanTCPPortRange(ctx context.Context, run WorkerCommandRun, host string, startPort, endPort int, entries []targetTCPPortScanEntry) (targetTCPPortRangeScanResult, error) {
	if r == nil || r.client == nil || run.TaskID <= 0 || run.IntentID <= 0 {
		return targetTCPPortRangeScanResult{}, fmt.Errorf("dedicated Runner and task intent are required")
	}
	if err := validateTargetTCPScanRange(startPort, endPort); err != nil {
		return targetTCPPortRangeScanResult{}, err
	}
	if net.ParseIP(strings.TrimSpace(host)) == nil || len(entries) != endPort-startPort+1 {
		return targetTCPPortRangeScanResult{}, fmt.Errorf("authorized IP or port range is invalid")
	}
	for index, entry := range entries {
		if entry.Port != startPort+index {
			return targetTCPPortRangeScanResult{}, fmt.Errorf("port range entries are incomplete or unordered")
		}
	}
	if !r.tcpScanMu.TryLock() {
		return targetTCPPortRangeScanResult{}, fmt.Errorf("another TCP range scan is already active")
	}
	defer r.tcpScanMu.Unlock()

	client, _, err := r.clientForRun(run.TaskID)
	if err != nil {
		return targetTCPPortRangeScanResult{}, err
	}
	path := fmt.Sprintf("evidence/tcp-ports-%05d-%05d-%s.csv", startPort, endPort, time.Now().UTC().Format("20060102T150405.000000000Z"))
	result := targetTCPPortRangeScanResult{
		Target: host, StartPort: startPort, EndPort: endPort, EvidencePath: path, OpenPorts: make([]int, 0),
	}
	var pending strings.Builder
	writer := csv.NewWriter(&pending)
	if err := writer.Write([]string{"port", "status", "started_at_utc", "duration_ms", "runner_connect_status"}); err != nil {
		return result, err
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return result, err
	}
	written := int64(0)
	flush := func(writeCtx context.Context) error {
		if pending.Len() == 0 {
			return nil
		}
		chunk := pending.String()
		var response runner.FileResponse
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			response, err = client.AppendScratchFile(writeCtx, run.TaskID, run.IntentID, path, written, chunk)
			if err == nil {
				break
			}
			if writeCtx.Err() != nil || attempt == 2 {
				return err
			}
			timer := time.NewTimer(time.Duration(attempt+1) * 100 * time.Millisecond)
			select {
			case <-timer.C:
			case <-writeCtx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return writeCtx.Err()
			}
		}
		if response.IsError {
			return fmt.Errorf("Runner rejected scan evidence append")
		}
		written += int64(len(chunk))
		pending.Reset()
		return nil
	}
	flushEvidence := func() error {
		if ctx.Err() == nil {
			err := flush(ctx)
			if err == nil || ctx.Err() == nil {
				return err
			}
		}
		fallbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return flush(fallbackCtx)
	}
	if err := flush(ctx); err != nil {
		return result, err
	}

	rowsSinceFlush := 0
	appendObservation := func(entry targetTCPPortScanEntry, status, connectStatus string, startedAt time.Time, duration time.Duration) error {
		start := ""
		if !startedAt.IsZero() {
			start = startedAt.UTC().Format(time.RFC3339Nano)
		}
		csvWriter := csv.NewWriter(&pending)
		if err := csvWriter.Write([]string{strconv.Itoa(entry.Port), status, start, strconv.FormatInt(duration.Milliseconds(), 10), connectStatus}); err != nil {
			return err
		}
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			return err
		}
		rowsSinceFlush++
		if rowsSinceFlush >= tcpPortScanFlushRows {
			rowsSinceFlush = 0
			return flushEvidence()
		}
		return nil
	}

	nextProbeAt := time.Time{}
	interruptedAt := len(entries)
	for index, entry := range entries {
		if ctx.Err() != nil {
			interruptedAt = index
			break
		}
		if !entry.Allowed {
			result.PolicySkipped++
			if err := appendObservation(entry, "policy_skipped", "", time.Time{}, 0); err != nil {
				return result, err
			}
			continue
		}
		if !nextProbeAt.IsZero() {
			if wait := time.Until(nextProbeAt); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-timer.C:
				case <-ctx.Done():
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					interruptedAt = index
					goto scanDone
				}
			}
		}
		startedAt := time.Now()
		nextProbeAt = startedAt.Add(time.Second / tcpPortScanMaxProbeRate)
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		response, probeErr := r.ExecuteTCPProbe(probeCtx, run, runner.ProbeRequest{
			Host: host, Port: entry.Port, Kind: "connect", TimeoutMS: tcpPortScanTimeoutMS,
		})
		cancel()
		elapsed := time.Since(startedAt)
		status, connectStatus := classifyTCPPortProbe(response, probeErr, ctx.Err())
		result.Attempted++
		switch status {
		case "open":
			result.Open++
			if len(result.OpenPorts) < tcpPortScanOpenListMax {
				result.OpenPorts = append(result.OpenPorts, entry.Port)
			} else {
				result.OmittedOpenPorts++
			}
		case "closed":
			result.Closed++
		case "filtered":
			result.Filtered++
			if connectStatus == "timeout" {
				result.Timeout++
			}
		case "timeout":
			result.Timeout++
		case "unknown":
			result.Unknown++
		case "interrupted":
			result.Interrupted++
		}
		if err := appendObservation(entry, status, connectStatus, startedAt, elapsed); err != nil {
			return result, err
		}
	}

scanDone:
	if interruptedAt < len(entries) {
		for _, entry := range entries[interruptedAt:] {
			if !entry.Allowed {
				result.PolicySkipped++
				if err := appendObservation(entry, "policy_skipped", "", time.Time{}, 0); err != nil {
					return result, err
				}
				continue
			}
			result.Interrupted++
			if err := appendObservation(entry, "not_run_interrupted", "", time.Time{}, 0); err != nil {
				return result, err
			}
		}
	}
	if err := flushEvidence(); err != nil {
		return result, err
	}
	result.ArtifactSaveError = r.saveTCPPortScanArtifact(ctx, run, client, path, fmt.Sprintf("tcp-ports-%05d-%05d.csv", startPort, endPort), &result)
	return result, nil
}

func classifyTCPPortProbe(response runner.ProbeResponse, probeErr, scanErr error) (string, string) {
	if errors.Is(scanErr, context.Canceled) || errors.Is(scanErr, context.DeadlineExceeded) {
		return "interrupted", "unknown"
	}
	if errors.Is(probeErr, context.DeadlineExceeded) {
		return "timeout", "timeout"
	}
	if probeErr != nil {
		var netErr net.Error
		if errors.As(probeErr, &netErr) && netErr.Timeout() {
			return "timeout", "timeout"
		}
		return "unknown", "unknown"
	}
	switch response.ConnectStatus {
	case "open":
		if !response.IsError {
			return "open", "open"
		}
	case "closed":
		return "closed", "closed"
	case "filtered":
		return "filtered", "filtered"
	case "timeout":
		return "filtered", "timeout"
	}
	return "unknown", "unknown"
}

func (r *RemoteWorkerCommandRunner) saveTCPPortScanArtifact(ctx context.Context, run WorkerCommandRun, client *runner.Client, path, filename string, result *targetTCPPortRangeScanResult) string {
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	stream, err := client.OpenArtifact(saveCtx, run.TaskID, run.IntentID, path)
	if err != nil {
		var artifactErr *runner.ArtifactError
		if errors.As(err, &artifactErr) && artifactErr.IntegrityEvent != nil {
			r.reportIntegrity(run, artifactErr.IntegrityEvent)
			return "Runner 报告环境完整性异常，任务已请求暂停"
		}
		return "Runner scratch 证据暂时无法读取，可通过 SaveArtifact 工具重试"
	}
	defer func() {
		if err := stream.Close(); err != nil {
			log.Printf("[runner-port-scan] task %d intent %d: close evidence stream: %v", run.TaskID, run.IntentID, err)
		}
	}()
	r.artifactMu.Lock()
	saved, err := storeArtifactWithDynamicLimits(run.ArtifactDir, filename, stream.Size, stream.Body, r.currentArtifactLimits, &r.profileApplyMu)
	r.artifactMu.Unlock()
	if err != nil {
		return err.Error()
	}
	result.ArtifactName = saved.Name
	result.ArtifactLink = fmt.Sprintf("/api/tasks/%d/artifacts/%s", run.TaskID, url.PathEscape(saved.Name))
	result.ArtifactSHA256 = saved.SHA256
	return ""
}
