package runner

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const MaxArtifactBytes = 512 << 20

// ArtifactRequest identifies one binary file inside the signed task scratch.
type ArtifactRequest struct {
	Capability string `json:"capability"`
	Path       string `json:"path"`
}

// ArtifactError carries the fixed Runner integrity classification when an
// artifact request is rejected because the execution boundary changed.
type ArtifactError struct {
	IntegrityEvent *IntegrityEvent
}

func (e *ArtifactError) Error() string {
	if e != nil && e.IntegrityEvent != nil {
		return "isolated Runner reported an environment integrity anomaly"
	}
	return "isolated Runner rejected the artifact request"
}

func (s *Server) artifact(w http.ResponseWriter, r *http.Request) {
	var request ArtifactRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "invalid artifact request", http.StatusBadRequest)
		return
	}
	claim, err := verifyCapability(s.publicKey, request.Capability, time.Now())
	if err != nil || claim.Operation != operationArtifact {
		http.Error(w, "invalid artifact capability", http.StatusUnauthorized)
		return
	}
	requestHash, err := artifactRequestHash(request)
	if err != nil || !capabilityBindsRequest(claim, requestHash) {
		http.Error(w, "invalid artifact capability", http.StatusUnauthorized)
		return
	}
	if !s.consume(claim, time.Now()) {
		http.Error(w, "runner capability already used or revoked", http.StatusConflict)
		return
	}
	if event := s.integrityEvent(); event != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		if err := json.NewEncoder(w).Encode(FileResponse{IntegrityEvent: event}); err != nil {
			log.Printf("[runner] artifact integrity response failed: %v", err)
		}
		return
	}
	if err := s.streamArtifact(w, claim, request); err != nil {
		http.Error(w, "runner artifact is unavailable or exceeds the transfer limit", http.StatusBadRequest)
	}
}

func (s *Server) streamArtifact(w http.ResponseWriter, claim Capability, request ArtifactRequest) error {
	rootPath, path, err := s.resolveFilePath(claim, request.Path, false, false)
	if err != nil {
		return err
	}
	relative, err := filepath.Rel(rootPath, path)
	if err != nil || relative == "." || filepath.IsAbs(relative) {
		return fmt.Errorf("invalid artifact path")
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return err
	}
	defer func() {
		if err := root.Close(); err != nil {
			log.Printf("[runner] artifact scratch root close failed: %v", err)
		}
	}()
	info, err := root.Lstat(relative)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > MaxArtifactBytes {
		return fmt.Errorf("artifact is not a bounded regular file")
	}
	file, err := root.Open(relative)
	if err != nil {
		return err
	}
	defer func() {
		if err := file.Close(); err != nil {
			log.Printf("[runner] artifact file close failed: %v", err)
		}
	}()
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || openedInfo.Size() != info.Size() || openedInfo.Size() > MaxArtifactBytes {
		return fmt.Errorf("artifact changed while opening")
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", openedInfo.Size()))
	if disposition := mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(relative)}); disposition != "" {
		w.Header().Set("Content-Disposition", disposition)
	}
	w.WriteHeader(http.StatusOK)
	if _, err := io.CopyN(w, file, openedInfo.Size()); err != nil {
		log.Printf("[runner] artifact stream failed: %v", err)
		return nil
	}
	return nil
}
