package server

import (
	"net/http"
	"strconv"
	"strings"
)

// taskSecurityEvents exposes the classified task audit trail. Egress denials may
// include a normalized target authority; raw commands, URL paths, and payloads
// are not emitted by this API.
func (s *Server) taskSecurityEvents(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	if _, exists := s.m.Task(strconv.FormatInt(taskID, 10)); !exists {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	page, size, offset, err := taskCollectionPage(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	search, err := taskCollectionSearch(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	environmentOnly := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("environment_only")), "true")
	grouped := r.URL.Query().Get("grouped") == "true"
	events, total, err := s.m.PG().TaskSecurityEventPage(taskID, offset, size, environmentOnly, search, grouped)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "page": page, "size": size, "total": total, "grouped": grouped})
}
