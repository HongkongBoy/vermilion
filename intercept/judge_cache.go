package intercept

import (
	"encoding/json"
	"time"
)

const (
	judgeCacheTTL           = 5 * time.Minute
	judgeCacheMaxEntries    = 256
	judgeCacheMaxInputBytes = 32 << 10
)

type judgeCacheEntry struct {
	decision Decision
	expires  time.Time
}

// ReviewInput intentionally excludes task identity. Bind it here so a cached
// denial cannot disclose a reviewer message to another task or agent.
func judgeCacheKey(taskID, agentName, tool string, modelInput []byte, cfg JudgeConfig, revision uint64) string {
	data, err := json.Marshal(struct {
		TaskID    string          `json:"task_id"`
		Agent     string          `json:"agent"`
		Revision  uint64          `json:"revision"`
		Tool      string          `json:"tool"`
		Input     json.RawMessage `json:"input"`
		Prompt    string          `json:"prompt"`
		ProfileID int64           `json:"profile_id"`
	}{taskID, agentName, revision, tool, modelInput, cfg.Prompt, cfg.ProfileID})
	if err != nil {
		return ""
	}
	return digestInput(data)
}

func cloneDecision(decision Decision) Decision {
	out := decision
	out.ModelInput = append(json.RawMessage(nil), decision.ModelInput...)
	return out
}

func (i *Interceptor) judgeCacheGet(key string, now time.Time) (Decision, bool) {
	if key == "" {
		return Decision{}, false
	}
	i.judgeCacheMu.Lock()
	defer i.judgeCacheMu.Unlock()
	entry, ok := i.judgeCache[key]
	if !ok {
		return Decision{}, false
	}
	if !now.Before(entry.expires) {
		delete(i.judgeCache, key)
		return Decision{}, false
	}
	return cloneDecision(entry.decision), true
}

func (i *Interceptor) judgeCachePut(key string, decision Decision, now time.Time) {
	// An earlier grant cannot authorize a second operation with side effects.
	if key == "" || decision.ModelFallback || decision.Action != "deny" ||
		len(decision.ModelInput) > judgeCacheMaxInputBytes {
		return
	}
	i.judgeCacheMu.Lock()
	defer i.judgeCacheMu.Unlock()
	if i.judgeCache == nil {
		i.judgeCache = make(map[string]judgeCacheEntry)
	}
	for existing, entry := range i.judgeCache {
		if !now.Before(entry.expires) {
			delete(i.judgeCache, existing)
		}
	}
	if len(i.judgeCache) >= judgeCacheMaxEntries {
		var oldestKey string
		var oldestExpiry time.Time
		for existing, entry := range i.judgeCache {
			if oldestKey == "" || entry.expires.Before(oldestExpiry) {
				oldestKey, oldestExpiry = existing, entry.expires
			}
		}
		if oldestKey != "" {
			delete(i.judgeCache, oldestKey)
		}
	}
	i.judgeCache[key] = judgeCacheEntry{decision: cloneDecision(decision), expires: now.Add(judgeCacheTTL)}
}
