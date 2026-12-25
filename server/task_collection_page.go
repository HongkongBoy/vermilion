package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	defaultTaskCollectionPageSize = 25
	maxTaskCollectionPageSize     = 100
	maxTaskCollectionAssetIDs     = 200
	maxTaskCollectionSearchLength = 128
)

func taskCollectionPage(r *http.Request) (page, size, offset int, err error) {
	page, size = 0, defaultTaskCollectionPageSize
	query := r.URL.Query()
	if raw := strings.TrimSpace(query.Get("page")); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 0 {
			return 0, 0, 0, fmt.Errorf("page must be a non-negative integer")
		}
	}
	if raw := strings.TrimSpace(query.Get("size")); raw != "" {
		size, err = strconv.Atoi(raw)
		if err != nil || size < 1 || size > maxTaskCollectionPageSize {
			return 0, 0, 0, fmt.Errorf("size must be between 1 and %d", maxTaskCollectionPageSize)
		}
	}
	maxInt := int(^uint(0) >> 1)
	if page > maxInt/size {
		return 0, 0, 0, fmt.Errorf("page is too large")
	}
	return page, size, page * size, nil
}

func taskCollectionAssetIDs(r *http.Request) ([]int64, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("asset_ids"))
	if raw == "" {
		return nil, nil
	}
	seen := make(map[int64]struct{})
	ids := make([]int64, 0)
	for _, item := range strings.Split(raw, ",") {
		id, err := strconv.ParseInt(strings.TrimSpace(item), 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("asset_ids must contain positive integers")
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
		if len(ids) > maxTaskCollectionAssetIDs {
			return nil, fmt.Errorf("asset_ids must contain at most %d items", maxTaskCollectionAssetIDs)
		}
	}
	return ids, nil
}

func taskCollectionSearch(r *http.Request) (string, error) {
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	if utf8.RuneCountInString(search) > maxTaskCollectionSearchLength {
		return "", fmt.Errorf("q must contain at most %d characters", maxTaskCollectionSearchLength)
	}
	return search, nil
}
