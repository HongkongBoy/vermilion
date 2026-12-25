package server

import (
	"errors"
	"sort"
	"strings"

	"github.com/wpsec/ARTEX-local/db"
)

const targetHoneypotHostServiceProfileEndpointLimit = 256

func targetHoneypotHostServiceProfileFromAssets(primary *db.Asset, assets []db.TargetHoneypotRelatedAsset) *targetHoneypotHostServiceProfile {
	if primary == nil || primary.ID <= 0 || len(assets) == 0 {
		return nil
	}
	host := targetHoneypotAssetHost(primary)
	if host == "" {
		return nil
	}

	type endpointKey struct {
		port     int
		protocol string
	}
	endpoints := make(map[endpointKey]struct{}, len(assets))
	ports := make(map[int]struct{}, len(assets))
	titles := make(map[string]string)
	serviceNames := make(map[string]string)
	profile := &targetHoneypotHostServiceProfile{
		ProtocolCounts:    make(map[string]int),
		ServiceTypeCounts: make(map[string]int),
		HTTPStatusCounts:  make(map[int]int),
	}
	for _, asset := range assets {
		if (asset.Type != "service" && asset.Type != "endpoint") || !targetHoneypotRelatedAssetMatchesPrimary(primary, asset) {
			continue
		}
		port, protocol := targetHoneypotRelatedAssetEndpoint(asset)
		if port < 1 || port > 65535 || protocol == "" {
			continue
		}
		key := endpointKey{port: port, protocol: strings.ToLower(protocol)}
		if _, exists := endpoints[key]; exists {
			continue
		}
		endpoints[key] = struct{}{}
		ports[port] = struct{}{}
		profile.ProtocolCounts[key.protocol]++
		if serviceType := strings.ToLower(strings.TrimSpace(targetHoneypotLLMText(asset.ServiceType, 32))); serviceType != "" {
			profile.ServiceTypeCounts[serviceType]++
		}
		if asset.StatusCode != nil && *asset.StatusCode >= 0 && *asset.StatusCode <= 999 {
			profile.HTTPStatusCounts[*asset.StatusCode]++
		}
		if title := targetHoneypotLLMText(asset.PageTitle, 128); title != "" {
			titleKey := strings.ToLower(strings.TrimSpace(title))
			if _, exists := titles[titleKey]; !exists {
				titles[titleKey] = title
			}
		}
		if name := targetHoneypotLLMText(asset.ServiceName, 64); name != "" {
			nameKey := strings.ToLower(strings.TrimSpace(name))
			if _, exists := serviceNames[nameKey]; !exists {
				serviceNames[nameKey] = name
			}
		}
	}
	if len(endpoints) == 0 {
		return nil
	}
	profile.EndpointCount = len(endpoints)
	profile.DistinctPortCount = len(ports)
	profile.DistinctPageTitleCount = len(titles)
	profile.PageTitleSamples = targetHoneypotHostProfileSamples(titles)
	profile.ServiceNameSamples = targetHoneypotHostProfileSamples(serviceNames)
	profile.SamplesTruncated = len(titles) > targetHoneypotLLMHostProfileTitleLimit || len(serviceNames) > targetHoneypotLLMHostProfileTitleLimit
	return profile
}

func targetHoneypotHostProfileSamples(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > targetHoneypotLLMHostProfileTitleLimit {
		keys = keys[:targetHoneypotLLMHostProfileTitleLimit]
	}
	samples := make([]string, 0, len(keys))
	for _, key := range keys {
		samples = append(samples, values[key])
	}
	return samples
}

func targetHoneypotRelatedAssessmentAssetIDs(primary *db.Asset, assets []db.TargetHoneypotRelatedAsset) []int64 {
	if primary == nil || primary.ID <= 0 {
		return nil
	}
	seen := map[int64]struct{}{primary.ID: {}}
	for _, asset := range assets {
		if asset.ID <= 0 || (asset.Type != "ip" && asset.Type != "service" && asset.Type != "endpoint") ||
			!targetHoneypotRelatedAssetMatchesPrimary(primary, asset) {
			continue
		}
		seen[asset.ID] = struct{}{}
	}
	ids := make([]int64, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func validateTargetHoneypotHostServiceProfile(profile *targetHoneypotHostServiceProfile) error {
	if profile == nil {
		return nil
	}
	if profile.EndpointCount < 1 || profile.EndpointCount > targetHoneypotHostServiceProfileEndpointLimit ||
		profile.DistinctPortCount < 1 || profile.DistinctPortCount > profile.EndpointCount ||
		profile.DistinctPageTitleCount < len(profile.PageTitleSamples) || profile.DistinctPageTitleCount > profile.EndpointCount ||
		len(profile.PageTitleSamples) > targetHoneypotLLMHostProfileTitleLimit ||
		len(profile.ServiceNameSamples) > targetHoneypotLLMHostProfileTitleLimit ||
		(profile.DistinctPageTitleCount > targetHoneypotLLMHostProfileTitleLimit && !profile.SamplesTruncated) {
		return errors.New("蜜罐 LLM 同主机服务摘要字段无效")
	}
	protocolTotal := 0
	for protocol, count := range profile.ProtocolCounts {
		if strings.TrimSpace(protocol) == "" || len([]rune(protocol)) > 32 || count < 1 || count > profile.EndpointCount {
			return errors.New("蜜罐 LLM 同主机协议统计无效")
		}
		protocolTotal += count
	}
	if protocolTotal != profile.EndpointCount {
		return errors.New("蜜罐 LLM 同主机协议统计不完整")
	}
	for serviceType, count := range profile.ServiceTypeCounts {
		if strings.TrimSpace(serviceType) == "" || len([]rune(serviceType)) > 32 || count < 1 || count > profile.EndpointCount {
			return errors.New("蜜罐 LLM 同主机服务类型统计无效")
		}
	}
	statusTotal := 0
	for status, count := range profile.HTTPStatusCounts {
		if status < 0 || status > 999 || count < 1 || count > profile.EndpointCount {
			return errors.New("蜜罐 LLM 同主机状态码统计无效")
		}
		statusTotal += count
	}
	if statusTotal > profile.EndpointCount {
		return errors.New("蜜罐 LLM 同主机状态码统计超出端点数")
	}
	for _, values := range [][]string{profile.PageTitleSamples, profile.ServiceNameSamples} {
		seen := make(map[string]struct{}, len(values))
		for _, value := range values {
			key := strings.ToLower(strings.TrimSpace(value))
			if key == "" || len([]rune(value)) > 128 {
				return errors.New("蜜罐 LLM 同主机样例字段无效")
			}
			if _, exists := seen[key]; exists {
				return errors.New("蜜罐 LLM 同主机样例重复")
			}
			seen[key] = struct{}{}
		}
	}
	return nil
}
