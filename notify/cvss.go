package notify

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var cvss4ScoreLine = regexp.MustCompile(`(?m)^\s*CVSS\s*4\.0\s*[：:]\s*(CVSS:4\.0/\S+)\s+评分\s*([0-9]+(?:\.[0-9]+)?)`)

// CVSS4ScoreFromReport 只接受已保存报告头中与规范化向量一致的数值分数。报告尚未
// 生成、向量不匹配或写的是“待复核”时返回空，调用方应等待评估完成而不猜测分数。
func CVSS4ScoreFromReport(content, vector string) string {
	vector = strings.TrimSpace(vector)
	if vector == "" {
		return ""
	}
	for _, match := range cvss4ScoreLine.FindAllStringSubmatch(content, -1) {
		if len(match) != 3 || match[1] != vector {
			continue
		}
		score, err := strconv.ParseFloat(match[2], 64)
		if err != nil || score < 0 || score > 10 {
			return ""
		}
		return fmt.Sprintf("%.1f", score)
	}
	return ""
}
