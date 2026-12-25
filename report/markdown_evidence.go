package report

import (
	"fmt"
	"strings"
)

// EvidenceFence 让原始报文或证据中的连续反引号无法提前结束 Markdown 代码块。
func EvidenceFence(text string) string {
	longest, run := 2, 0
	for i := 0; i < len(text); i++ {
		if text[i] != '`' {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	return strings.Repeat("`", longest+1)
}

func writeEvidenceBlock(out *strings.Builder, text string) {
	fence := EvidenceFence(text)
	fmt.Fprintf(out, "%s\n%s\n%s\n\n", fence, text, fence)
}
