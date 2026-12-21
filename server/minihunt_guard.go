// minihunt_guard.go：小程序渗透任务的隔离守卫。
// minihunt 单引擎按 appid 路由（多小程序可并行定向操控），因此小程序渗透不支持任务继承；
// 并发按 appid 锁——同一 appid 只准一个运行中任务，不同 appid 可并发。
package server

import (
	"regexp"
	"strings"
)

// extractMiniProgramAppid 从任务目标文本里提取小程序 appid。
// 优先匹配 appid=xxx / appId:xxx；否则匹配 wx 开头的微信 appid 规范串。
func extractMiniProgramAppid(goal string) string {
	goal = strings.TrimSpace(goal)
	if goal == "" {
		return ""
	}
	if m := regexp.MustCompile(`(?i)appid\s*[=:：]\s*([A-Za-z0-9_-]+)`).FindStringSubmatch(goal); m != nil {
		return m[1]
	}
	if m := regexp.MustCompile(`\b(wx[a-z0-9]{10,})\b`).FindStringSubmatch(goal); m != nil {
		return m[1]
	}
	return ""
}

// miniProgramAppidRunning 查询是否已有「运行中且目标为同一 appid」的小程序渗透任务。
// 同一小程序同一时间只准一个任务；不同 appid 可并发（minihunt 按 appid 路由）。
func (s *Server) miniProgramAppidRunning(appid string) (bool, error) {
	var exists bool
	err := s.m.PG().QueryRow(`SELECT EXISTS(
		SELECT 1 FROM tasks t
		JOIN task_categories c ON c.id = t.category_id
		WHERE c.nkey = '小程序渗透' AND t.status = 'running'
		  AND t.deleted_at IS NULL AND t.archived_at IS NULL
		  AND t.goal ILIKE '%' || $1 || '%'
	)`, appid).Scan(&exists)
	return exists, err
}