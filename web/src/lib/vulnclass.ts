/**
 * vulnclass.ts：漏洞类型(vulnclass)的英文标识 → 中文显示名。
 * 与 agent/worker.go 的「vulnclass 归类规范」词表一致；未知值原样返回。
 */

export const VULNCLASS_LABELS: Record<string, string> = {
  sqli: "SQL 注入",
  ssrf: "SSRF",
  logic_flaw: "业务逻辑漏洞",
  info_leak: "信息泄露",
  unauthorized_api: "未授权接口访问",
  file_upload: "文件上传",
  deserialization: "反序列化",
  rce: "远程代码执行",
  getshell: "GetShell",
  webshell: "WebShell",
  获取目标权限: "获取目标权限",
  other: "其他",
  // 常见补充（非规范词表，也做显示名映射）
  xss: "跨站脚本 (XSS)",
  csrf: "CSRF",
  command_injection: "命令注入",
  path_traversal: "路径遍历",
  idor: "越权访问 (IDOR)",
  open_redirect: "开放重定向",
  hardcoded_secret: "硬编码凭据",
  weak_crypto: "弱加密/不安全随机数",
  tls_verify_bypass: "证书校验绕过",
  xxe: "XXE（XML 外部实体注入）",
  ssti: "服务端模板注入",
  privesc: "权限提升",
};

export function vulnClassLabel(value: string | null | undefined): string {
  if (!value) return "";
  return VULNCLASS_LABELS[value] ?? value;
}
