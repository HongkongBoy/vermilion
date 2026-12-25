#!/bin/sh
# ZAP daemon + MCP addon。配置由 vermilion 的 ensure-zap.ps1 生成并以只读方式挂到 /zap/mcp.properties。
exec /zap/zap.sh -daemon -host 0.0.0.0 -port 8090 -silent -loglevel WARN -configfile "${ZAP_MCP_CONFIG:-/zap/mcp.properties}"
