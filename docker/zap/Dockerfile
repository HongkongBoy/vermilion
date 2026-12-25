# OWASP ZAP + MCP addon —— vermilion 的 OWASP ZAP MCP 预置用容器镜像
# 构建: docker build -t vermilion-zap:2.17.0 docker/zap
# 镜像基于官方 ghcr.io/zaproxy/zaproxy:2.17.0，并在构建时安装 mcp addon。
FROM ghcr.io/zaproxy/zaproxy:2.17.0

USER root
RUN zap.sh -cmd -silent -addoninstall mcp \
    && zap.sh -cmd -silent -addonlist | grep -qi mcp \
    && cp /home/zap/.ZAP/plugin/*.zap /zap/plugin/ || true

COPY entrypoint.sh /usr/local/bin/vermilion-zap-entrypoint.sh
RUN chmod 0755 /usr/local/bin/vermilion-zap-entrypoint.sh

USER zap
ENTRYPOINT ["/usr/local/bin/vermilion-zap-entrypoint.sh"]
