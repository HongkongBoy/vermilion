# OWASP ZAP + MCP addon —— vermilion 的 OWASP ZAP MCP 预置用容器镜像
# 构建: docker build -t vermilion-zap:2.17.0 docker/zap
# 镜像基于官方 ghcr.io/zaproxy/zaproxy:2.17.0，并在构建时安装 mcp addon。
FROM ghcr.io/zaproxy/zaproxy:2.17.0

USER root
# 以 root 构建时 addoninstall 会装到 /root/.ZAP/plugin；运行时 ZAP 以 zap 用户启动，
# home 是 /home/zap/.ZAP —— 必须把装好的 addon 复制过去（并 chown），否则 MCP addon 不加载。
RUN zap.sh -cmd -silent -addoninstall mcp \
    && zap.sh -cmd -silent -addonlist | grep -qi mcp \
    && mkdir -p /home/zap/.ZAP/plugin \
    && cp -f /root/.ZAP/plugin/* /home/zap/.ZAP/plugin/ \
    && chown -R zap:zap /home/zap/.ZAP

COPY entrypoint.sh /usr/local/bin/vermilion-zap-entrypoint.sh
RUN chmod 0755 /usr/local/bin/vermilion-zap-entrypoint.sh

USER zap
# 基础镜像自带 HEALTHCHECK 查 8080，而本容器 ZAP API 走 8090；禁用以免显示误导的 unhealthy。
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/vermilion-zap-entrypoint.sh"]
