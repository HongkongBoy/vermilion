# syntax=docker/dockerfile:1
#
# vermilion sandbox image — 一个镜像同时用作：
#   * 蜜罐识别与规避的 Supervisor（`-sandbox-supervisor`，需要 docker CLI + socket）
#   * Sandbox Egress 网关（`-sandbox-egress-proxy`）
#   * 每任务一次性 Worker Runner（`-runner`，非 root/只读 rootfs/临时网络）
#
# 与 ARTEX-Pro 的约定保持一致：二进制必须叫 /app/artex（Supervisor 创建 Runner 容器时
# 硬编码 --entrypoint /app/artex），挂载/工作目录也用 /workspace、/run/artex 等。
#
# 构建（上下文 = docker/sandbox， 需要先交叉编译 vermilion-linux-amd64 放进本目录）：
#   GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=1.0.3" \
#       -o docker/sandbox/vermilion-linux-amd64 ./cmd/vermilion
#   docker build -t vermilion-sandbox:1.0.3 docker/sandbox

ARG DOCKER_CLI_VERSION=29.10.1
FROM docker:${DOCKER_CLI_VERSION}-cli AS docker-cli-runtime

FROM python:3.12-slim-bookworm
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl wget git jq unzip bash ripgrep vim \
      dnsutils iputils-ping netcat-openbsd whois nmap; \
    rm -rf /var/lib/apt/lists/*
COPY --from=docker-cli-runtime /usr/local/bin/docker /usr/local/bin/docker
COPY vermilion-linux-amd64 /app/artex
RUN chmod 0755 /app/artex && mkdir -p /workspace /app/data /run/artex
