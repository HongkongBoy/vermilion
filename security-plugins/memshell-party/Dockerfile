# MemShellParty plugin: Spring Boot backend + zero-dependency MCP adapter.
#
# vermilion downloads boot-2.10.0.jar on the host into its persistent cache,
# verifies its sha256, and stages it into .cache/ before docker build. The image
# therefore builds from the local node:22-alpine base and needs no GitHub access.
ARG BASE_IMAGE=node:22-alpine
ARG APK_MIRROR=dl-cdn.alpinelinux.org

FROM ${BASE_IMAGE}
ARG APK_MIRROR

RUN if [ "$APK_MIRROR" != "dl-cdn.alpinelinux.org" ]; then \
		sed -i "s|dl-cdn.alpinelinux.org|${APK_MIRROR}|g" /etc/apk/repositories; \
	fi \
	&& apk add --no-cache openjdk21-jre-headless ca-certificates \
	&& mkdir -p /app

WORKDIR /app

# boot-2.10.0.jar as GitHub serves it: 75,393,088 bytes.
# Staged by server/security_plugins.go from the verified host-side cache.
COPY .cache/boot-2.10.0.jar ./app.jar
RUN echo "e2943af510a4460000c209334fb7a63134210d098faaacfe06793611fce757ce  app.jar" | sha256sum -c -

COPY server.mjs entrypoint.sh ./
COPY ui ./ui

ENV MSP_URL=http://127.0.0.1:18080 \
	PORT=7801 \
	PLUGIN_ARTIFACTS_DIR=/artifacts \
	PLUGIN_DATA_DIR=/data

EXPOSE 7801
ENTRYPOINT ["sh", "/app/entrypoint.sh"]
