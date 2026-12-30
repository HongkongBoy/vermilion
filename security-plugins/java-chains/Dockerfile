# Java Chains MCP plugin: prebuilt Go adapter + Temurin 8 JRE + Java Chains CLI.
#
# vermilion downloads both large files on the host into its persistent cache,
# verifies their SHA-256, and stages them into .cache/ before docker build. The
# image uses the locally present python:3.12-slim-bookworm (Debian 12) base and
# embeds a Temurin 8 JRE tarball, avoiding slow apk/openjdk8 or Go base pulls.
# The adapter is prebuilt for linux/amd64 from the accompanying Go sources
# (see prebuilt/README.md).
ARG BASE_IMAGE=python:3.12-slim-bookworm

FROM ${BASE_IMAGE}

WORKDIR /app

# Temurin 8u514 JRE for Linux x64: 41,870,390 bytes.
# Staged by server/security_plugins.go from the verified host-side cache.
COPY .cache/OpenJDK8U-jre_x64_linux_hotspot_8u514b01.tar.gz /tmp/temurin8-jre.tar.gz
RUN set -eu; \
	echo "b3e38dc60261a548fe83d297bf6faf7880f1b84f7d48e5741f3c6f3c3021cd4d  /tmp/temurin8-jre.tar.gz" | sha256sum -c -; \
	mkdir -p /opt/java; \
	tar xzf /tmp/temurin8-jre.tar.gz --strip-components=1 -C /opt/java; \
	rm -f /tmp/temurin8-jre.tar.gz; \
	test -x /opt/java/bin/java

# java-chains-cli-2.0.0-beta7.tar.gz as GitHub serves it: 189,957,046 bytes.
# Staged by server/security_plugins.go from the verified host-side cache.
COPY .cache/java-chains-cli-2.0.0-beta7.tar.gz /tmp/chains-cli.tar.gz
RUN set -eu; \
	echo "ddb3a52e02ca0ca1977724421ca3196b68dba95070f629519e84a6b860085d6f  /tmp/chains-cli.tar.gz" | sha256sum -c -; \
	mkdir -p /chains; \
	tar xzf /tmp/chains-cli.tar.gz -C /chains; \
	rm -f /tmp/chains-cli.tar.gz; \
	if [ ! -s /chains/java-chains-cli.jar ]; then \
		jar="$(find /chains -name 'java-chains-cli*.jar' -type f | head -n 1)"; \
		test -n "$jar"; \
		ln -s "$jar" /chains/java-chains-cli.jar; \
	fi; \
	test -s /chains/java-chains-cli.jar

COPY prebuilt/chains-adapter-linux-amd64 /usr/local/bin/chains-adapter
COPY ui /app/ui
RUN chmod 0755 /usr/local/bin/chains-adapter

ENV JAVA_HOME=/opt/java \
	PATH=/opt/java/bin:$PATH \
	CHAINS_JAR=/chains/java-chains-cli.jar \
	PLUGIN_PORT=7801 \
	PLUGIN_ARTIFACTS_DIR=/artifacts \
	PLUGIN_DATA_DIR=/data \
	CHAINS_EXECUTION=local

EXPOSE 7801
ENTRYPOINT ["/usr/local/bin/chains-adapter"]
