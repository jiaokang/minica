# syntax=docker/dockerfile:1

# ---------- build ----------
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /build

# Resolve dependencies first so source-only changes reuse the layer
COPY pom.xml ./
RUN mvn -B -ntp -DskipTests dependency:go-offline

COPY src ./src
RUN mvn -B -ntp -DskipTests package \
 && cp target/minica-*.jar /build/app.jar

# ---------- runtime ----------
FROM eclipse-temurin:17-jre-alpine

LABEL org.opencontainers.image.title="MiniCA" \
      org.opencontainers.image.description="Lightweight self-hosted CA with SM2 + RSA dual roots" \
      org.opencontainers.image.source="https://github.com/jiaokang/minica" \
      org.opencontainers.image.licenses="Apache-2.0"

# tzdata so the container honours TZ
RUN apk add --no-cache tzdata \
 && addgroup -S -g 10001 minica \
 && adduser -S -u 10001 -G minica -h /app minica \
 && mkdir -p /data && chown minica:minica /data

WORKDIR /app
COPY --from=build --chown=minica:minica /build/app.jar /app/app.jar

USER minica

# All mutable state (SQLite db + PKCS#12 keystore) lives in /data
ENV MINICA_DB=/data/minica.db \
    MINICA_KEYS=/data/minica-keys.p12 \
    TZ=UTC \
    JAVA_OPTS=""

EXPOSE 18081
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:18081/health || exit 1

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -Dsun.stderr.encoding=UTF-8 -jar /app/app.jar"]
