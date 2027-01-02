# syntax=docker/dockerfile:1
# Pin base images by SHA256 digest in CI/release builds for reproducible builds.
FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend ./
RUN npm run build -- --outDir /spa

FROM golang:1.27-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY --from=ui /spa ./internal/web/static/spa

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/netgather ./cmd/netgather

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S netgather && \
    adduser -S -G netgather -H -s /sbin/nologin netgather && \
    mkdir -p /data && chown netgather:netgather /data

COPY --from=build /out/netgather /usr/local/bin/netgather

USER netgather
ENV NETGATHER_LISTEN_ADDR=":8080" \
    NETGATHER_DB_PATH="/data/netgather.db"

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/netgather"]
