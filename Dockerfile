# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY *.go ./
COPY auditglance-web-logs-connector.service ./
ARG VERSION=0.3.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.connectorVersion=${VERSION}" \
    -o /out/auditglance-connector .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && adduser -S -D -H -u 10001 -s /sbin/nologin auditglance-weblogs
COPY --from=builder /out/auditglance-connector /usr/local/bin/auditglance-connector
VOLUME ["/etc/auditglance-web-logs", "/var/lib/auditglance-web-logs"]
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/auditglance-connector"]
CMD ["-config", "/etc/auditglance-web-logs/connector.json"]
