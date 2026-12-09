# SPDX-License-Identifier: GPL-3.0-or-later
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/mesh-relay ./cmd/mesh-relay

FROM alpine:3.25
RUN apk add --no-cache ca-certificates wget && adduser -D -u 10001 relay && mkdir -p /data && chown relay /data
COPY --from=build /out/mesh-relay /usr/local/bin/mesh-relay
USER relay
ENV RELAY_ADDR=:8080 RELAY_DATA_DIR=/data
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1:8080/v1/health || exit 1
ENTRYPOINT ["mesh-relay"]
