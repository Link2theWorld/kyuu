# KYUU v0.1 — Single-Container Static Non-Root Build
# SPDX-License-Identifier: LicenseRef-MINTNC-1.0

# --build-arg GO_IMAGE=... builds with another image.
ARG GO_IMAGE=go

FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go

FROM ${GO_IMAGE} AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG KYUU_VERSION=v1.0.1

WORKDIR /src

# Cache Go module dependencies first
COPY go.mod go.sum ./
RUN go mod download

# Copy repository source
COPY . .

# Build static single binary (pure-Go SQLite, CGO_ENABLED=0) and prepare
# writable data directory for nonroot user (UID/GID 65532).
RUN mkdir -p /out/data && chmod 0750 /out/data && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
      -ldflags="-s -w -X main.version=${KYUU_VERSION}" \
      -o /out/kyuu ./cmd/kyuu

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

LABEL org.opencontainers.image.title="kyuu" \
      org.opencontainers.image.description="KYUU — Self-hosted continuous threat exposure management (CTEM)" \
      org.opencontainers.image.licenses="LicenseRef-MINTNC-1.0"

COPY --from=builder /src/LICENSE /src/NOTICE /src/LICENSES/Apache-2.0.txt /usr/share/doc/kyuu/
COPY --from=builder --chown=65532:65532 /out/kyuu /usr/local/bin/kyuu
COPY --from=builder --chown=65532:65532 /out/data /var/lib/kyuu
# A new named volume takes the owner of the directory it is mounted on; without this one it belongs to root.
COPY --from=builder --chown=65532:65532 /out/data /var/lib/kyuu-tarpit
COPY --from=builder --chown=65532:65532 /src/demo/intel /usr/share/kyuu/intel
COPY --from=builder --chown=65532:65532 /src/demo/fixtures /usr/share/kyuu/demo/fixtures
COPY --from=builder --chown=65532:65532 /src/scripts /usr/share/kyuu/scripts

USER 65532:65532
WORKDIR /var/lib/kyuu

ENV KYUU_DATA_DIR=/var/lib/kyuu \
    KYUU_INTEL_DIR=/usr/share/kyuu/intel \
    KYUU_DEMO_FIXTURES_DIR=/usr/share/kyuu/demo/fixtures

EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/kyuu"]
CMD ["serve"]
