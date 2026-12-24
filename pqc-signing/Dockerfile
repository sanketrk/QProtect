# syntax=docker/dockerfile:1

ARG QPROTECT_RUNTIME_IMAGE=ghcr.io/sanketrk/qprotect-hybrid:main

FROM registry.access.redhat.com/ubi9/ubi AS builder
RUN dnf install -y --setopt=install_weak_deps=0 golang ca-certificates && dnf clean all
WORKDIR /src
COPY go.mod /src/go.mod
COPY cmd/qprotect-signer /src/cmd/qprotect-signer
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /qprotect-signer ./cmd/qprotect-signer

FROM ${QPROTECT_RUNTIME_IMAGE} AS runtime
USER 0
COPY --from=builder /qprotect-signer /usr/local/bin/qprotect-signer
RUN mkdir -p /etc/qprotect/signing /tmp && chown -R 1001:0 /etc/qprotect/signing /tmp && chmod -R g=u /etc/qprotect/signing /tmp
USER 1001
EXPOSE 9445
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD sh -c 'curl -kfsS "https://127.0.0.1:${QPROTECT_SIGNER_PORT:-9445}/healthz" || exit 1'
CMD ["/usr/local/bin/qprotect-signer"]
