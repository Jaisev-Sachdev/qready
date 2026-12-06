# qready container image (ghcr.io/jaisev-sachdev/qready).
#
# .github/workflows/image.yml builds it from a published release's own static
# Linux binaries, after checking them against checksums.txt and their build
# attestations. The image runs the same bytes as the release archive; it does
# not build qready from source.
#
#   docker run --rm -v "$PWD:/src" ghcr.io/jaisev-sachdev/qready scan /src
#
# git is included so qready can clone git URLs. qready never runs anything it
# scans.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

ARG TARGETARCH
ARG VERSION=dev

LABEL org.opencontainers.image.title="qready" \
      org.opencontainers.image.description="Post-quantum readiness scanner: finds classical public-key cryptography and the runtime defaults that already replace it" \
      org.opencontainers.image.source="https://github.com/Jaisev-Sachdev/qready" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"

RUN apk add --no-cache ca-certificates git

COPY dist/linux_${TARGETARCH}/qready /usr/local/bin/qready

WORKDIR /src
ENTRYPOINT ["qready"]
