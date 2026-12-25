# syntax=docker/dockerfile:1
FROM scratch

ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="microfat"
LABEL org.opencontainers.image.description="Dynamic CPU microarchitecture packaging toolkit (unmodified verified Linux ELF binaries)"
LABEL org.opencontainers.image.source="https://github.com/nodewright/microfat"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.version="${VERSION}"
LABEL org.opencontainers.image.revision="${REVISION}"

COPY --chmod=0555 staged/${TARGETARCH}/microfat staged/${TARGETARCH}/microfat-stub-minimal staged/${TARGETARCH}/microfat-stub /usr/local/bin/

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/microfat"]
