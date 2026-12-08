# Dotquad Probe: `dotquad probe run` in a small image, ghcr.io/dotquad/probe.
#
# Built by .github/workflows/probe-image.yml from the release's own Linux binaries, so the
# image runs exactly what the release ships. To build one locally, put a Linux `dotquad`
# binary for each platform in docker/bin/<amd64|arm64>/ and run, from the repo's root:
#   docker buildx build -f docker/Dockerfile --platform linux/arm64 -t dotquad-probe --load .

# The data folder, owned by the user the probe runs as. Distroless has no shell to make it.
FROM --platform=$BUILDPLATFORM debian:12-slim AS data
RUN mkdir /data && chown 65532:65532 /data

# glibc and nothing else: no shell, no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot
ARG TARGETARCH
COPY --from=data --chown=65532:65532 /data /data
COPY --chmod=0755 docker/bin/${TARGETARCH}/dotquad /usr/local/bin/dotquad
ENV DOTQUAD_PROBE_DATA=/data
VOLUME /data
EXPOSE 9330 8443
ENTRYPOINT ["/usr/local/bin/dotquad", "probe"]
CMD ["run"]
