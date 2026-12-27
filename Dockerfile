# The Tessera sync server: a static binary in a minimal, non-root image.

# The build runs on the machine's own platform and cross-compiles for the
# target, so building for arm64 on amd64 (or the reverse) needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
	go build -trimpath -ldflags="-s -w" -o /out/tessera-server ./cmd/tessera-server
# The runtime image has no shell, so the data folder is made here.
RUN mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tessera-server /usr/local/bin/tessera-server
COPY LICENSE /usr/share/doc/tessera-server/LICENSE
# 65532 is the image's nonroot user. A new volume copies this ownership.
COPY --from=build --chown=65532:65532 /out/data /data
ENV TESSERA_DATA_DIR=/data
# The Go runtime collects garbage harder as the heap nears this, keeping the
# server within its 100 MB memory target.
ENV GOMEMLIMIT=80MiB
USER 65532:65532
VOLUME /data
EXPOSE 8484
ENTRYPOINT ["/usr/local/bin/tessera-server"]
