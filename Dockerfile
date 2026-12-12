# ndes sync server with its web GUI. Prebuilt: ghcr.io/klppl/sendndes (see docker-compose.yml).
#   docker build -t ndesd .
#   docker run -d --name ndesd -v ndesd-data:/data -p 127.0.0.1:8485:8485 ndesd
# Then read the one-time setup code with `docker exec ndesd /ndesd setup-code` (it is never printed to the log).
# One port: devices use it, the admin page is at /admin.
#
# The Go build runs on the build machine and cross-compiles, so a multi-arch build needs no emulated compiler.
# Both base images are pinned by digest (multi-arch index); bump the digest on purpose, never follow a moving tag:
#   docker buildx imagetools inspect golang:1.27
#   docker buildx imagetools inspect gcr.io/distroless/static-debian12
FROM --platform=$BUILDPLATFORM golang:1.27@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /ndesd ./cmd/ndesd && mkdir -p /out/data

# With `docker run` it starts as root only to fix /data ownership, then ndesd switches to 65532 (NDESD_RUN_AS)
# before serving anything. docker-compose.yml runs it as 65532 from the start instead, with no capabilities.
# NDESD_CONTAINER tells the web GUI it runs in a container (the port mapping decides who reaches it).
FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /ndesd /ndesd
COPY --from=build --chown=65532:65532 /out/ /
ENV NDESD_RUN_AS=65532:65532 NDESD_DATA=/data NDESD_SYNC_LISTEN=0.0.0.0:8485 NDESD_CONTAINER=1
VOLUME /data
EXPOSE 8485
ENTRYPOINT ["/ndesd"]
