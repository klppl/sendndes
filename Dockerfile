# ndes sync server with its web GUI. Prebuilt: ghcr.io/klppl/sendndes (see docker-compose.yml).
#   docker build -t ndesd .
#   docker run -d --name ndesd -v ndesd-data:/data -p 127.0.0.1:8080:8080 -p 127.0.0.1:8485:8485 ndesd
# Then follow the setup banner in `docker logs ndesd`.
#
# The Go build runs on the build machine and cross-compiles, so a multi-arch build needs no emulated compiler.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /ndesd ./cmd/ndesd && mkdir -p /out/data

# Starts as root only to fix /data ownership, then ndesd switches to 65532
# (NDESD_RUN_AS) before serving anything. NDESD_CONTAINER tells the web GUI it
# runs in a container (the port mapping decides who reaches it).
FROM gcr.io/distroless/static-debian12
COPY --from=build /ndesd /ndesd
COPY --from=build --chown=65532:65532 /out/ /
ENV NDESD_RUN_AS=65532:65532 NDESD_DATA=/data NDESD_ADMIN_LISTEN=0.0.0.0:8080 NDESD_SYNC_LISTEN=0.0.0.0:8485 NDESD_CONTAINER=1
VOLUME /data
EXPOSE 8080 8485
ENTRYPOINT ["/ndesd"]
