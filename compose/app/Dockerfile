# The approval app: one static binary, no shell.
# Base image by digest (multi-arch index, 2026-12-25). To update: new digest, build, run compose/e2e/run.sh.
FROM golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /warden ./cmd/warden && mkdir -p /out/data /out/tmp

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /warden /warden
COPY --from=build --chown=10011:10011 /out/data /data
USER 10011:10011
ENTRYPOINT ["/warden"]
