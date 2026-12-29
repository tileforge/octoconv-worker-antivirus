FROM golang:1.27.3-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/antivirus-worker ./cmd/antivirus-worker

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache ca-certificates clamav-daemon freshclam \
 && mkdir -p /scan /var/lib/clamav \
 && chown clamav:clamav /scan /var/lib/clamav \
 && chmod 0755 /scan /var/lib/clamav
COPY clamd.conf freshclam.conf /etc/clamav/
ENV TZ=UTC
USER clamav
COPY --from=build /out/antivirus-worker /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/antivirus-worker"]
