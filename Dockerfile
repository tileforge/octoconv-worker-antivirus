FROM golang:1.27.3-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/antivirus-worker ./cmd/antivirus-worker

FROM debian:bookworm-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates clamav-daemon clamav-freshclam \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o clamav -g clamav -m 0755 /scan /var/lib/clamav
COPY clamd.conf freshclam.conf /etc/clamav/
USER clamav
COPY --from=build /out/antivirus-worker /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/antivirus-worker"]
