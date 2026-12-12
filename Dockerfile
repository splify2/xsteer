FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY . .
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-$(go env GOARCH)} go build -trimpath -ldflags="-s -w" -o /xnode ./cmd/xnode && mkdir -m 0700 /data

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 nftables iptables && rm -rf /var/lib/apt/lists/*
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /xnode /xnode
COPY --from=build --chown=65532:65532 /data /data
ENV TMPDIR=/data
USER 65532:65532
VOLUME ["/data"]
EXPOSE 80/tcp 443/tcp 8443/tcp 8443/udp
ENTRYPOINT ["/xnode"]
