# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

WORKDIR /src

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/cloudflare-telemetry ./cmd/cloudflare-telemetry

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/cloudflare-telemetry /cloudflare-telemetry

EXPOSE 9108

USER nonroot:nonroot

ENTRYPOINT ["/cloudflare-telemetry"]
