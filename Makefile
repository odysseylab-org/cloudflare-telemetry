BINARY := cloudflare-telemetry
IMAGE ?= cloudflare-telemetry:dev
GO_IMAGE ?= golang:1.24
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: help fmt vet test build docker-build docker-test clean

help:
	@echo "Available targets:"
	@echo "  fmt          Format Go source files with gofmt -s"
	@echo "  vet          Run go vet ./..."
	@echo "  test         Run unit tests with race detector and coverage summary"
	@echo "  build        Build native binary to bin/$(BINARY)"
	@echo "  docker-build Build distroless container image ($(IMAGE))"
	@echo "  docker-test  Run go vet and go test inside $(GO_IMAGE) (no local Go required)"
	@echo "  clean        Remove build and coverage artifacts"

fmt:
	gofmt -s -w .

vet:
	go vet ./...

test:
	go test -race -count=1 -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/$(BINARY) ./cmd/cloudflare-telemetry

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

docker-test:
	docker run --rm -v "$(CURDIR):/src" -w /src $(GO_IMAGE) sh -c "go vet ./... && go test -race -count=1 -coverprofile=coverage.out ./... && go tool cover -func=coverage.out"

clean:
	rm -rf bin coverage.out
