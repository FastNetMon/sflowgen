.PHONY: build test vet fmt clean

APP := sflowgen
OS ?= linux
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

build: ARCH = amd64
build_arm: ARCH = arm64
test: ARCH=amd64



build build_arm:
	@echo "Build with Version: ${VERSION} commit: ${COMMIT} date: ${DATE}"
	mkdir -p bin
	CGO_ENABLED=0 GOOS=${OS} GOARCH=${ARCH} \
	go build -trimpath \
	-ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${DATE}"  \
	-o bin/${APP}-${OS}-${ARCH} .

test:
	CGO_ENABLED=0 GOOS=${OS} GOARCH=${ARCH} \
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w *.go

clean:
	rm -rf bin
