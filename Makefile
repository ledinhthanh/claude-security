BINARY  := $(HOME)/.claude/hooks/security-gate
PKG     := ./cmd/security-gate
LDFLAGS := -s -w

.PHONY: all build install test test-race vet fmt clean smoke

all: build

build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o '$(BINARY)' $(PKG)

install: build
	chmod +x '$(BINARY)'
	@echo "Installed: $(BINARY)"

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -f '$(BINARY)'

smoke:
	./scripts/smoke.sh