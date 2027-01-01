BINARY := bin/ebpf-netpol-audit
VERSION ?= v0.1.0

.PHONY: build test vet clean demo

build:
	@mkdir -p bin
	go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o $(BINARY) ./cmd/ebpf-netpol-audit

test:
	go test -race -cover ./...

vet:
	go vet ./...

demo: build
	./$(BINARY) --demo

clean:
	rm -rf bin
