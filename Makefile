.PHONY: build build-linux build-windows build-api build-policy docker-build test benchmark benchmark-release quality clean

# Yerel isletim sisteminize gore derler (Windows'ta akca.exe, Linux/macOS'ta akca olusturur)
build:
	cd engine && go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../akca ./cmd/akca

# Linux cross-compile hedefi (GOOS=linux GOARCH=amd64)
build-linux:
	cd engine && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../akca ./cmd/akca

# Windows hedefi (GOOS=windows GOARCH=amd64)
build-windows:
	cd engine && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../akca.exe ./cmd/akca

build-api:
	cd engine && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../akca-api ./cmd/akca-api

build-policy:
	cd engine && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../akca-policy ./cmd/akca-policy

docker-build:
	docker build -t akca:latest .

test:
	cd engine && go test ./... -short

benchmark:
	@tmpdir="$$(mktemp -d)"; trap 'rm -rf "$$tmpdir"' EXIT; \
	cd engine && go run ./cmd/akca benchmark --db "$$tmpdir/akca-benchmark.db" --output "$$tmpdir/benchmark-quality.json" --strict

benchmark-release:
	@tmpdir="$$(mktemp -d)"; trap 'rm -rf "$$tmpdir"' EXIT; \
	cd engine && go run ./cmd/akca benchmark --db "$$tmpdir/akca-release-benchmark.db" --output "$$tmpdir/benchmark-release-quality.json" --complete-corpus

quality:
	cd engine && test -z "$$(gofmt -l .)"
	cd engine && go test ./...
	cd engine && go vet ./...
	cd engine && go test -race ./...
	$(MAKE) benchmark

clean:
	rm -f akca akca.exe akca-api akca-policy
