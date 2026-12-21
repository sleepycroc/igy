.PHONY: build check check-golden

build:
	go build -o bin/igy ./cmd/igy

check:
	@diff=$$(golangci-lint fmt --diff ./...) || exit 1; \
	if [ -n "$$diff" ]; then printf '%s\n' "$$diff"; exit 1; fi
	golangci-lint run ./...
	go test -race -shuffle=on -count=1 ./...

# The full recorded and generated proxy corpora; make check runs a
# deterministic sample of each.
check-golden:
	go test -race -shuffle=on -count=1 -tags golden -timeout 30m ./internal/proxy/
