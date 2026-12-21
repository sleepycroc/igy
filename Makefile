.PHONY: build check

build:
	go build -o bin/igy ./cmd/igy

check:
	@diff=$$(golangci-lint fmt --diff ./...) || exit 1; \
	if [ -n "$$diff" ]; then printf '%s\n' "$$diff"; exit 1; fi
	golangci-lint run ./...
	go test -race -shuffle=on -count=1 ./...
