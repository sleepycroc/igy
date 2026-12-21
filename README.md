# igy

## Build from source

With Go 1.27 and Make installed, run from the repository root:

```sh
make build
./bin/igy version
```

Local builds print `dev`. To set a release version, run
`go build -ldflags="-X github.com/sleepycroc/igy/internal/cli.version=v1.2.3" -o bin/igy ./cmd/igy`.

Run `make check` with golangci-lint v2.16.0 and a C compiler installed
to check formatting, lint the code, and run tests with the race detector.

Git conventions: [docs/contributing/git](docs/contributing/git/)
