# Contributing

Thanks for your interest in ntlmcbt! Issues and pull requests are welcome.

## Development

Go 1.24 or newer is required. Without a local Go toolchain, use Docker:

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.24 sh -c 'gofmt -l . && go vet ./... && go test -race ./...'
```

With Go installed:

```sh
gofmt -l .          # must print nothing
go vet ./...
go test -race ./...
go test -run '^$' -fuzz '^FuzzParseChallenge$' -fuzztime 30s .
```

`golang.org/x/crypto` is pinned to v0.31.0 on purpose (recent versions need a newer Go than 1.24; only the
`md4` package is used).

## Guidelines

- Keep pull requests focused and add tests for behaviour changes. The NTLM server is faked in
  `fakeserver_test.go`: no real infrastructure is needed to run the tests.
- Anything that parses data sent by the server must stay fuzz-safe: bounds are checked, nothing panics.
- Never commit credentials, certificates or keys. Use neutral names (`corp.example`) in tests and docs.
- Update `CHANGELOG.md` under *Unreleased* and the documentation when behaviour changes.
- Commit messages: short imperative summary (`Add X`, `Fix Y`).

## Reporting bugs

Include the Go version, the server (IIS version, Extended Protection setting) and the `Debug` trace of the
failing exchange. For security issues, see [SECURITY.md](SECURITY.md).
