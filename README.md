# ntlmcbt

[![Tests](https://github.com/forgelab-me/ntlmcbt/actions/workflows/tests.yml/badge.svg)](https://github.com/forgelab-me/ntlmcbt/actions/workflows/tests.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/forgelab-me/ntlmcbt.svg)](https://pkg.go.dev/github.com/forgelab-me/ntlmcbt)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

🇬🇧 English · 🇫🇷 [Français](README.fr.md)

NTLMv2 authentication for Go's `net/http` client. `ntlmcbt.Transport` is an `http.RoundTripper` that answers
`WWW-Authenticate: NTLM` challenges, with MIC and TLS channel binding, and is safe to use concurrently.

## Features

- **NTLMv2** with **MIC**, or **LMv2** when the server sends no timestamp.
- **Channel binding** (`tls-server-end-point`, [RFC 5929](https://www.rfc-editor.org/rfc/rfc5929)): required by
  servers with Extended Protection (EPA) set to "Required", such as IIS.
- **Safe under concurrency**: NTLM authenticates a TCP connection, and the transport guarantees the handshake
  stays on one (see [Concurrency](#concurrency)).
- `DOMAIN\user` and UPN identities, SPN, Unicode names and passwords.
- Credentials sent only to the hosts you allow, request bodies replayed, context cancellation, a debug trace
  with no secret.
- A single dependency (`golang.org/x/crypto/md4`).

## Install

```sh
go get github.com/forgelab-me/ntlmcbt
```

Go 1.24+. `golang.org/x/crypto` is pinned to **v0.31.0** (recent versions require Go 1.26+; the `md4` package
has not changed).

## Usage

```go
client := &http.Client{
    Transport: &ntlmcbt.Transport{
        Username: `CORP\alice`,                 // or a UPN: alice@corp.example
        Password: os.Getenv("NTLM_PASSWORD"),
    },
}
resp, err := client.Get("https://intranet.corp.example/")
```

With a private CA, a bounded number of connections, and NTLM restricted to one host:

```go
tr := &ntlmcbt.Transport{
    Base:         &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
    Username:     `CORP\alice`,
    Password:     os.Getenv("NTLM_PASSWORD"),
    AllowedHosts: []string{"intranet.corp.example"}, // NTLM only to this host, even across redirects
    MaxConns:     4,
}
client := &http.Client{Transport: tr, Timeout: time.Minute}
```

API examples are in [`example_test.go`](example_test.go) and on pkg.go.dev. A complete program that submits a
certificate request to an AD CS Web Enrollment is in [`examples/certsrv`](examples/certsrv/main.go).

### `Transport` fields

| Field | Purpose |
|---|---|
| `Base *http.Transport` | Configuration of the underlying transport (TLS, proxy, timeouts, `DialContext`...). Cloned per lane. `nil`: a clone of `http.DefaultTransport`. |
| `Username`, `Password` | `DOMAIN\user` or a UPN `user@domain.tld`. |
| `Domain` | Domain to use when `Username` has none (the domain of `DOMAIN\user` wins). |
| `Workstation` | Workstation name announced. Default: the machine's host name, upper-cased (it is sent to the server). |
| `SPN` | Service name (`MsvAvTargetName`). Default: `HTTP/<URL host>`. Set it when the URL goes through a DNS alias. |
| `AllowedHosts` | Restricts NTLM to these hosts (`host` or `host:port`); other requests go out unauthenticated. |
| `MaxConns` | Maximum number of simultaneous authenticated requests (hence connections). 0: unlimited. |
| `Debug io.Writer` | One line per exchange, **with no secret** (no password, user name, token, query string or body). |

Errors: `ErrNoCredentials`, `ErrConnectionChanged`, `ErrInvalidChallenge`. Other exports:
`Transport.CloseIdleConnections` and `ChannelBindingToken(cert) [16]byte` (to plug channel binding into another
NTLM client, for example over LDAPS).

## Channel binding

When the server enforces Extended Protection, an NTLM proof that does not contain a hash of the server's TLS
certificate is rejected: the `MsvAvChannelBindings` AV_PAIR ([MS-NLMP] §2.2.2.1), computed with the
`tls-server-end-point` binding type. On IIS this shows as:

```
sc-status 401   sc-win32-status 3221226331      # 0xC000035B = STATUS_BAD_BINDINGS
```

`Transport` adds the binding automatically over TLS: the hash is SHA-256, SHA-384 or SHA-512 depending on the
certificate's signature algorithm (SHA-256 for MD5, SHA-1 and Ed25519, RFC 5929 §4.1). Over plain HTTP there is
no binding. On IIS the setting is *Authentication → Windows Authentication → Advanced Settings → Extended
Protection* (Off / Accept / Required).

## Concurrency

NTLM binds the authentication to the **TCP connection**, not to the request: NEGOTIATE, CHALLENGE and
AUTHENTICATE must travel over the same connection. `Transport` therefore manages a set of **lanes**:

- a lane is an `http.Transport` cloned from `Base` and limited to **one** connection, used by **one request at a
  time**;
- `httptrace` **verifies** that step 3 leaves on the connection of step 1 (otherwise `ErrConnectionChanged`,
  after one retry);
- an authenticated lane is **reused** without renegotiating (if the server forgets the authentication, the
  handshake is replayed);
- concurrent requests use distinct lanes; `MaxConns` bounds their number;
- request bodies are read into memory so they can be replayed. A body is never sent with NEGOTIATE: the first
  request with a body on a lane serves as a probe, so a server that does not ask for NTLM runs it once, with
  its real body.

A `Transport` therefore opens as many TCP/TLS connections as there are simultaneous requests. HTTP/2 is disabled
on lanes (NTLM does not apply to it).

## Covered / not covered

Covered:

- NTLMv2 with MIC, or LMv2 without a server timestamp;
- `tls-server-end-point` channel binding;
- SPN (`MsvAvTargetName`), `DOMAIN\user` and UPN, Unicode names and passwords;
- context cancellation, concurrent requests, HTTP/1.1 over TLS or in clear.

Not covered:

- NTLMv1 / LM;
- signing / sealing;
- Kerberos and the SPNEGO envelope: the server must offer the `NTLM` scheme (IIS does next to `Negotiate`);
- `tls-exporter` channel binding ([RFC 9266](https://www.rfc-editor.org/rfc/rfc9266));
- NTLM authentication to a proxy (`Proxy-Authorization`);
- streaming request bodies (they are buffered in memory).

## Security

NTLM is weak by design (MD4, MD5, HMAC-MD5, no server authentication, relayable) and deprecated by Microsoft;
this module does not make it safe. Prefer Kerberos when possible.

- Always validate the server certificate: channel binding only makes sense over an authenticated TLS connection.
- Set `AllowedHosts`: a redirect to another host must not trigger an NTLM response, which can be cracked offline.
- The password is only kept in memory in `Transport.Password`; `Debug` never writes a secret.

## Troubleshooting

| Symptom | Lead |
|---|---|
| `401` on every request | Wrong password, user or domain; SPN different from `HTTP/<URL name>` (set `SPN`); clock; account not allowed on the site. Enable `Debug`. |
| `401` with `sc-win32-status 3221226331` | Channel binding missing or wrong: the URL must be **https**, and the certificate the client sees must be the one terminating TLS on the server (a reverse proxy that re-encrypts changes it). |
| `ErrConnectionChanged` | An intermediary closes the connection between two steps: NTLM cannot work through it without connection affinity. |
| Server only offers `Negotiate` | Enable the `NTLM` provider on the server (SPNEGO is not supported). |

## Tests

- official [MS-NLMP] §4.2.4 vectors (NTOWFv2, NTProofStr, SessionBaseKey);
- a channel binding value computed independently with `pyspnego`;
- a fake NTLM server that checks the NTLMv2/LMv2 proof, the MIC, the channel binding (SHA-256/384/512
  certificates, RSA, ECDSA, Ed25519), the SPN and connection affinity;
- concurrency (`-race`), cancellation, `MaxConns`, replayed bodies, no TLS, Unicode names;
- fuzzing of the parsers of untrusted server data: `FuzzParseChallenge`, `FuzzParseAV`, `FuzzNtlmToken`.

```sh
go test -race ./...
go test -run '^$' -fuzz '^FuzzParseChallenge$' -fuzztime 30s .
```

The tests run against a fake server; the module has not been tested against every server configuration.

## Licence

MIT — see [LICENSE](LICENSE).
