# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-03

### Added

- First release: `Transport`, an `http.RoundTripper` that authenticates with NTLMv2 (MIC, or LMv2 when the
  server sends no timestamp) and `tls-server-end-point` channel binding (RFC 5929), as required by IIS
  Extended Protection "Required" (`sc-win32-status 3221226331`, STATUS_BAD_BINDINGS).
- One dedicated connection per request ("lanes"), checked with `httptrace`, so the three handshake steps never
  leave on different connections under concurrent use; authenticated lanes are reused. `MaxConns`,
  `AllowedHosts`, `SPN`, `Domain`, `Workstation` and a secret-free `Debug` trace.
- `ChannelBindingToken(cert)` for use with other NTLM clients.
- `DOMAIN\user` and UPN identities, Unicode names and passwords.
- Tests: MS-NLMP §4.2.4 vectors, an independent channel-binding value, a fake NTLM server, SHA-256/384/512
  certificates, concurrency under `-race`, cancellation, and three fuzz targets.
- `examples/certsrv`: submit a CSR to the AD CS Web Enrollment.
