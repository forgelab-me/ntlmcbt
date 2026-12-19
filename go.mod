module github.com/forgelab-me/ntlmcbt

go 1.25.0

// golang.org/x/crypto is pinned: recent versions require Go >= 1.26.
// Only the md4 package is used (NT hash).
require golang.org/x/crypto v0.52.0
