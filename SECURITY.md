# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private vulnerability
reporting: *Security* tab → *Report a vulnerability* on
[forgelab-me/ntlmcbt](https://github.com/forgelab-me/ntlmcbt/security/advisories/new).

Include the version, a description of the impact and steps to reproduce. You will get an answer as soon as
possible, and credit in the release notes if you wish.

## Scope and design notes

ntlmcbt handles passwords and NTLM material, so please keep these points in mind when reporting or using it:

- NTLM is weak by design (MD4, MD5, HMAC-MD5, no server authentication) and deprecated. Prefer Kerberos when
  the server allows it.
- Always validate the server certificate: channel binding only protects an authenticated TLS connection.
- Set `Transport.AllowedHosts` so that a redirect cannot make the client answer an NTLM challenge from another
  host (the response can be cracked offline).
- The `Debug` trace never contains a password, user name, token, query string or body. Report any case where it
  does.
- Never include credentials or tokens in an issue or a log excerpt.
