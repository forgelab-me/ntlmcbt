// Package ntlmcbt provides NTLMv2 authentication for the net/http client: Transport is an
// http.RoundTripper that answers "WWW-Authenticate: NTLM" challenges, with MIC and TLS channel binding
// (Extended Protection for Authentication, EPA), and is safe to use concurrently.
//
// # Channel binding
//
// A server that enforces Extended Protection (for example IIS with "Required") rejects any NTLM proof that
// does not contain a hash of its TLS certificate (MsvAvChannelBindings, the "tls-server-end-point" type of
// RFC 5929). Transport adds it automatically over TLS. A client without it gets a 401, and the IIS log shows
// sc-win32-status 3221226331 (0xC000035B, STATUS_BAD_BINDINGS).
//
// # Usage
//
// Transport is an http.RoundTripper:
//
//	client := &http.Client{Transport: &ntlmcbt.Transport{
//		Username: `CORP\alice`, // or a UPN: alice@corp.example
//		Password: password,
//	}}
//	resp, err := client.Get("https://intranet.corp.example/")
//
// NTLM authenticates a TCP connection, not a request: Transport manages "lanes" (one dedicated connection
// each, one request at a time) so that the three-step handshake stays on the same connection, even with
// concurrent requests. See the Transport type.
//
// # Covered
//
//   - NTLMv2 with MIC (server sending a MsvAvTimestamp) or LMv2 (without);
//   - tls-server-end-point channel binding (hash chosen from the certificate's signature algorithm);
//   - SPN (MsvAvTargetName), DOMAIN\user and UPN, Unicode names and passwords;
//   - HTTP/1.1 over TLS or in clear (without TLS there is no channel binding).
//
// # Not covered
//
//   - NTLMv1 and LM: never used;
//   - signing and sealing;
//   - Kerberos and the SPNEGO "Negotiate" envelope: the server must offer the "NTLM" scheme (IIS does by
//     default next to "Negotiate");
//   - HTTP/2 (disabled: NTLM does not apply to it);
//   - "tls-exporter" channel binding (RFC 9266);
//   - NTLM authentication to a proxy (Proxy-Authorization).
//
// # Warning
//
// NTLM is weak by design (MD4, MD5, HMAC-MD5, no server authentication) and deprecated by Microsoft. This
// package exists to interoperate with servers that only offer NTLM. Prefer Kerberos when possible, always
// validate the server certificate (channel binding only makes sense over an authenticated TLS connection),
// and restrict the target hosts with Transport.AllowedHosts.
package ntlmcbt
