package ntlmcbt

// Channel binding "tls-server-end-point" (RFC 5929 §4) for NTLM (MsvAvChannelBindings).

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
)

// ChannelBindingToken computes the value to put in the MsvAvChannelBindings AV_PAIR for a TLS server
// presenting the leaf certificate cert: the MD5 of the GSS channel bindings structure (RFC 2744) whose
// application data is "tls-server-end-point:" followed by the certificate hash (RFC 5929 §4.1).
//
// It is exported for people who build their own NTLM client (LDAPS, WinRM, etc.).
func ChannelBindingToken(cert *x509.Certificate) [16]byte {
	return cbtFromEndPointHash(endPointHash(cert))
}

// endPointHash returns the hash of the server certificate as RFC 5929 §4.1 defines it: the hash algorithm of
// the certificate signature, replaced by SHA-256 when it is MD5 or SHA-1 (or absent, as with Ed25519).
func endPointHash(c *x509.Certificate) []byte {
	switch c.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h := sha512.Sum384(c.Raw)
		return h[:]
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h := sha512.Sum512(c.Raw)
		return h[:]
	}
	h := sha256.Sum256(c.Raw)
	return h[:]
}

// cbtFromEndPointHash returns the MD5 of the GSS channel bindings structure (4 empty address fields, then the
// application data "tls-server-end-point:<hash>" preceded by its length).
func cbtFromEndPointHash(hash []byte) [16]byte {
	app := append([]byte("tls-server-end-point:"), hash...)
	buf := make([]byte, 16, 20+len(app))
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(app)))
	buf = append(buf, app...)
	return md5.Sum(buf)
}
