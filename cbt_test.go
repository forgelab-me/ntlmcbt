package ntlmcbt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// selfSigned builds a self-signed server certificate with the requested signature algorithm.
func selfSigned(t testing.TB, key crypto.Signer, alg x509.SignatureAlgorithm) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "ntlmcbt test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		SignatureAlgorithm:    alg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func ecKey(t testing.TB, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sum256(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
func sum384(b []byte) []byte { h := sha512.Sum384(b); return h[:] }
func sum512(b []byte) []byte { h := sha512.Sum512(b); return h[:] }

type certCase struct {
	name   string
	key    func(testing.TB) crypto.Signer
	alg    x509.SignatureAlgorithm
	hashOf func([]byte) []byte
}

// RFC 5929 §4.1: hash of the certificate's signature algorithm, SHA-256 for MD5/SHA-1 (or no hash).
var certCases = []certCase{
	{"ECDSA-SHA256", func(t testing.TB) crypto.Signer { return ecKey(t, elliptic.P256()) }, x509.ECDSAWithSHA256, sum256},
	{"ECDSA-SHA384", func(t testing.TB) crypto.Signer { return ecKey(t, elliptic.P384()) }, x509.ECDSAWithSHA384, sum384},
	{"ECDSA-SHA512", func(t testing.TB) crypto.Signer { return ecKey(t, elliptic.P521()) }, x509.ECDSAWithSHA512, sum512},
	{"RSA-SHA256", func(t testing.TB) crypto.Signer { return rsaKey(t) }, x509.SHA256WithRSA, sum256},
	{"RSA-SHA384", func(t testing.TB) crypto.Signer { return rsaKey(t) }, x509.SHA384WithRSA, sum384},
	{"RSA-SHA512", func(t testing.TB) crypto.Signer { return rsaKey(t) }, x509.SHA512WithRSA, sum512},
	{"RSAPSS-SHA384", func(t testing.TB) crypto.Signer { return rsaKey(t) }, x509.SHA384WithRSAPSS, sum384},
	{"RSAPSS-SHA512", func(t testing.TB) crypto.Signer { return rsaKey(t) }, x509.SHA512WithRSAPSS, sum512},
	{"Ed25519 (SHA-256 fallback)", func(t testing.TB) crypto.Signer {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}, x509.PureEd25519, sum256},
}

func TestEndPointHashFollowsSignatureAlgorithm(t *testing.T) {
	for _, c := range certCases {
		t.Run(c.name, func(t *testing.T) {
			cert := selfSigned(t, c.key(t), c.alg)
			parsed, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if parsed.SignatureAlgorithm != c.alg {
				t.Fatalf("signature algorithm = %v, want %v", parsed.SignatureAlgorithm, c.alg)
			}
			want := c.hashOf(parsed.Raw)
			if got := endPointHash(parsed); string(got) != string(want) {
				t.Fatalf("hash = %x, want %x", got, want)
			}
			if got, want := ChannelBindingToken(parsed), cbtFromEndPointHash(want); got != want {
				t.Fatalf("ChannelBindingToken = %x, want %x", got, want)
			}
		})
	}
}

// Go no longer signs with SHA-1/MD5: the fallback is checked on a hand-built certificate.
func TestEndPointHashSHA1Fallback(t *testing.T) {
	raw := []byte("certificat factice")
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.MD5WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1, x509.PureEd25519, x509.UnknownSignatureAlgorithm} {
		c := &x509.Certificate{Raw: raw, SignatureAlgorithm: alg}
		if got := endPointHash(c); string(got) != string(sum256(raw)) {
			t.Errorf("%v: want SHA-256 fallback", alg)
		}
	}
}

// Hashes of different lengths give different tokens (no silent truncation).
func TestChannelBindingTokenDependsOnHash(t *testing.T) {
	a := cbtFromEndPointHash(sum256([]byte("x")))
	b := cbtFromEndPointHash(sum384([]byte("x")))
	c := cbtFromEndPointHash(sum512([]byte("x")))
	if a == b || b == c || a == c {
		t.Fatal("identical tokens for different hashes")
	}
}
