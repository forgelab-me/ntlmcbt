package ntlmcbt_test

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/forgelab-me/ntlmcbt"
)

// These examples are compiled by "go test" but not run (there is no "Output" block: they need a real
// server).

// Minimal case: an http.Client whose transport negotiates NTLMv2 with channel binding.
func ExampleTransport() {
	client := &http.Client{
		Transport: &ntlmcbt.Transport{
			Username: `CORP\svc-enroll`, // or a UPN: svc-enroll@corp.example
			Password: os.Getenv("NTLM_PASSWORD"),
		},
		Timeout: 30 * time.Second,
	}
	resp, err := client.Get("https://intranet.corp.example/")
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	defer resp.Body.Close()
	fmt.Println(resp.Status)
}

// Web Enrollment (/certsrv) of an AD CS authority on Windows Server 2025, whose IIS requires Extended
// Protection (EPA "Required"). Without channel binding IIS answers 401 and logs sc-win32-status
// 3221226331 (STATUS_BAD_BINDINGS); with this transport the authentication succeeds.
//
// The authority is usually signed by an internal PKI: trust its root through Base.TLSClientConfig, never
// by disabling verification (channel binding would lose its point).
func ExampleTransport_adcsCertsrv() {
	roots := x509.NewCertPool() // add the internal root here: roots.AppendCertsFromPEM(pemRoot)

	client := &http.Client{
		Transport: &ntlmcbt.Transport{
			Base:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
			Username: `CORP\svc-enroll`,
			Password: os.Getenv("ADCS_PASSWORD"),
			// The host name in the URL must be the one in the server's HTTP/<name> SPN; otherwise set SPN.
			AllowedHosts: []string{"ca.corp.example"}, // never NTLM to another host (redirects)
			MaxConns:     4,
		},
		Timeout: time.Minute,
	}
	resp, err := client.Get("https://ca.corp.example/certsrv/certcarc.asp")
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	fmt.Println(resp.Status)
}

// Diagnosing a handshake: Debug receives one line per exchange, with no secret.
func ExampleTransport_debug() {
	client := &http.Client{Transport: &ntlmcbt.Transport{
		Username: `CORP\svc-enroll`,
		Password: os.Getenv("NTLM_PASSWORD"),
		Debug:    os.Stderr,
	}}
	resp, err := client.Get("https://ca.corp.example/certsrv/")
	if err != nil {
		return
	}
	resp.Body.Close()
	// Typical output (on stderr):
	//   lane=1  GET /certsrv/  [sent: NTLM/NEGOTIATE]  -> HTTP 401  offered: [Negotiate NTLM(+token)]  TLS 1.2
	//   lane=1  NTLM: channel-binding=true MIC=true
	//   lane=1  GET /certsrv/  [sent: NTLM/AUTHENTICATE]  -> HTTP 200  offered: []  TLS 1.2
}

// ChannelBindingToken is for plugging channel binding into another NTLM client.
func ExampleChannelBindingToken() {
	conn, err := tls.Dial("tcp", "ca.corp.example:443", &tls.Config{MinVersion: tls.VersionTLS12})
	if err != nil {
		return
	}
	defer conn.Close()
	leaf := conn.ConnectionState().PeerCertificates[0]
	token := ntlmcbt.ChannelBindingToken(leaf) // value of the MsvAvChannelBindings AV_PAIR (16 bytes)
	fmt.Printf("%x\n", token)
}
