// Command certsrv submits a certificate request (PEM CSR) to the Web Enrollment (/certsrv) of an AD CS
// authority whose IIS requires Extended Protection (EPA "Required", the Windows Server 2025 default), then
// prints the issued certificate.
//
// Usage:
//
//	export ADCS_PASSWORD='...'
//	go run ./examples/certsrv -url https://ca.corp.example -user 'CORP\svc-enroll' \
//	    -template WebServer -csr request.csr.pem -ca-bundle corp-root.pem > cert.pem
//
// Only the NTLM handshake (package ntlmcbt) has been validated against a real IIS; the dialogue with the
// /certsrv pages below follows the observed behaviour of the Web Enrollment and may vary with the version and
// configuration of the authority (in particular if the template requires CA manager approval).
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/forgelab-me/ntlmcbt"
)

func main() {
	var (
		caURL    = flag.String("url", "", "base URL of the authority, for example https://ca.corp.example")
		user     = flag.String("user", "", `account: DOMAIN\user or UPN (password in ADCS_PASSWORD)`)
		template = flag.String("template", "WebServer", "certificate template name")
		csrFile  = flag.String("csr", "", "CSR file in PEM format")
		bundle   = flag.String("ca-bundle", "", "trusted roots in PEM format (default: system store)")
		debug    = flag.Bool("debug", false, "trace the handshake on stderr (no secret)")
	)
	flag.Parse()
	if *caURL == "" || *user == "" || *csrFile == "" || os.Getenv("ADCS_PASSWORD") == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*caURL, *user, *template, *csrFile, *bundle, *debug); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(caURL, user, template, csrFile, bundle string, debug bool) error {
	base, err := url.Parse(caURL)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" {
		return fmt.Errorf("-url must be a valid https URL")
	}
	csr, err := os.ReadFile(csrFile)
	if err != nil {
		return err
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if bundle != "" {
		pem, err := os.ReadFile(bundle)
		if err != nil {
			return err
		}
		tlsCfg.RootCAs = x509.NewCertPool()
		if !tlsCfg.RootCAs.AppendCertsFromPEM(pem) {
			return fmt.Errorf("no certificate in %s", bundle)
		}
	}
	tr := &ntlmcbt.Transport{
		Base:         &http.Transport{TLSClientConfig: tlsCfg},
		Username:     user,
		Password:     os.Getenv("ADCS_PASSWORD"),
		AllowedHosts: []string{base.Hostname()},
	}
	if debug {
		tr.Debug = os.Stderr
	}
	client := &http.Client{Transport: tr, Timeout: time.Minute}

	form := url.Values{
		"Mode":             {"newreq"},
		"CertRequest":      {string(csr)},
		"CertAttrib":       {"CertificateTemplate:" + template},
		"TargetStoreFlags": {"0"},
		"SaveCert":         {"yes"},
	}
	resp, err := client.PostForm(base.JoinPath("/certsrv/certfnsh.asp").String(), form)
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("submission refused: HTTP %d (401: credentials or Extended Protection, see -debug)", resp.StatusCode)
	}
	m := regexp.MustCompile(`certnew\.cer\?ReqID=(\d+)`).FindSubmatch(page)
	if m == nil {
		return fmt.Errorf("no certificate issued (request pending approval, or refused by the template)")
	}

	resp, err = client.Get(base.JoinPath("/certsrv/certnew.cer").String() + "?ReqID=" + string(m[1]) + "&Enc=b64")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	pemCert, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(pemCert), "BEGIN CERTIFICATE") {
		return fmt.Errorf("certificate download: HTTP %d", resp.StatusCode)
	}
	_, err = os.Stdout.Write(pemCert)
	return err
}
