package ntlmcbt

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTransportDoesChannelBindingHandshake(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	c := f.client(f.transport())

	for _, tc := range []struct{ method, body string }{{"GET", ""}, {"POST", "csr-data"}} {
		code, body := f.do(t, c, tc.method, "/certsrv/x.asp", tc.body)
		if code != 200 || body != "ok:"+tc.body {
			t.Fatalf("%s: HTTP %d %q", tc.method, code, body)
		}
	}
	s := f.stats()
	if s.orphans != 0 || len(s.refusals) != 0 {
		t.Fatalf("orphans=%d refusals=%v", s.orphans, s.refusals)
	}
	if s.successes != 1 || s.served != 2 {
		t.Fatalf("authentications=%d (1 expected: the authenticated connection is reused), 200 responses=%d", s.successes, s.served)
	}
	if len(s.sawCBT) != 1 || !s.sawCBT[0] || !s.sawMIC[0] {
		t.Fatalf("CBT=%v MIC=%v", s.sawCBT, s.sawMIC)
	}
}

func TestTransportWrongPasswordIsRejected(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	tr := f.transport()
	tr.Password = "mauvais"
	code, _ := f.do(t, f.client(tr), "GET", "/", "")
	if code != http.StatusUnauthorized {
		t.Fatalf("HTTP %d, want 401", code)
	}
	if s := f.stats(); s.successes != 0 || len(s.refusals) != 1 {
		t.Fatalf("%+v", s)
	}
}

// A server that requires channel binding refuses a client that does not send it: proof that the test discriminates.
func TestFakeServerRejectsMissingChannelBinding(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	tr := f.transport()
	// A client without CBT: replay the handshake by hand with a nil channelBinding.
	ti := buildAV([]avPair{{2, utf16le("LAB")}, {7, filetime(time.Now())}})
	neg, chal := ntlmNegotiate(), makeChallenge(ti)
	flags, sc, tinfo, _ := parseChallenge(chal)
	msg, err := buildAuthenticate(authParams{
		user: "svc", domain: "LAB", workstation: "W", password: tr.Password,
		negotiate: neg, challenge: chal, flags: flags, serverChallenge: sc, targetInfo: tinfo,
		spn: "HTTP/127.0.0.1", clientChallenge: make([]byte, 8), now: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h := f.opts.hashOf(f.srv.Certificate().Raw)
	if problem, _ := checkAuthenticate(msg, neg, chal, wantAuth{user: "svc", domain: "LAB", password: tr.Password, cbt: h}); !strings.Contains(problem, "channel binding") {
		t.Fatalf("problem = %q", problem)
	}
}

func TestTransportPassesThroughWhenServerDoesNotAskNTLM(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	tr := &Transport{Base: srv.Client().Transport.(*http.Transport), Username: "u", Password: "p"}
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("HTTP %d", resp.StatusCode)
	}
}

func TestTransportPublicResourceIsNotAuthenticated(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits++
		mu.Unlock()
		fmt.Fprintf(w, "public:%s", b)
	}))
	defer srv.Close()
	tr := &Transport{Base: srv.Client().Transport.(*http.Transport), Username: "u", Password: "p"}
	c := &http.Client{Transport: tr}
	// A POST to a public resource must be executed exactly once, with its real body.
	resp, err := c.Post(srv.URL, "text/plain", strings.NewReader("données"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "public:données" || hits != 1 {
		t.Fatalf("response %q, executions %d", b, hits)
	}
}

func TestTransportWithoutCredentials(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	tr := f.transport()
	tr.Username = ""
	_, err := f.client(tr).Get(f.srv.URL)
	if !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("err = %v", err)
	}
}

func TestTransportUnsupportedScheme(t *testing.T) {
	tr := &Transport{Username: "u"}
	req, _ := http.NewRequest("GET", "ftp://example.com/", nil)
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("ftp scheme accepted")
	}
}

// --- identity forms --------------------------------------------------------------------------

func TestTransportIdentityForms(t *testing.T) {
	cases := []struct {
		name               string
		wireUser, wireDom  string
		username, domainFl string
		password           string
	}{
		{"DOMAINE\\utilisateur", "svc", "LAB", `LAB\svc`, "", "P@ssw0rd!"},
		{"UPN", "svc@lab.test", "", "svc@lab.test", "", "P@ssw0rd!"},
		{"champ Domain", "svc", "LAB", "svc", "LAB", "P@ssw0rd!"},
		{"the domain in the name wins", "svc", "LAB", `LAB\svc`, "AUTRE", "P@ssw0rd!"},
		{"non ASCII", "sérvice-é", "LABÉ", `LABÉ\sérvice-é`, "", "pässwörd-€-日本語-😀"},
		{"password with special characters", "svc", "LAB", `LAB\svc`, "", `"; DROP TABLE – \ ' é`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeNTLM(t, fakeOpts{user: c.wireUser, domain: c.wireDom, password: c.password})
			tr := &Transport{Base: f.srv.Client().Transport.(*http.Transport), Username: c.username, Domain: c.domainFl, Password: c.password}
			code, _ := f.do(t, f.client(tr), "GET", "/", "")
			if code != 200 {
				t.Fatalf("HTTP %d, refusals: %v", code, f.stats().refusals)
			}
		})
	}
}

func TestTransportSPNOverride(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{spn: "HTTP/ca.lab.test"})
	tr := f.transport()
	if code, _ := f.do(t, f.client(tr), "GET", "/", ""); code != http.StatusUnauthorized {
		t.Fatalf("without an explicit SPN, HTTP %d (want 401: the host is 127.0.0.1)", code)
	}
	tr2 := f.transport()
	tr2.SPN = "HTTP/ca.lab.test"
	if code, _ := f.do(t, f.client(tr2), "GET", "/", ""); code != 200 {
		t.Fatalf("with an explicit SPN, HTTP %d", code)
	}
}

// --- protocol variants ---------------------------------------------------------------------

func TestTransportLMv2BranchWithoutServerTimestamp(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{noTimestamp: true})
	code, body := f.do(t, f.client(f.transport()), "POST", "/", "x")
	if code != 200 || body != "ok:x" {
		t.Fatalf("HTTP %d %q refusals: %v", code, body, f.stats().refusals)
	}
	if s := f.stats(); s.sawMIC[0] {
		t.Fatal("MIC announced without a server timestamp")
	}
}

func TestTransportNoChannelBindingWithoutTLS(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{plainHTTP: true})
	code, _ := f.do(t, f.client(f.transport()), "GET", "/", "")
	if code != 200 {
		t.Fatalf("HTTP %d refusals: %v", code, f.stats().refusals)
	}
	if s := f.stats(); len(s.sawCBT) != 1 || s.sawCBT[0] {
		t.Fatalf("channel binding sent without TLS: %v", s.sawCBT)
	}
}

// The server certificate is signed with SHA-384 / SHA-512: the CBT must use the matching hash.
func TestTransportChannelBindingHashFollowsServerCertificate(t *testing.T) {
	for _, c := range certCases {
		if c.alg != x509.ECDSAWithSHA384 && c.alg != x509.ECDSAWithSHA512 && c.alg != x509.SHA384WithRSA && c.alg != x509.PureEd25519 {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			cert := selfSigned(t, c.key(t), c.alg)
			f := newFakeNTLM(t, fakeOpts{cert: &cert, hashOf: c.hashOf})
			code, _ := f.do(t, f.client(f.transport()), "GET", "/", "")
			if code != 200 {
				t.Fatalf("HTTP %d refusals: %v", code, f.stats().refusals)
			}
			// and the server really expects that hash: with another hash, authentication is refused.
			wrong := c.hashOf
			if c.alg == x509.ECDSAWithSHA384 || c.alg == x509.SHA384WithRSA {
				wrong = sum256
			} else {
				wrong = sum384
			}
			cert2 := selfSigned(t, c.key(t), c.alg)
			g := newFakeNTLM(t, fakeOpts{cert: &cert2, hashOf: wrong})
			if code, _ := g.do(t, g.client(g.transport()), "GET", "/", ""); code != http.StatusUnauthorized {
				t.Fatalf("a wrong hash was accepted (HTTP %d)", code)
			}
		})
	}
}

func TestTransportP384CertificateEndToEnd(t *testing.T) {
	cert := selfSigned(t, ecKey(t, elliptic.P384()), x509.ECDSAWithSHA384)
	f := newFakeNTLM(t, fakeOpts{cert: &cert, hashOf: sum384})
	if code, _ := f.do(t, f.client(f.transport()), "GET", "/", ""); code != 200 {
		t.Fatalf("HTTP %d", code)
	}
}

// --- TCP connection ------------------------------------------------------------------------------

func TestTransportReusesAuthenticatedConnection(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	c := f.client(f.transport())
	for i := 0; i < 5; i++ {
		if code, _ := f.do(t, c, "GET", "/", ""); code != 200 {
			t.Fatalf("request %d: HTTP %d", i, code)
		}
	}
	if s := f.stats(); s.handshakes != 1 || s.served != 5 || s.maxOpen != 1 {
		t.Fatalf("%+v", s)
	}
}

// Server that only authenticates one request at a time (authPersistSingleRequest): every request renegotiates.
func TestTransportRenegotiatesWhenServerForgetsAuthentication(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{forgetAuth: true})
	c := f.client(f.transport())
	for i := 0; i < 3; i++ {
		if code, body := f.do(t, c, "POST", "/", fmt.Sprintf("n%d", i)); code != 200 || body != fmt.Sprintf("ok:n%d", i) {
			t.Fatalf("request %d: HTTP %d %q refusals=%v", i, code, body, f.stats().refusals)
		}
	}
	if s := f.stats(); s.handshakes != 3 || s.orphans != 0 {
		t.Fatalf("%+v", s)
	}
}

// The server closes the connection after the CHALLENGE: step 3 cannot go out on the right connection.
func TestTransportDetectsConnectionChange(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{closeAfterChallenge: true})
	c := f.client(f.transport())
	req, _ := http.NewRequest("GET", f.srv.URL, nil)
	resp, err := c.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("a handshake over two different connections succeeded")
	}
	if !errors.Is(err, ErrConnectionChanged) {
		t.Fatalf("err = %v", err)
	}
	if s := f.stats(); s.successes != 0 {
		t.Fatalf("%+v", s)
	}
}

// --- concurrency --------------------------------------------------------------------------------

// NTLM authenticates the connection: with concurrent requests, the 3 steps of each must stay on the same
// connection. The server sleeps between steps to provoke interleaving.
func TestTransportConcurrentRequestsKeepHandshakesOnOneConnection(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{stepDelay: 3 * time.Millisecond})
	tr := f.transport()
	c := f.client(tr)

	const workers, perWorker = 16, 6
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				method, body := "GET", ""
				if (w+i)%2 == 0 {
					method, body = "POST", fmt.Sprintf("w%d-i%d", w, i)
				}
				var rdr io.Reader
				if body != "" {
					rdr = strings.NewReader(body)
				}
				req, _ := http.NewRequest(method, f.srv.URL+"/certsrv/x", rdr)
				resp, err := c.Do(req)
				if err != nil {
					errs <- err
					return
				}
				got, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 || string(got) != "ok:"+body {
					errs <- fmt.Errorf("w%d i%d: HTTP %d %q", w, i, resp.StatusCode, got)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	s := f.stats()
	if s.orphans != 0 || len(s.refusals) != 0 {
		t.Fatalf("interleaved steps: orphans=%d refusals=%v", s.orphans, s.refusals)
	}
	if s.served != workers*perWorker {
		t.Fatalf("200 responses = %d, want %d", s.served, workers*perWorker)
	}
	if s.handshakes > workers || s.handshakes != s.successes {
		t.Fatalf("handshakes = %d (want ≤ %d lanes), successes = %d", s.handshakes, workers, s.successes)
	}
}

func TestTransportMaxConnsBoundsConnections(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{stepDelay: 2 * time.Millisecond})
	tr := f.transport()
	tr.MaxConns = 2
	c := f.client(tr)

	var wg sync.WaitGroup
	for w := 0; w < 10; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 3; i++ {
				if code, _ := f.do(t, c, "GET", "/", ""); code != 200 {
					t.Errorf("HTTP %d", code)
				}
			}
		}()
	}
	wg.Wait()
	if s := f.stats(); s.maxOpen > 2 || s.served != 30 {
		t.Fatalf("max simultaneous connections = %d (want ≤ 2), responses = %d", s.maxOpen, s.served)
	}
}

// --- cancellation ---------------------------------------------------------------------------------

func TestTransportContextCancelDuringHandshake(t *testing.T) {
	block := make(chan struct{})
	f := newFakeNTLM(t, fakeOpts{block: block})
	tr := f.transport()
	c := f.client(tr)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", f.srv.URL, nil)
	start := time.Now()
	resp, err := c.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("the cancelled request succeeded")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("cancellation too slow: %v", d)
	}

	// The lane is not poisoned: a following request succeeds.
	close(block)
	if code, _ := f.do(t, c, "GET", "/", ""); code != 200 {
		t.Fatalf("request after cancellation: HTTP %d refusals=%v", code, f.stats().refusals)
	}
}

func TestTransportContextCancelWhileWaitingForConnection(t *testing.T) {
	block := make(chan struct{})
	f := newFakeNTLM(t, fakeOpts{block: block})
	tr := f.transport()
	tr.MaxConns = 1
	c := f.client(tr)

	first := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest("GET", f.srv.URL, nil)
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		first <- err
	}()
	// wait until the first request holds the lane
	deadline := time.Now().Add(3 * time.Second)
	for f.stats().handshakes == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", f.srv.URL, nil)
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("the second request should have waited, then timed out")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	close(block)
	if err := <-first; err != nil {
		t.Fatalf("first request: %v", err)
	}
}

// --- allowed hosts, bodies, debug --------------------------------------------------------------

func TestTransportAllowedHosts(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	tr := f.transport()
	tr.AllowedHosts = []string{"autre.example.com"}
	if code, _ := f.do(t, f.client(tr), "GET", "/", ""); code != http.StatusUnauthorized {
		t.Fatalf("HTTP %d", code)
	}
	if s := f.stats(); s.handshakes != 0 || s.authHeaders != 0 {
		t.Fatalf("NTLM applied to a host that is not allowed: %+v", s)
	}

	tr2 := f.transport()
	tr2.AllowedHosts = []string{strings.TrimPrefix(f.srv.URL, "https://")} // host:port, case-insensitive
	if code, _ := f.do(t, f.client(tr2), "GET", "/", ""); code != 200 {
		t.Fatalf("HTTP %d", code)
	}
}

// A non-replayable request body (any io.Reader) is sent once, in full, at the final step.
func TestTransportBodyIsReplayedForTheFinalStep(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	c := f.client(f.transport())
	payload := strings.Repeat("CSR-", 100_000) // 400 KB
	req, _ := http.NewRequest("POST", f.srv.URL+"/certsrv/certfnsh.asp", io.NopCloser(strings.NewReader(payload)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(got, []byte("ok:"+payload)) {
		t.Fatalf("HTTP %d, %d bytes received (want %d)", resp.StatusCode, len(got), len(payload)+3)
	}
	if resp.Request != req {
		t.Fatal("resp.Request should be the caller's request")
	}
	if got := resp.Request.Header.Get("Authorization"); got != "" {
		t.Fatalf("the response exposes the Authorization header: %q", got)
	}
}

func TestTransportDebugOutputHasNoSecrets(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	var out bytes.Buffer
	tr := f.transport()
	tr.Debug = &out
	c := f.client(tr)
	req, _ := http.NewRequest("POST", f.srv.URL+"/certsrv/x?token=SECRETQUERY", strings.NewReader("body-secret"))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	log := out.String()
	for _, secret := range []string{tr.Password, "svc", "LAB", "SECRETQUERY", "body-secret", "TlRMTVNT" /* base64 of "NTLMSSP" */} {
		if strings.Contains(log, secret) {
			t.Errorf("the trace contains %q:\n%s", secret, log)
		}
	}
	for _, want := range []string{"NTLM/NEGOTIATE", "NTLM/AUTHENTICATE", "channel-binding=true", "MIC=true", "HTTP 200"} {
		if !strings.Contains(log, want) {
			t.Errorf("the trace does not contain %q:\n%s", want, log)
		}
	}
}

func TestTransportCloseIdleConnections(t *testing.T) {
	f := newFakeNTLM(t, fakeOpts{})
	tr := f.transport()
	c := f.client(tr)
	f.do(t, c, "GET", "/", "")
	tr.CloseIdleConnections()
	if code, _ := f.do(t, c, "GET", "/", ""); code != 200 {
		t.Fatalf("HTTP %d", code)
	}
	if s := f.stats(); s.handshakes != 2 {
		t.Fatalf("renegotiation expected after CloseIdleConnections: %+v", s)
	}
}

func TestTransportInvalidChallenge(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", "NTLM !!!pas-du-base64")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	tr := &Transport{Base: srv.Client().Transport.(*http.Transport), Username: "u", Password: "p"}
	_, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("err = %v", err)
	}
}
