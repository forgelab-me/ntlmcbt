package ntlmcbt

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrNoCredentials is returned when Transport.Username is empty.
	ErrNoCredentials = errors.New("ntlmcbt: Transport.Username is empty")

	// ErrConnectionChanged is returned when the TCP connection changed between two steps of the NTLM
	// handshake (the challenge is only valid for the connection that received it). The Transport retries
	// once before returning it; if it persists, the server or an intermediary (proxy, load balancer) does
	// not keep the connection open.
	ErrConnectionChanged = errors.New("ntlmcbt: the TCP connection changed during the NTLM handshake")

	// ErrInvalidChallenge is returned when the server's NTLM CHALLENGE message cannot be parsed.
	ErrInvalidChallenge = errors.New("ntlmcbt: invalid NTLM CHALLENGE message")
)

const maxIdleLanesPerHost = 8

// Transport is an http.RoundTripper that authenticates requests with NTLMv2, MIC and channel binding
// (tls-server-end-point, RFC 5929). Its zero value is not useful: Username (and in practice Password) must
// be set. Fields must not be modified after the first request, and a Transport must not be copied after use
// (use a pointer).
//
// # Concurrency
//
// NTLM authenticates a TCP connection, not a request. Transport therefore manages a set of "lanes": each one
// owns an http.Transport limited to ONE connection and is used by one request at a time. The three
// handshake steps go through the same connection by construction (and the Transport checks it with
// httptrace). An authenticated lane is then reused for the following requests, without renegotiating.
// Concurrent requests therefore use distinct lanes (connections); MaxConns bounds their number.
//
// Request bodies are read into memory (they must be replayable).
type Transport struct {
	// Base provides the configuration of the underlying transport (TLS, proxy, timeouts, DialContext...). It
	// is cloned for each lane: changes made after the first request are ignored. nil means a clone of
	// http.DefaultTransport. HTTP/2 is disabled (NTLM does not apply to it) and keep-alive is forced.
	Base *http.Transport

	// Username is "DOMAIN\user" or a UPN "user@domain.tld".
	Username string
	// Password is the plain-text password.
	Password string
	// Domain is used when Username is not of the form DOMAIN\user (for example a short domain name with a
	// bare user name). The domain of "DOMAIN\user" takes precedence.
	Domain string
	// Workstation is the workstation name announced to the server. Defaults to the machine's host name, upper-cased.
	Workstation string
	// SPN is the service name announced (MsvAvTargetName). Defaults to "HTTP/<request host>", without the
	// port. Set it when the URL uses a DNS alias that differs from the name the SPN is registered under.
	SPN string

	// AllowedHosts restricts the hosts NTLM is applied to: "host" or "host:port" entries, case-insensitive.
	// Requests to any other host are passed to Base unchanged, without authentication. Empty: every host.
	// Recommended as soon as the client follows redirects.
	AllowedHosts []string

	// MaxConns bounds the number of simultaneous authenticated requests (hence connections); the next ones
	// wait for a free lane or for their context to be cancelled. 0: no limit.
	MaxConns int

	// Debug, when non-nil, receives one line per HTTP exchange: method, path, authentication scheme sent and
	// offered, status, TLS version, presence of channel binding and MIC. Never a password, a user name, a
	// token or a query string.
	Debug io.Writer

	initOnce    sync.Once
	template    *http.Transport
	sem         chan struct{}
	workstation string
	laneSeq     atomic.Uint64

	mu   sync.Mutex
	idle map[string][]*lane

	dbgMu sync.Mutex
}

// lane is a dedicated TCP connection (through an http.Transport limited to one connection).
// Only the request holding it ever touches it.
type lane struct {
	id     uint64
	rt     *http.Transport
	authed bool // the connection completed the NTLM handshake
	dead   bool // to be discarded instead of put back in the pool
}

var _ http.RoundTripper = (*Transport)(nil)

func laneTemplate(base *http.Transport) *http.Transport {
	var rt *http.Transport
	switch {
	case base != nil:
		rt = base.Clone()
	default:
		if d, ok := http.DefaultTransport.(*http.Transport); ok {
			rt = d.Clone()
		} else {
			rt = &http.Transport{Proxy: http.ProxyFromEnvironment}
		}
	}
	rt.MaxConnsPerHost = 1
	rt.MaxIdleConnsPerHost = 1
	rt.MaxIdleConns = 1
	rt.DisableKeepAlives = false
	rt.ForceAttemptHTTP2 = false
	rt.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{} // non-nil and empty: no HTTP/2
	if rt.TLSClientConfig != nil {
		protos := rt.TLSClientConfig.NextProtos[:0:0]
		for _, p := range rt.TLSClientConfig.NextProtos {
			if p != "h2" {
				protos = append(protos, p)
			}
		}
		rt.TLSClientConfig.NextProtos = protos
	}
	return rt
}

func (t *Transport) init() {
	t.initOnce.Do(func() {
		t.template = laneTemplate(t.Base)
		if t.MaxConns > 0 {
			t.sem = make(chan struct{}, t.MaxConns)
		}
		t.idle = map[string][]*lane{}
		t.workstation = t.Workstation
		if t.workstation == "" {
			h, _ := os.Hostname()
			t.workstation = strings.ToUpper(h)
		}
	})
}

func (t *Transport) plain() http.RoundTripper {
	if t.Base != nil {
		return t.Base
	}
	return http.DefaultTransport
}

func (t *Transport) hostAllowed(h, hostport string) bool {
	if len(t.AllowedHosts) == 0 {
		return true
	}
	for _, a := range t.AllowedHosts {
		if strings.EqualFold(a, h) || strings.EqualFold(a, hostport) {
			return true
		}
	}
	return false
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.init()
	closeBody := func() {
		if req.Body != nil {
			req.Body.Close()
		}
	}
	if t.Username == "" {
		closeBody()
		return nil, ErrNoCredentials
	}
	if req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
		closeBody()
		return nil, errors.New("ntlmcbt: unsupported URL scheme (http or https expected)")
	}
	if !t.hostAllowed(req.URL.Hostname(), req.URL.Host) {
		return t.plain().RoundTrip(req)
	}

	pl, err := readPayload(req)
	if err != nil {
		return nil, err
	}
	key := req.URL.Scheme + "://" + strings.ToLower(req.URL.Host)
	l, err := t.acquire(req.Context(), key)
	if err != nil {
		return nil, err
	}
	resp, err := t.exchange(l, req, pl)
	if err != nil {
		l.dead = true
		t.release(key, l)
		return nil, err
	}
	resp.Request = req // not the copy carrying the Authorization header
	resp.Body = &releaseBody{ReadCloser: resp.Body, release: func() { t.release(key, l) }}
	return resp, nil
}

// CloseIdleConnections closes idle connections (idle lanes), like http.Transport.
func (t *Transport) CloseIdleConnections() {
	t.mu.Lock()
	idle := t.idle
	t.idle = map[string][]*lane{}
	t.mu.Unlock()
	for _, ls := range idle {
		for _, l := range ls {
			l.rt.CloseIdleConnections()
		}
	}
	if c, ok := t.plain().(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// --- lane pool --------------------------------------------------------------------------

func (t *Transport) acquire(ctx context.Context, key string) (*lane, error) {
	if t.sem != nil {
		select {
		case t.sem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	t.mu.Lock()
	var l *lane
	if ls := t.idle[key]; len(ls) > 0 {
		l = ls[len(ls)-1]
		t.idle[key] = ls[:len(ls)-1]
	}
	t.mu.Unlock()
	if l == nil {
		l = &lane{id: t.laneSeq.Add(1), rt: t.template.Clone()}
	}
	return l, nil
}

func (t *Transport) release(key string, l *lane) {
	if !l.dead {
		t.mu.Lock()
		if len(t.idle[key]) < maxIdleLanesPerHost {
			t.idle[key] = append(t.idle[key], l)
			l = nil
		}
		t.mu.Unlock()
	}
	if l != nil { // dead lane or full pool
		l.rt.CloseIdleConnections()
	}
	if t.sem != nil {
		<-t.sem
	}
}

// releaseBody puts the lane back in the pool when the caller has finished reading the response.
type releaseBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *releaseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

// --- exchange --------------------------------------------------------------------------------

type payload struct {
	data    []byte
	present bool // the original request had a body
}

func readPayload(req *http.Request) (payload, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return payload{}, nil
	}
	data, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return payload{}, fmt.Errorf("ntlmcbt: reading the request body: %w", err)
	}
	return payload{data: data, present: true}, nil
}

// send sends a request on the lane. withBody=false replaces the body with an empty one (NEGOTIATE step).
func (l *lane) send(req *http.Request, pl payload, withBody bool, authorization string) (*http.Response, net.Conn, error) {
	var conn net.Conn
	ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { conn = i.Conn },
	})
	r := req.Clone(ctx)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	} else {
		r.Header.Del("Authorization")
	}
	if pl.present {
		if withBody && len(pl.data) > 0 {
			data := pl.data
			r.Body = io.NopCloser(bytes.NewReader(data))
			r.ContentLength = int64(len(data))
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
		} else {
			r.Body = http.NoBody
			r.ContentLength = 0
			r.GetBody = nil
		}
		r.TransferEncoding = nil
	}
	resp, err := l.rt.RoundTrip(r)
	return resp, conn, err
}

func (t *Transport) exchange(l *lane, req *http.Request, pl payload) (*http.Response, error) {
	probe := pl.present && len(pl.data) > 0 // a body is never sent "blindly" with NEGOTIATE
	if l.authed {
		resp, _, err := l.send(req, pl, true, "")
		if err != nil {
			return nil, err
		}
		t.logStep(l, req, "none (connection already authenticated)", resp)
		if !isChallenge(resp) {
			return resp, nil
		}
		discard(resp)
		l.authed = false
		probe = false // the request above already served as the probe
	}
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		var resp *http.Response
		resp, err = t.handshake(l, req, pl, probe && attempt == 0)
		if !errors.Is(err, ErrConnectionChanged) {
			return resp, err
		}
	}
	return nil, err
}

// handshake plays NEGOTIATE -> CHALLENGE -> AUTHENTICATE on the lane. If the server does not ask for NTLM,
// the response is returned as is.
func (t *Transport) handshake(l *lane, req *http.Request, pl payload, probe bool) (*http.Response, error) {
	if probe {
		resp, _, err := l.send(req, pl, true, "")
		if err != nil {
			return nil, err
		}
		t.logStep(l, req, "none (probe)", resp)
		if !isChallenge(resp) {
			return resp, nil
		}
		discard(resp)
	}

	negotiate := ntlmNegotiate()
	resp1, conn1, err := l.send(req, pl, false, "NTLM "+base64.StdEncoding.EncodeToString(negotiate))
	if err != nil {
		return nil, err
	}
	t.logStep(l, req, "NTLM/NEGOTIATE", resp1)
	if resp1.StatusCode != http.StatusUnauthorized {
		return resp1, nil // public resource
	}
	token := ntlmToken(resp1.Header.Values("Www-Authenticate"))
	if token == "" {
		return resp1, nil // no NTLM challenge: the caller sees the 401
	}
	challenge, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		discard(resp1)
		return nil, fmt.Errorf("%w: base64: %v", ErrInvalidChallenge, err)
	}
	flags, serverChallenge, targetInfo, err := parseChallenge(challenge)
	if err != nil {
		discard(resp1)
		return nil, fmt.Errorf("%w: %v", ErrInvalidChallenge, err)
	}
	var cbt *[16]byte
	if resp1.TLS != nil && len(resp1.TLS.PeerCertificates) > 0 {
		c := ChannelBindingToken(resp1.TLS.PeerCertificates[0])
		cbt = &c
	}
	discard(resp1)

	clientChallenge := make([]byte, 8)
	if _, err := rand.Read(clientChallenge); err != nil {
		return nil, err
	}
	domain, user := splitUser(t.Username)
	if domain == "" {
		domain = t.Domain
	}
	spn := t.SPN
	if spn == "" {
		spn = "HTTP/" + req.URL.Hostname()
	}
	auth, err := buildAuthenticate(authParams{
		user: user, domain: domain, workstation: t.workstation, password: t.Password,
		negotiate: negotiate, challenge: challenge, flags: flags,
		serverChallenge: serverChallenge, targetInfo: targetInfo,
		spn: spn, channelBinding: cbt,
		clientChallenge: clientChallenge, now: time.Now(),
	})
	if err != nil {
		return nil, fmt.Errorf("ntlmcbt: %w", err)
	}
	t.logf("  lane=%d  NTLM: channel-binding=%t MIC=%t", l.id, cbt != nil, hasTimestamp(targetInfo))

	resp3, conn3, err := l.send(req, pl, true, "NTLM "+base64.StdEncoding.EncodeToString(auth))
	if err != nil {
		return nil, err
	}
	t.logStep(l, req, "NTLM/AUTHENTICATE", resp3)
	if !sameConn(conn1, conn3) {
		discard(resp3)
		return nil, ErrConnectionChanged
	}
	if resp3.StatusCode == http.StatusUnauthorized {
		l.dead = true // authentication refused: start over with a fresh connection
	} else {
		l.authed = true
	}
	return resp3, nil
}

// sameConn reports whether two steps used the same connection. If the connections are not comparable
// (an exotic type returned by a custom DialContext), nothing can be concluded: assume they are.
func sameConn(a, b net.Conn) (same bool) {
	if a == nil || b == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			same = true
		}
	}()
	return a == b
}

func discard(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
}

func hasTimestamp(targetInfo []byte) bool {
	pairs, _ := parseAV(targetInfo)
	for _, p := range pairs {
		if p.id == avTimestamp {
			return true
		}
	}
	return false
}

// --- headers -------------------------------------------------------------------------------

func authSchemes(values []string) []string {
	var parts []string
	for _, v := range values {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
	}
	return parts
}

func isChallenge(resp *http.Response) bool {
	if resp.StatusCode != http.StatusUnauthorized {
		return false
	}
	for _, p := range authSchemes(resp.Header.Values("Www-Authenticate")) {
		if strings.EqualFold(p, "NTLM") || (len(p) > 5 && strings.EqualFold(p[:5], "NTLM ")) {
			return true
		}
	}
	return false
}

// ntlmToken returns the base64 token of a "WWW-Authenticate: NTLM <token>" header ("" if there is none).
func ntlmToken(values []string) string {
	for _, p := range authSchemes(values) {
		if len(p) > 5 && strings.EqualFold(p[:5], "NTLM ") {
			return strings.TrimSpace(p[5:])
		}
	}
	return ""
}

// splitUser splits "DOMAIN\user". For a UPN (user@domain), the domain stays empty.
func splitUser(u string) (domain, user string) {
	if i := strings.IndexByte(u, '\\'); i >= 0 {
		return u[:i], u[i+1:]
	}
	return "", u
}

// --- debug ----------------------------------------------------------------------------------

func (t *Transport) logf(format string, args ...any) {
	if t.Debug == nil {
		return
	}
	t.dbgMu.Lock()
	defer t.dbgMu.Unlock()
	fmt.Fprintf(t.Debug, format+"\n", args...)
}

func (t *Transport) logStep(l *lane, req *http.Request, sent string, resp *http.Response) {
	if t.Debug == nil {
		return
	}
	var offered []string
	for _, v := range resp.Header.Values("Www-Authenticate") {
		for _, p := range authSchemes([]string{v}) {
			name, rest, _ := strings.Cut(p, " ")
			if rest != "" {
				name += "(+token)"
			}
			offered = append(offered, name)
		}
	}
	tlsInfo := ""
	if resp.TLS != nil {
		tlsInfo = "  " + tls.VersionName(resp.TLS.Version)
	}
	t.logf("  lane=%d  %s %s  [sent: %s]  -> HTTP %d  offered: %v%s",
		l.id, req.Method, req.URL.Path, sent, resp.StatusCode, offered, tlsInfo)
}
