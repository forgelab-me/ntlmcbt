package ntlmcbt

// Fake NTLM test server: checks the NTLMv2 / LMv2 proof or the MIC, channel binding, the SPN, and that
// authentication is carried by the TCP connection (like IIS).

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }

func field(msg []byte, at int) []byte {
	n, off := int(le16(msg[at:])), int(le32(msg[at+4:]))
	return msg[off : off+n]
}

var fakeServerChallenge = []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

// makeChallenge builds a CHALLENGE message around a TargetInfo.
func makeChallenge(targetInfo []byte) []byte {
	chal := make([]byte, 56+len(targetInfo))
	copy(chal, ntlmSignature)
	binary.LittleEndian.PutUint32(chal[8:], 2)
	binary.LittleEndian.PutUint32(chal[20:], negotiateFlags)
	copy(chal[24:], fakeServerChallenge)
	binary.LittleEndian.PutUint16(chal[40:], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint16(chal[42:], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint32(chal[44:], 56)
	copy(chal[56:], targetInfo)
	return chal
}

// wantAuth describes what the server expects from an AUTHENTICATE message.
type wantAuth struct {
	user, domain, password string // values "on the wire"
	noTimestamp            bool   // the CHALLENGE had no timestamp: LMv2, no MIC
	cbt                    []byte // expected certificate hash; nil: no channel binding expected
	spn                    string // "": no check
}

// checkAuthenticate verifies an AUTHENTICATE; it returns "" if it is valid, otherwise the reason for the
// refusal, along with the AV_PAIRs received.
func checkAuthenticate(msg, neg, chal []byte, w wantAuth) (string, map[uint16][]byte) {
	if got := string(field(msg, 28)); got != string(utf16le(w.domain)) {
		return "unexpected domain", nil
	}
	if got := string(field(msg, 36)); got != string(utf16le(w.user)) {
		return "unexpected user", nil
	}
	nt := field(msg, 20)
	if len(nt) < 16+28+4 {
		return "NtChallengeResponse too short", nil
	}
	proof, blob := nt[:16], nt[16:]
	key := ntowfv2(w.password, w.user, w.domain)
	if !bytes.Equal(proof, hmacMD5(key, fakeServerChallenge, blob)) {
		return "invalid NTProofStr (wrong password?)", nil
	}
	pairs, err := parseAV(blob[28 : len(blob)-4])
	if err != nil {
		return "unreadable AV_PAIRs", nil
	}
	seen := map[uint16][]byte{}
	for _, p := range pairs {
		seen[p.id] = p.val
	}
	if w.cbt != nil {
		want := cbtFromEndPointHash(w.cbt)
		if !bytes.Equal(seen[avChannelBindings], want[:]) {
			return "channel binding missing or wrong (EPA)", seen
		}
	}
	if w.spn != "" && string(seen[avTargetName]) != string(utf16le(w.spn)) {
		return "unexpected SPN", seen
	}

	lm := field(msg, 12)
	if w.noTimestamp {
		if len(lm) != 24 || !bytes.Equal(lm[:16], hmacMD5(key, fakeServerChallenge, lm[16:])) {
			return "invalid LMv2", seen
		}
		if _, ok := seen[avFlags]; ok {
			return "unexpected AV flags without a server timestamp", seen
		}
		if !bytes.Equal(msg[72:88], make([]byte, 16)) {
			return "MIC present without a server timestamp", seen
		}
		// the client puts its own timestamp in the blob
		ts := blob[8:16]
		now := binary.LittleEndian.Uint64(filetime(time.Now()))
		got := binary.LittleEndian.Uint64(ts)
		if d := int64(now) - int64(got); d < -600_000_000 || d > 600_000_000 { // 60 s in 100 ns units
			return "inconsistent client timestamp", seen
		}
		return "", seen
	}
	if !bytes.Equal(lm, make([]byte, 24)) {
		return "LmChallengeResponse should be zero with a server timestamp", seen
	}
	if len(seen[avFlags]) != 4 || le32(seen[avFlags])&avFlagMICProvided == 0 {
		return "MIC flag missing", seen
	}
	zeroed := append([]byte{}, msg...)
	for i := 72; i < 88; i++ {
		zeroed[i] = 0
	}
	sbk := hmacMD5(key, proof)
	if !bytes.Equal(msg[72:88], hmacMD5(sbk, neg, chal, zeroed)) {
		return "invalid MIC", seen
	}
	return "", seen
}

type fakeOpts struct {
	user, domain, password string // identity expected on the wire
	spn                    string // "": "HTTP/<request host>"
	plainHTTP              bool   // no TLS
	cert                   *tls.Certificate
	hashOf                 func(certRaw []byte) []byte // expected end-point hash; default SHA-256
	noTimestamp            bool
	stepDelay              time.Duration // sleeps after receiving each handshake step
	closeAfterChallenge    bool          // "Connection: close" with the CHALLENGE
	forgetAuth             bool          // auth only holds for one request (authPersistSingleRequest)
	block                  chan struct{} // if non-nil: the AUTHENTICATE step waits for it to be closed
	noCBT                  bool          // does not require channel binding
}

type connState struct {
	negotiate, challenge []byte
	authed               bool
}

type fakeNTLMServer struct {
	t    *testing.T
	srv  *httptest.Server
	opts fakeOpts

	mu          sync.Mutex
	conns       map[string]*connState
	handshakes  int // NEGOTIATE messages received
	successes   int // valid AUTHENTICATEs
	served      int // requests that received a 200
	orphans     int // AUTHENTICATE received on a connection without NEGOTIATE
	authHeaders int // requests carrying an Authorization header
	requests    int
	sawCBT      []bool
	sawMIC      []bool
	refusals    []string
	open, max   int
}

func newFakeNTLM(t *testing.T, o fakeOpts) *fakeNTLMServer {
	t.Helper()
	if o.user == "" {
		o.user, o.domain, o.password = "svc", "LAB", "P@ssw0rd!"
	}
	if o.hashOf == nil {
		o.hashOf = func(raw []byte) []byte { h := sha256.Sum256(raw); return h[:] }
	}
	f := &fakeNTLMServer{t: t, opts: o, conns: map[string]*connState{}}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.handler))
	f.srv.Config.ConnState = f.connState
	switch {
	case o.plainHTTP:
		f.srv.Start()
	case o.cert != nil:
		f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{*o.cert}}
		f.srv.StartTLS()
	default:
		f.srv.StartTLS()
	}
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeNTLMServer) connState(_ net.Conn, s http.ConnState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch s {
	case http.StateNew:
		f.open++
		if f.open > f.max {
			f.max = f.open
		}
	case http.StateClosed, http.StateHijacked:
		f.open--
	}
}

func (f *fakeNTLMServer) conn(addr string) *connState {
	cs := f.conns[addr]
	if cs == nil {
		cs = &connState{}
		f.conns[addr] = cs
	}
	return cs
}

func (f *fakeNTLMServer) handler(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	f.mu.Lock()
	f.requests++
	if auth != "" {
		f.authHeaders++
	}
	cs := f.conn(r.RemoteAddr)
	authed := cs.authed
	f.mu.Unlock()

	if auth == "" {
		if authed {
			f.serve(w, r)
			return
		}
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !strings.HasPrefix(auth, "NTLM ") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(auth[5:])
	if err != nil || len(raw) < 12 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	switch le32(raw[8:]) {
	case 1:
		pairs := []avPair{{2, utf16le("LAB")}}
		if !f.opts.noTimestamp {
			pairs = append(pairs, avPair{7, filetime(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))})
		}
		chal := makeChallenge(buildAV(pairs))
		f.mu.Lock()
		f.handshakes++
		cs.negotiate, cs.challenge, cs.authed = raw, chal, false
		f.mu.Unlock()
		time.Sleep(f.opts.stepDelay)
		w.Header().Set("WWW-Authenticate", "NTLM "+base64.StdEncoding.EncodeToString(chal))
		if f.opts.closeAfterChallenge {
			w.Header().Set("Connection", "close")
		}
		w.WriteHeader(http.StatusUnauthorized)
	case 3:
		f.mu.Lock()
		neg, chal := cs.negotiate, cs.challenge
		if neg == nil {
			f.orphans++
		}
		f.mu.Unlock()
		if neg == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		time.Sleep(f.opts.stepDelay)
		if f.opts.block != nil {
			select {
			case <-f.opts.block:
			case <-r.Context().Done():
				return
			}
		}
		want := wantAuth{
			user: f.opts.user, domain: f.opts.domain, password: f.opts.password,
			noTimestamp: f.opts.noTimestamp, spn: f.opts.spn,
		}
		if want.spn == "" {
			want.spn = "HTTP/" + strings.Split(r.Host, ":")[0]
		}
		if !f.opts.plainHTTP && !f.opts.noCBT {
			want.cbt = f.opts.hashOf(f.srv.Certificate().Raw)
		}
		problem, seen := checkAuthenticate(raw, neg, chal, want)
		f.mu.Lock()
		if seen != nil {
			_, hasCBT := seen[avChannelBindings]
			f.sawCBT = append(f.sawCBT, hasCBT)
			f.sawMIC = append(f.sawMIC, len(seen[avFlags]) == 4 && le32(seen[avFlags])&avFlagMICProvided != 0)
		}
		if problem != "" {
			f.refusals = append(f.refusals, problem)
			f.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.successes++
		cs.authed = !f.opts.forgetAuth
		f.mu.Unlock()
		f.serve(w, r)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (f *fakeNTLMServer) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.served++
	f.mu.Unlock()
	w.Write([]byte("ok:" + string(body)))
}

// stats returns a snapshot of the counters.
type fakeStats struct {
	handshakes, successes, served, orphans, authHeaders, requests, maxOpen int
	sawCBT, sawMIC                                                         []bool
	refusals                                                               []string
}

func (f *fakeNTLMServer) stats() fakeStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fakeStats{
		f.handshakes, f.successes, f.served, f.orphans, f.authHeaders, f.requests, f.max,
		append([]bool(nil), f.sawCBT...), append([]bool(nil), f.sawMIC...), append([]string(nil), f.refusals...),
	}
}

// transport returns a Transport configured for this server (the server's default identity).
func (f *fakeNTLMServer) transport() *Transport {
	base := &http.Transport{}
	if !f.opts.plainHTTP {
		base = f.srv.Client().Transport.(*http.Transport)
	}
	user := f.opts.user
	if f.opts.domain != "" {
		user = f.opts.domain + `\` + f.opts.user
	}
	return &Transport{Base: base, Username: user, Password: f.opts.password}
}

func (f *fakeNTLMServer) client(t *Transport) *http.Client { return &http.Client{Transport: t} }

func (f *fakeNTLMServer) do(t *testing.T, c *http.Client, method, path, body string) (int, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, f.srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}
