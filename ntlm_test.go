package ntlmcbt

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// Official [MS-NLMP] §4.2.4 vectors (NTLMv2: User / Domain / Password).
func TestNTLMv2SpecVectors(t *testing.T) {
	key := ntowfv2("Password", "User", "Domain")
	if got, want := hex.EncodeToString(key), "0c868a403bfd7a93a3001ef22ef02e3f"; got != want {
		t.Fatalf("NTOWFv2 = %s, want %s", got, want)
	}
	serverName := mustHex(t, "02000c0044006f006d00610069006e00 01000c00530065007200760065007200 00000000")
	proof, ntResp, sbk := computeNTLMv2(
		key,
		mustHex(t, "0123456789abcdef"),
		bytes.Repeat([]byte{0xaa}, 8),
		make([]byte, 8),
		serverName,
	)
	if got, want := hex.EncodeToString(proof), "68cd0ab851e51c96aabc927bebef6a1c"; got != want {
		t.Fatalf("NTProofStr = %s, want %s", got, want)
	}
	if got, want := hex.EncodeToString(sbk), "8de40ccadbc14a82f15cb0ad0de95ca3"; got != want {
		t.Fatalf("SessionBaseKey = %s, want %s", got, want)
	}
	if !bytes.HasPrefix(ntResp, proof) || len(ntResp) != 16+len(ntResp[16:]) {
		t.Fatal("malformed NtChallengeResponse")
	}
}

// Value computed independently with pyspnego (GssChannelBindings.pack + MD5) for a hash of 0x00..0x1f.
func TestChannelBindingMatchesReferenceImplementation(t *testing.T) {
	h := make([]byte, 32)
	for i := range h {
		h[i] = byte(i)
	}
	got := cbtFromEndPointHash(h)
	if want := "8f1214c9c9cab8dc3bf866da9aba57a7"; hex.EncodeToString(got[:]) != want {
		t.Fatalf("CBT = %x, want %s", got, want)
	}
}

// Non-ASCII passwords and names must be encoded as UTF-16LE, surrogate pairs included.
func TestUTF16LEEncoding(t *testing.T) {
	// é = U+00E9, € = U+20AC, 😀 = U+1F600 (D83D DE00)
	got := utf16le("é€😀")
	want := mustHex(t, "e900 ac20 3dd8 00de")
	if !bytes.Equal(got, want) {
		t.Fatalf("utf16le = %x, want %x", got, want)
	}
	// Consistency with the standard library on a varied text.
	s := "Pässwörd-日本語-Ω-😀"
	var ref []byte
	for _, c := range utf16.Encode([]rune(s)) {
		ref = binary.LittleEndian.AppendUint16(ref, c)
	}
	if !bytes.Equal(utf16le(s), ref) {
		t.Fatal("utf16le diverge de unicode/utf16")
	}
}

func TestNTOWFv2NonASCII(t *testing.T) {
	const password, user, domain = "pässwörd€😀", "sérvice", "LABÉ"
	// Independent computation from literal UTF-16LE bytes (not going through utf16le).
	pw := mustHex(t, "7000 e400 7300 7300 7700 f600 7200 6400 ac20 3dd8 00de")
	h := md4.New()
	h.Write(pw)
	ident := mustHex(t, "5300 c900 5200 5600 4900 4300 4500 "+ // SÉRVICE (upper-case É)
		"4c00 4100 4200 c900") // LABÉ
	want := hmacMD5(h.Sum(nil), ident)
	if got := ntowfv2(password, user, domain); !bytes.Equal(got, want) {
		t.Fatalf("NTOWFv2 = %x, want %x", got, want)
	}
}

func TestSplitUser(t *testing.T) {
	cases := []struct{ in, d, u string }{
		{`FORGELAB\SVC-CERT-OP`, "FORGELAB", "SVC-CERT-OP"},
		{"svc@forgelab.me", "", "svc@forgelab.me"},
		{"svc", "", "svc"},
		{`LAB\sérvice`, "LAB", "sérvice"},
		{`a\b\c`, "a", `b\c`},
	}
	for _, c := range cases {
		if d, u := splitUser(c.in); d != c.d || u != c.u {
			t.Errorf("%q -> %q,%q", c.in, d, u)
		}
	}
}

func TestNtlmToken(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"Negotiate", "NTLM"}, ""},
		{[]string{"NTLM TlRMTVNTUAAC"}, "TlRMTVNTUAAC"},
		{[]string{"Negotiate", "ntlm  TlRM  "}, "TlRM"},
		{[]string{"Negotiate, NTLM abc"}, "abc"},
		{[]string{`Basic realm="x", NTLM`}, ""},
		{nil, ""},
		{[]string{"NTLM"}, ""},
	}
	for _, c := range cases {
		if got := ntlmToken(c.in); got != c.want {
			t.Errorf("ntlmToken(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// --- buildAuthenticate outside HTTP ----------------------------------------------------------------

func authenticateFor(t *testing.T, targetInfo []byte, cbt *[16]byte, user, domain, password string) (msg, neg, chal []byte) {
	t.Helper()
	neg = ntlmNegotiate()
	chal = makeChallenge(targetInfo)
	flags, sc, ti, err := parseChallenge(chal)
	if err != nil {
		t.Fatal(err)
	}
	msg, err = buildAuthenticate(authParams{
		user: user, domain: domain, workstation: "WS", password: password,
		negotiate: neg, challenge: chal, flags: flags, serverChallenge: sc, targetInfo: ti,
		spn: "HTTP/ca.lab.test", channelBinding: cbt,
		clientChallenge: []byte{1, 2, 3, 4, 5, 6, 7, 8}, now: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return msg, neg, chal
}

// Branch with a server timestamp: NTLMv2 + MIC.
func TestAuthenticateWithServerTimestampHasMIC(t *testing.T) {
	ti := buildAV([]avPair{{2, utf16le("LAB")}, {7, filetime(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC))}})
	cbt := cbtFromEndPointHash(bytes.Repeat([]byte{7}, 32))
	msg, neg, chal := authenticateFor(t, ti, &cbt, "svc", "LAB", "secret")
	if problem, _ := checkAuthenticate(msg, neg, chal, wantAuth{
		user: "svc", domain: "LAB", password: "secret", cbt: bytes.Repeat([]byte{7}, 32), spn: "HTTP/ca.lab.test",
	}); problem != "" {
		t.Fatal(problem)
	}
	// Tampering with the message must invalidate the MIC.
	msg[len(msg)-1] ^= 1
	if problem, _ := checkAuthenticate(msg, neg, chal, wantAuth{user: "svc", domain: "LAB", password: "secret"}); problem == "" {
		t.Fatal("a tampered message was accepted")
	}
}

// Branch without a server timestamp: LMv2 + NTLMv2, no MIC and no AV flags.
func TestAuthenticateWithoutServerTimestampUsesLMv2(t *testing.T) {
	ti := buildAV([]avPair{{2, utf16le("LAB")}})
	msg, neg, chal := authenticateFor(t, ti, nil, "svc", "LAB", "secret")
	if problem, seen := checkAuthenticate(msg, neg, chal, wantAuth{
		user: "svc", domain: "LAB", password: "secret", noTimestamp: true, spn: "HTTP/ca.lab.test",
	}); problem != "" {
		t.Fatal(problem, seen)
	}
	if lm := field(msg, 12); bytes.Equal(lm, make([]byte, 24)) {
		t.Fatal("LmChallengeResponse is zero: the LMv2 branch was not taken")
	}
}

// Without a timestamp but with a server MsvAvFlags: the flags are kept, without MIC.
func TestAuthenticateKeepsServerAVFlagsWithoutTimestamp(t *testing.T) {
	ti := buildAV([]avPair{{2, utf16le("LAB")}, {avFlags, []byte{0x01, 0, 0, 0}}})
	msg, _, _ := authenticateFor(t, ti, nil, "svc", "LAB", "secret")
	nt := field(msg, 20)
	pairs, err := parseAV(nt[16+28 : len(nt)-4])
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	for _, p := range pairs {
		if p.id == avFlags {
			got = p.val
		}
	}
	if !bytes.Equal(got, []byte{1, 0, 0, 0}) {
		t.Fatalf("MsvAvFlags = %x", got)
	}
	if !bytes.Equal(msg[72:88], make([]byte, 16)) {
		t.Fatal("unexpected MIC")
	}
}

// A server AV_PAIR (CBT, SPN) must be replaced, not duplicated.
func TestAuthenticateReplacesServerChannelBindingAndTargetName(t *testing.T) {
	ti := buildAV([]avPair{
		{avChannelBindings, bytes.Repeat([]byte{9}, 16)},
		{avTargetName, utf16le("HTTP/evil")},
		{7, filetime(time.Now())},
	})
	cbt := [16]byte{1}
	msg, _, _ := authenticateFor(t, ti, &cbt, "svc", "LAB", "secret")
	nt := field(msg, 20)
	pairs, _ := parseAV(nt[16+28 : len(nt)-4])
	counts := map[uint16]int{}
	for _, p := range pairs {
		counts[p.id]++
	}
	if counts[avChannelBindings] != 1 || counts[avTargetName] != 1 {
		t.Fatalf("doublons d'AV_PAIR: %v", counts)
	}
}

func TestAuthenticateRejectsOversizedTargetInfo(t *testing.T) {
	big := buildAV([]avPair{{2, bytes.Repeat([]byte{'A'}, 0xFFFF)}, {3, bytes.Repeat([]byte{'B'}, 0xFFFF)}})
	chal := makeChallenge(nil)
	_, err := buildAuthenticate(authParams{
		user: "u", domain: "D", password: "p", negotiate: ntlmNegotiate(), challenge: chal,
		serverChallenge: fakeServerChallenge, targetInfo: big, clientChallenge: make([]byte, 8), now: time.Now(),
	})
	if !errors.Is(err, errFieldTooLarge) {
		t.Fatalf("err = %v, want errFieldTooLarge", err)
	}
}

func TestParseChallengeRejectsMalformedMessages(t *testing.T) {
	good := makeChallenge(buildAV([]avPair{{2, utf16le("LAB")}}))
	if _, _, _, err := parseChallenge(good); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(b []byte) []byte) []byte { return f(append([]byte{}, good...)) }
	cases := map[string][]byte{
		"vide":         nil,
		"trop court":   good[:47],
		"mauvaise sig": mut(func(b []byte) []byte { b[0] = 'X'; return b }),
		"mauvais type": mut(func(b []byte) []byte { b[8] = 3; return b }),
		"huge offset":  mut(func(b []byte) []byte { binary.LittleEndian.PutUint32(b[44:], 0xFFFFFFF0); return b }),
		"huge length":  mut(func(b []byte) []byte { binary.LittleEndian.PutUint16(b[40:], 0xFFFF); return b }),
	}
	for name, b := range cases {
		if _, _, _, err := parseChallenge(b); err == nil {
			t.Errorf("%s: wrongly accepted", name)
		}
	}
}

func TestParseAVTruncated(t *testing.T) {
	if _, err := parseAV([]byte{2, 0, 10, 0, 'a'}); err == nil {
		t.Fatal("truncated AV_PAIR accepted")
	}
	pairs, err := parseAV(append(buildAV([]avPair{{2, []byte("ab")}}), 0xde, 0xad)) // data after EOL is ignored
	if err != nil || len(pairs) != 1 {
		t.Fatalf("pairs=%v err=%v", pairs, err)
	}
}
