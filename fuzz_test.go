package ntlmcbt

import (
	"bytes"
	"testing"
	"time"
)

// Server messages are untrusted data: no panic, no out-of-bounds read.

func FuzzParseChallenge(f *testing.F) {
	f.Add(makeChallenge(buildAV([]avPair{{2, utf16le("LAB")}, {7, filetime(time.Unix(1_700_000_000, 0))}})))
	f.Add(makeChallenge(nil))
	f.Add([]byte("NTLMSSP\x00\x02\x00\x00\x00"))
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		flags, sc, ti, err := parseChallenge(b)
		if err != nil {
			return
		}
		_ = flags
		if len(sc) != 8 {
			t.Fatalf("server challenge of %d bytes", len(sc))
		}
		if len(ti) > len(b) {
			t.Fatalf("TargetInfo (%d) larger than the message (%d)", len(ti), len(b))
		}
		// An accepted CHALLENGE must be usable by buildAuthenticate without panicking.
		buildAuthenticate(authParams{
			user: "u", domain: "D", workstation: "W", password: "p",
			negotiate: ntlmNegotiate(), challenge: b, flags: flags, serverChallenge: sc, targetInfo: ti,
			spn: "HTTP/h", channelBinding: &[16]byte{1}, clientChallenge: make([]byte, 8), now: time.Unix(0, 0),
		})
	})
}

func FuzzParseAV(f *testing.F) {
	f.Add(buildAV([]avPair{{2, utf16le("LAB")}, {7, filetime(time.Unix(1_700_000_000, 0))}, {avFlags, []byte{2, 0, 0, 0}}}))
	f.Add([]byte{})
	f.Add([]byte{2, 0, 0xff, 0xff, 'a'})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		pairs, err := parseAV(b)
		if err != nil {
			return
		}
		total := 0
		for _, p := range pairs {
			if p.id == avEOL {
				t.Fatal("MsvAvEOL returned as a pair")
			}
			total += len(p.val)
		}
		if total > len(b) {
			t.Fatalf("values (%d bytes) larger than the input (%d)", total, len(b))
		}
		// Round trip: re-encoding then re-reading gives the same pairs.
		again, err := parseAV(buildAV(pairs))
		if err != nil || len(again) != len(pairs) {
			t.Fatalf("round trip: %v (%d pairs, want %d)", err, len(again), len(pairs))
		}
		for i := range pairs {
			if again[i].id != pairs[i].id || !bytes.Equal(again[i].val, pairs[i].val) {
				t.Fatalf("pair %d differs after the round trip", i)
			}
		}
	})
}

func FuzzNtlmToken(f *testing.F) {
	f.Add("NTLM TlRMTVNTUAAC", "Negotiate")
	f.Add("", "")
	f.Add("NTLM", ",,NTLM  x,")
	f.Fuzz(func(t *testing.T, a, b string) {
		ntlmToken([]string{a, b}) // must not panic
	})
}
