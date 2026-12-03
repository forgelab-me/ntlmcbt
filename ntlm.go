package ntlmcbt

// NTLMv2 messages (NEGOTIATE / CHALLENGE / AUTHENTICATE), MIC and AV_PAIRs.
//
// References: [MS-NLMP] §2.2.2.1 (AV_PAIR), §3.1.5.1.2 and §3.3.2 (NTLMv2), §4.2.4 (test vectors).

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

const (
	ntlmUnicode       = 0x00000001
	ntlmRequestTarget = 0x00000004
	ntlmNTLM          = 0x00000200
	ntlmAlwaysSign    = 0x00008000
	ntlmExtSessSec    = 0x00080000
	ntlmTargetInfo    = 0x00800000
	ntlm128           = 0x20000000
	ntlm56            = 0x80000000

	negotiateFlags = ntlmUnicode | ntlmRequestTarget | ntlmNTLM | ntlmAlwaysSign | ntlmExtSessSec | ntlmTargetInfo | ntlm128 | ntlm56

	avEOL             = 0
	avFlags           = 6
	avTimestamp       = 7
	avTargetName      = 9
	avChannelBindings = 10

	avFlagMICProvided = 0x2

	authHeaderSize = 88 // AUTHENTICATE header with Version (8) and MIC (16)
	maxFieldLen    = 0xFFFF
)

var ntlmSignature = []byte("NTLMSSP\x00")

var errFieldTooLarge = errors.New("ntlmcbt: a field of the AUTHENTICATE message exceeds 65535 bytes (server TargetInfo too large)")

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	m := hmac.New(md5.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// ntowfv2 = HMAC_MD5(MD4(UTF16LE(password)), UTF16LE(UPPER(user) + domain)).
func ntowfv2(password, user, domain string) []byte {
	h := md4.New()
	h.Write(utf16le(password))
	return hmacMD5(h.Sum(nil), utf16le(strings.ToUpper(user)+domain))
}

// computeNTLMv2 returns NTProofStr, the full NtChallengeResponse and the SessionBaseKey.
// targetInfo is the final AV_PAIR list, MsvAvEOL terminator included.
func computeNTLMv2(responseKeyNT, serverChallenge, clientChallenge, timestamp, targetInfo []byte) (proof, ntResp, sessionBaseKey []byte) {
	var temp bytes.Buffer
	temp.Write([]byte{1, 1, 0, 0, 0, 0, 0, 0}) // RespType, HiRespType, Reserved1, Reserved2
	temp.Write(timestamp)
	temp.Write(clientChallenge)
	temp.Write([]byte{0, 0, 0, 0})
	temp.Write(targetInfo)
	temp.Write([]byte{0, 0, 0, 0})

	proof = hmacMD5(responseKeyNT, serverChallenge, temp.Bytes())
	ntResp = append(append([]byte{}, proof...), temp.Bytes()...)
	sessionBaseKey = hmacMD5(responseKeyNT, proof)
	return proof, ntResp, sessionBaseKey
}

type avPair struct {
	id  uint16
	val []byte
}

// parseAV reads an AV_PAIR list up to MsvAvEOL (or the end of the data, for tolerance).
// The data comes from the server: nothing is assumed about its consistency.
func parseAV(b []byte) ([]avPair, error) {
	var out []avPair
	for len(b) >= 4 {
		id := binary.LittleEndian.Uint16(b)
		n := int(binary.LittleEndian.Uint16(b[2:]))
		b = b[4:]
		if id == avEOL {
			return out, nil
		}
		if len(b) < n {
			return nil, errors.New("truncated AV_PAIR")
		}
		out = append(out, avPair{id: id, val: b[:n]})
		b = b[n:]
	}
	return out, nil
}

func buildAV(pairs []avPair) []byte {
	var buf bytes.Buffer
	for _, p := range pairs {
		var h [4]byte
		binary.LittleEndian.PutUint16(h[:], p.id)
		binary.LittleEndian.PutUint16(h[2:], uint16(len(p.val)))
		buf.Write(h[:])
		buf.Write(p.val)
	}
	buf.Write([]byte{0, 0, 0, 0}) // MsvAvEOL
	return buf.Bytes()
}

func filetime(t time.Time) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(t.UnixNano()/100)+116444736000000000)
	return b
}

// --- messages -------------------------------------------------------------------------------

func ntlmNegotiate() []byte {
	b := make([]byte, 32)
	copy(b, ntlmSignature)
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], negotiateFlags)
	binary.LittleEndian.PutUint32(b[20:], 32) // DomainNameFields.BufferOffset (empty)
	binary.LittleEndian.PutUint32(b[28:], 32) // WorkstationFields.BufferOffset (empty)
	return b
}

// parseChallenge extracts the flags, the server challenge (copied) and the TargetInfo of a CHALLENGE message.
// Every bound is checked in uint64: a hostile offset must neither panic nor overflow
// (32-bit platforms included).
func parseChallenge(b []byte) (flags uint32, serverChallenge, targetInfo []byte, err error) {
	if len(b) < 48 || !bytes.HasPrefix(b, ntlmSignature) || binary.LittleEndian.Uint32(b[8:]) != 2 {
		return 0, nil, nil, errors.New("invalid NTLM CHALLENGE message")
	}
	flags = binary.LittleEndian.Uint32(b[20:])
	serverChallenge = append([]byte(nil), b[24:32]...)
	tl := uint64(binary.LittleEndian.Uint16(b[40:]))
	to := uint64(binary.LittleEndian.Uint32(b[44:]))
	if to+tl > uint64(len(b)) {
		return 0, nil, nil, errors.New("TargetInfo outside the CHALLENGE message")
	}
	return flags, serverChallenge, b[to : to+tl], nil
}

type authParams struct {
	user, domain, workstation, password string
	negotiate, challenge                []byte // raw messages, for the MIC
	flags                               uint32 // CHALLENGE flags
	serverChallenge, targetInfo         []byte
	spn                                 string
	channelBinding                      *[16]byte
	clientChallenge                     []byte
	now                                 time.Time
}

// buildAuthenticate builds the AUTHENTICATE message.
//
// Two branches, depending on whether the server provides a MsvAvTimestamp:
//   - with a timestamp (every modern Windows): NTLMv2 + MIC, 24 zero bytes as LmChallengeResponse;
//   - without a timestamp: NTLMv2 + LMv2 (no MIC), local timestamp.
func buildAuthenticate(p authParams) ([]byte, error) {
	pairs, err := parseAV(p.targetInfo)
	if err != nil {
		return nil, err
	}

	var timestamp []byte
	var avFlagsVal uint32
	hadFlags := false
	kept := make([]avPair, 0, len(pairs)+3)
	for _, a := range pairs {
		switch a.id {
		case avTimestamp:
			timestamp = a.val
			kept = append(kept, a)
		case avFlags:
			if len(a.val) == 4 {
				avFlagsVal = binary.LittleEndian.Uint32(a.val)
			}
			hadFlags = true
		case avChannelBindings, avTargetName:
			// replaced below
		default:
			kept = append(kept, a)
		}
	}
	if timestamp != nil && len(timestamp) != 8 {
		return nil, errors.New("MsvAvTimestamp has an invalid size")
	}
	useMIC := timestamp != nil // MS-NLMP: the MIC goes with a server timestamp
	if useMIC {
		avFlagsVal |= avFlagMICProvided
	}
	if useMIC || hadFlags {
		v := make([]byte, 4)
		binary.LittleEndian.PutUint32(v, avFlagsVal)
		kept = append(kept, avPair{avFlags, v})
	}
	if p.channelBinding != nil {
		kept = append(kept, avPair{avChannelBindings, p.channelBinding[:]})
	}
	if p.spn != "" {
		kept = append(kept, avPair{avTargetName, utf16le(p.spn)})
	}
	targetInfo := buildAV(kept)

	if timestamp == nil {
		timestamp = filetime(p.now)
	}
	key := ntowfv2(p.password, p.user, p.domain)
	_, ntResp, sessionBaseKey := computeNTLMv2(key, p.serverChallenge, p.clientChallenge, timestamp, targetInfo)

	lmResp := make([]byte, 24) // with a server timestamp: 24 zero bytes (MS-NLMP §3.1.5.1.2)
	if !useMIC {
		lm := hmacMD5(key, p.serverChallenge, p.clientChallenge)
		lmResp = append(lm, p.clientChallenge...)
	}

	domain, user, ws := utf16le(p.domain), utf16le(p.user), utf16le(p.workstation)
	for _, f := range [][]byte{domain, user, ws, lmResp, ntResp} {
		if len(f) > maxFieldLen {
			return nil, errFieldTooLarge
		}
	}
	total := authHeaderSize + len(domain) + len(user) + len(ws) + len(lmResp) + len(ntResp)
	msg := make([]byte, total)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 3)

	off := authHeaderSize
	put := func(fieldAt int, data []byte) {
		binary.LittleEndian.PutUint16(msg[fieldAt:], uint16(len(data)))
		binary.LittleEndian.PutUint16(msg[fieldAt+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(msg[fieldAt+4:], uint32(off))
		copy(msg[off:], data)
		off += len(data)
	}
	put(28, domain)                                        // DomainNameFields
	put(36, user)                                          // UserNameFields
	put(44, ws)                                            // WorkstationFields
	put(12, lmResp)                                        // LmChallengeResponseFields
	put(20, ntResp)                                        // NtChallengeResponseFields
	binary.LittleEndian.PutUint32(msg[52+4:], uint32(off)) // EncryptedRandomSessionKeyFields (empty)

	flags := p.flags&negotiateFlags | ntlmUnicode
	binary.LittleEndian.PutUint32(msg[60:], flags)

	if useMIC {
		// ExportedSessionKey = SessionBaseKey (KEY_EXCH is not requested).
		copy(msg[72:88], hmacMD5(sessionBaseKey, p.negotiate, p.challenge, msg))
	}
	return msg, nil
}
