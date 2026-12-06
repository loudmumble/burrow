package ntlm

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// MS-NLMP Negotiate flags.
const (
	flagNegotiateUnicode                 uint32 = 0x00000001
	flagNegotiateOEM                     uint32 = 0x00000002
	flagRequestTarget                    uint32 = 0x00000004
	flagNegotiateNTLM                    uint32 = 0x00000200
	flagNegotiateOEMDomainSupplied       uint32 = 0x00001000
	flagNegotiateAlwaysSign              uint32 = 0x00008000
	flagNegotiateExtendedSessionSecurity uint32 = 0x00080000
	flagNegotiateTargetInfo              uint32 = 0x00800000
	flagNegotiate128                     uint32 = 0x20000000
	flagNegotiate56                      uint32 = 0x80000000
)

// utf16LE encodes a UTF-8 Go string into little-endian UTF-16 bytes.
func utf16LE(s string) []byte {
	runes := utf16.Encode([]rune(s))
	out := make([]byte, len(runes)*2)
	for i, r := range runes {
		binary.LittleEndian.PutUint16(out[i*2:], r)
	}
	return out
}

// NtOWFv1 computes MD4(UTF-16LE(password)) per MS-NLMP §3.3.1.
func NtOWFv1(password string) []byte {
	h := md4.New()
	h.Write(utf16LE(password))
	return h.Sum(nil)
}

// NtOWFv2FromHash computes HMAC-MD5(ntHash, UTF-16LE(UPPER(user) + domain)) per MS-NLMP §3.3.2.
func NtOWFv2FromHash(ntHash []byte, user, domain string) []byte {
	return hmacMD5(ntHash, utf16LE(strings.ToUpper(user)+domain))
}

// NtOWFv2 computes the NTLMv2 response key directly from plaintext credentials.
func NtOWFv2(password, user, domain string) []byte {
	return NtOWFv2FromHash(NtOWFv1(password), user, domain)
}

func hmacMD5(key, data []byte) []byte {
	h := hmac.New(md5.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// SplitDomainUser splits "DOMAIN\\user" or "user@domain" into (domain, user).
func SplitDomainUser(raw string) (domain, user string) {
	if idx := strings.Index(raw, "\\"); idx >= 0 {
		return raw[:idx], raw[idx+1:]
	}
	if idx := strings.Index(raw, "@"); idx >= 0 {
		return raw[idx+1:], raw[:idx]
	}
	return "", raw
}

// BuildNegotiateMessage builds an MS-NLMP Type 1 (NEGOTIATE_MESSAGE) header value.
func BuildNegotiateMessage(domain string) string {
	domainBytes := []byte(strings.ToUpper(domain))
	flags := flagNegotiateUnicode |
		flagNegotiateOEM |
		flagRequestTarget |
		flagNegotiateNTLM |
		flagNegotiateAlwaysSign |
		flagNegotiateExtendedSessionSecurity |
		flagNegotiate128 |
		flagNegotiate56

	if len(domainBytes) > 0 {
		flags |= flagNegotiateOEMDomainSupplied
	}

	const headerLen = 32
	msg := make([]byte, headerLen+len(domainBytes))

	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 1)     // MessageType = 1 (Negotiate)
	binary.LittleEndian.PutUint32(msg[12:16], flags) // NegotiateFlags

	// DomainNameFields (offset 16..23): Len, MaxLen, BufferOffset
	if len(domainBytes) > 0 {
		binary.LittleEndian.PutUint16(msg[16:18], uint16(len(domainBytes)))
		binary.LittleEndian.PutUint16(msg[18:20], uint16(len(domainBytes)))
		binary.LittleEndian.PutUint32(msg[20:24], headerLen)
		copy(msg[headerLen:], domainBytes)
	}
	// WorkstationFields (offset 24..31): zero (omitted)

	return "NTLM " + base64.StdEncoding.EncodeToString(msg)
}

// ParseChallenge parses an MS-NLMP Type 2 (CHALLENGE_MESSAGE) header value and returns
// the 8-byte ServerChallenge and optional TargetInfo AV_PAIR bytes.
func ParseChallenge(b64 string) (challenge []byte, targetInfo []byte, err error) {
	raw := strings.TrimSpace(b64)
	if strings.HasPrefix(strings.ToUpper(raw), "NTLM ") {
		raw = strings.TrimSpace(raw[5:])
	}
	// If multiple schemes are comma-separated (e.g. "NTLM <b64>, Basic ..."), take first token.
	if idx := strings.IndexAny(raw, ", \t"); idx >= 0 {
		raw = raw[:idx]
	}
	data, e := base64.StdEncoding.DecodeString(raw)
	if e != nil {
		return nil, nil, fmt.Errorf("decode challenge: %w", e)
	}
	if len(data) < 32 || string(data[:8]) != "NTLMSSP\x00" {
		return nil, nil, fmt.Errorf("invalid NTLM challenge")
	}
	msgType := binary.LittleEndian.Uint32(data[8:12])
	if msgType != 2 {
		return nil, nil, fmt.Errorf("expected type 2, got %d", msgType)
	}
	challenge = make([]byte, 8)
	copy(challenge, data[24:32])

	if len(data) >= 48 {
		tiLen := int(binary.LittleEndian.Uint16(data[40:42]))
		tiOff := int(binary.LittleEndian.Uint32(data[44:48]))
		if tiLen > 0 && tiOff >= 48 && tiOff+tiLen <= len(data) {
			targetInfo = make([]byte, tiLen)
			copy(targetInfo, data[tiOff:tiOff+tiLen])
		}
	}
	return challenge, targetInfo, nil
}

// windowsFiletime converts a Go time.Time into Windows FILETIME (100-ns intervals since 1601-01-01).
func windowsFiletime(t time.Time) uint64 {
	const epochDiff = 116444736000000000 // 100ns ticks between 1601-01-01 and 1970-01-01
	return uint64(t.UTC().UnixNano()/100) + epochDiff
}

// buildNTLMv2Response computes the LMv2 and NTLMv2 responses per MS-NLMP §3.3.2.
func buildNTLMv2Response(ntlmv2Hash, serverChallenge, clientChallenge, targetInfo []byte, now time.Time) (lmResp, ntResp []byte) {
	// LMv2 = HMAC-MD5(ResponseKeyLM, ServerChallenge || ClientChallenge) || ClientChallenge
	lmInput := make([]byte, 0, len(serverChallenge)+len(clientChallenge))
	lmInput = append(lmInput, serverChallenge...)
	lmInput = append(lmInput, clientChallenge...)
	lmResp = append(hmacMD5(ntlmv2Hash, lmInput), clientChallenge...)

	// AV_PAIR list: if server sent no TargetInfo, supply minimal MsvAvEOL (4 zero bytes).
	avPairs := targetInfo
	if len(avPairs) == 0 {
		avPairs = []byte{0, 0, 0, 0}
	}

	// NTLMv2_CLIENT_CHALLENGE blob (MS-NLMP §2.2.2.7):
	// RespType(1)=1, HiRespType(1)=1, Reserved1(2)=0, Reserved2(4)=0,
	// TimeStamp(8), ChallengeFromClient(8), Reserved3(4)=0, AvPairs, TrailingZero(4)
	temp := make([]byte, 28+len(avPairs)+4)
	temp[0] = 0x01 // RespType
	temp[1] = 0x01 // HiRespType
	binary.LittleEndian.PutUint64(temp[8:16], windowsFiletime(now))
	copy(temp[16:24], clientChallenge)
	copy(temp[28:28+len(avPairs)], avPairs)

	// NTProofStr = HMAC-MD5(ResponseKeyNT, ServerChallenge || temp)
	ntInput := make([]byte, 0, len(serverChallenge)+len(temp))
	ntInput = append(ntInput, serverChallenge...)
	ntInput = append(ntInput, temp...)
	ntProofStr := hmacMD5(ntlmv2Hash, ntInput)

	ntResp = make([]byte, 0, len(ntProofStr)+len(temp))
	ntResp = append(ntResp, ntProofStr...)
	ntResp = append(ntResp, temp...)
	return lmResp, ntResp
}

// BuildAuthMessageV2 builds an MS-NLMP Type 3 (AUTHENTICATE_MESSAGE) header value using NTLMv2.
func BuildAuthMessageV2(ntHash, serverChallenge, targetInfo []byte, domain, user, workstation string) string {
	clientChallenge := RandomNonce()
	ntlmv2Hash := NtOWFv2FromHash(ntHash, user, domain)
	lmResp, ntResp := buildNTLMv2Response(ntlmv2Hash, serverChallenge, clientChallenge, targetInfo, time.Now())

	domainBytes := utf16LE(strings.ToUpper(domain))
	userBytes := utf16LE(user)
	wsBytes := utf16LE(strings.ToUpper(workstation))

	flags := flagNegotiateUnicode |
		flagRequestTarget |
		flagNegotiateNTLM |
		flagNegotiateAlwaysSign |
		flagNegotiateExtendedSessionSecurity |
		flagNegotiate128 |
		flagNegotiate56
	if len(targetInfo) > 0 {
		flags |= flagNegotiateTargetInfo
	}

	const headerLen = 64
	domainOff := headerLen
	userOff := domainOff + len(domainBytes)
	wsOff := userOff + len(userBytes)
	lmOff := wsOff + len(wsBytes)
	ntOff := lmOff + len(lmResp)
	totalLen := ntOff + len(ntResp)

	msg := make([]byte, totalLen)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 3) // MessageType = 3 (Authenticate)

	writeSecBuf := func(off, dataOffset int, data []byte) {
		binary.LittleEndian.PutUint16(msg[off:off+2], uint16(len(data)))
		binary.LittleEndian.PutUint16(msg[off+2:off+4], uint16(len(data)))
		binary.LittleEndian.PutUint32(msg[off+4:off+8], uint32(dataOffset))
		copy(msg[dataOffset:], data)
	}

	writeSecBuf(12, lmOff, lmResp)
	writeSecBuf(20, ntOff, ntResp)
	writeSecBuf(28, domainOff, domainBytes)
	writeSecBuf(36, userOff, userBytes)
	writeSecBuf(44, wsOff, wsBytes)
	// EncryptedRandomSessionKeyFields (52..59): empty
	binary.LittleEndian.PutUint32(msg[56:60], uint32(totalLen))
	// NegotiateFlags (60..63)
	binary.LittleEndian.PutUint32(msg[60:64], flags)

	return "NTLM " + base64.StdEncoding.EncodeToString(msg)
}

// BuildAuthMessage builds an NTLMv2 Type 3 message with empty TargetInfo and default workstation.
// Deprecated: prefer BuildAuthMessageV2 which accepts server TargetInfo and workstation.
func BuildAuthMessage(ntHash, challenge []byte, domain, user string) string {
	return BuildAuthMessageV2(ntHash, challenge, nil, domain, user, "WORKSTATION")
}

// RandomNonce returns 8 cryptographically random bytes for an NTLMv2 client challenge.
func RandomNonce() []byte {
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	return nonce
}