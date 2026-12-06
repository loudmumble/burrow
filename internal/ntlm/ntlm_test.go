package ntlm

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestNtOWFv1_KnownValue(t *testing.T) {
	tests := []struct {
		password string
		expected string
	}{
		{"password", "8846f7eaee8fb117ad06bdd830b7586c"},
		{"Password1", "64f12cddaa88057e06a81b54e73b949b"},
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
	}
	for _, tc := range tests {
		hash := fmt.Sprintf("%x", NtOWFv1(tc.password))
		if hash != tc.expected {
			t.Errorf("NtOWFv1(%q) = %s, want %s", tc.password, hash, tc.expected)
		}
	}
}

func TestNtOWFv2_MSNLMPVector(t *testing.T) {
	// MS-NLMP §4.2.4.1.1 known vector:
	// User="User", Domain="Domain", Password="Password" -> 0c868a403bfd7a93a3001ef22ef02e3f
	got := hex.EncodeToString(NtOWFv2("Password", "User", "Domain"))
	want := "0c868a403bfd7a93a3001ef22ef02e3f"
	if got != want {
		t.Fatalf("NtOWFv2(Password, User, Domain) = %s, want %s", got, want)
	}
}

func TestSplitDomainUser(t *testing.T) {
	d, u := SplitDomainUser(`CORP\alice`)
	if d != "CORP" || u != "alice" {
		t.Fatalf("SplitDomainUser backslash: got (%q, %q)", d, u)
	}
	d, u = SplitDomainUser("alice@corp.local")
	if d != "corp.local" || u != "alice" {
		t.Fatalf("SplitDomainUser UPN: got (%q, %q)", d, u)
	}
	d, u = SplitDomainUser("alice")
	if d != "" || u != "alice" {
		t.Fatalf("SplitDomainUser plain: got (%q, %q)", d, u)
	}
}

func TestBuildNegotiateMessage(t *testing.T) {
	msg := BuildNegotiateMessage("MARVEL")
	if !strings.HasPrefix(msg, "NTLM ") {
		t.Fatalf("missing NTLM prefix: %q", msg)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(msg, "NTLM "))
	if err != nil {
		t.Fatalf("Base64 decode: %v", err)
	}
	if string(decoded[:8]) != "NTLMSSP\x00" {
		t.Errorf("Bad signature: %q", string(decoded[:8]))
	}
	if binary.LittleEndian.Uint32(decoded[8:12]) != 1 {
		t.Errorf("Expected type 1, got %d", binary.LittleEndian.Uint32(decoded[8:12]))
	}
	flags := binary.LittleEndian.Uint32(decoded[12:16])
	if flags&flagNegotiateNTLM == 0 {
		t.Errorf("Missing NTLMSSP_NEGOTIATE_NTLM flag: 0x%08x", flags)
	}
	if flags&flagNegotiateExtendedSessionSecurity == 0 {
		t.Errorf("Missing NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY flag: 0x%08x", flags)
	}
	domLen := binary.LittleEndian.Uint16(decoded[16:18])
	domOff := binary.LittleEndian.Uint32(decoded[20:24])
	if domLen != 6 || domOff != 32 || string(decoded[domOff:domOff+uint32(domLen)]) != "MARVEL" {
		t.Errorf("Bad domain buffer: len=%d off=%d", domLen, domOff)
	}
}

func TestParseChallengeAndAuthV2(t *testing.T) {
	challenge := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	// Minimal AV_PAIR TargetInfo: MsvAvNbDomainName ("MARVEL") + MsvAvEOL
	domUTF16 := utf16LE("MARVEL")
	targetInfo := make([]byte, 4+len(domUTF16)+4)
	binary.LittleEndian.PutUint16(targetInfo[0:2], 0x0002) // MsvAvNbDomainName
	binary.LittleEndian.PutUint16(targetInfo[2:4], uint16(len(domUTF16)))
	copy(targetInfo[4:4+len(domUTF16)], domUTF16)
	// Trailing 4 bytes are 0x0000, 0x0000 (MsvAvEOL)

	type2Raw := make([]byte, 48+len(targetInfo))
	copy(type2Raw[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(type2Raw[8:12], 2)
	copy(type2Raw[24:32], challenge)
	binary.LittleEndian.PutUint16(type2Raw[40:42], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint16(type2Raw[42:44], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint32(type2Raw[44:48], 48)
	copy(type2Raw[48:], targetInfo)

	type2B64 := "NTLM " + base64.StdEncoding.EncodeToString(type2Raw)
	parsedChallenge, parsedTI, err := ParseChallenge(type2B64)
	if err != nil {
		t.Fatalf("ParseChallenge: %v", err)
	}
	if !bytes.Equal(parsedChallenge, challenge) {
		t.Fatalf("Challenge mismatch: got %x, want %x", parsedChallenge, challenge)
	}
	if !bytes.Equal(parsedTI, targetInfo) {
		t.Fatalf("TargetInfo mismatch: got %x, want %x", parsedTI, targetInfo)
	}

	ntHash := NtOWFv1("Password1")
	auth := BuildAuthMessageV2(ntHash, parsedChallenge, parsedTI, "MARVEL", "fcastle", "HOST01")
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "NTLM "))
	if err != nil {
		t.Fatalf("decode Type 3: %v", err)
	}
	if string(decoded[:8]) != "NTLMSSP\x00" || binary.LittleEndian.Uint32(decoded[8:12]) != 3 {
		t.Fatalf("invalid Type 3 header")
	}

	readField := func(off int) []byte {
		l := int(binary.LittleEndian.Uint16(decoded[off : off+2]))
		o := int(binary.LittleEndian.Uint32(decoded[off+4 : off+8]))
		if o+l > len(decoded) {
			t.Fatalf("field at %d out of bounds: off=%d len=%d total=%d", off, o, l, len(decoded))
		}
		return decoded[o : o+l]
	}

	lmResp := readField(12)
	ntResp := readField(20)
	domField := readField(28)
	userField := readField(36)
	wsField := readField(44)
	flags := binary.LittleEndian.Uint32(decoded[60:64])

	if len(lmResp) != 24 {
		t.Fatalf("LMv2 response length = %d, want 24", len(lmResp))
	}
	if len(ntResp) < 16+28+len(targetInfo)+4 {
		t.Fatalf("NTLMv2 response too short: %d", len(ntResp))
	}
	if !bytes.Equal(domField, utf16LE("MARVEL")) {
		t.Fatalf("Domain mismatch")
	}
	if !bytes.Equal(userField, utf16LE("fcastle")) {
		t.Fatalf("User mismatch")
	}
	if !bytes.Equal(wsField, utf16LE("HOST01")) {
		t.Fatalf("Workstation mismatch")
	}
	if flags&flagNegotiateUnicode == 0 || flags&flagNegotiateNTLM == 0 || flags&flagNegotiateTargetInfo == 0 {
		t.Fatalf("Unexpected Type 3 flags: 0x%08x", flags)
	}

	// Independently verify NTProofStr = HMAC-MD5(NtOWFv2, ServerChallenge || temp)
	ntProof := ntResp[:16]
	tempBlob := ntResp[16:]
	ntlmv2Key := NtOWFv2FromHash(ntHash, "fcastle", "MARVEL")
	expectedProof := hmacMD5(ntlmv2Key, append(append([]byte{}, challenge...), tempBlob...))
	if !bytes.Equal(ntProof, expectedProof) {
		t.Fatalf("NTProofStr verification failed: got %x, want %x", ntProof, expectedProof)
	}
}
