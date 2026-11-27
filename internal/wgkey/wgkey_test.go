package wgkey

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// RFC 7748 section 6.1 test vector.
func TestRFC7748Vector(t *testing.T) {
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	var k PrivateKey
	copy(k[:], priv)
	if got := k.Public().Hex(); got != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" {
		t.Fatalf("public = %s", got)
	}
}

func TestGenerateParseRoundTrip(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParsePrivate(k.Base64())
	if err != nil || k2 != k {
		t.Fatalf("round trip: %v", err)
	}
	p, err := ParsePublic(k.Public().String())
	if err != nil || p != k.Public() {
		t.Fatalf("public round trip: %v", err)
	}
}

func TestPrivateKeyNeverPrinted(t *testing.T) {
	k, _ := Generate()
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %s", k, k, k, k)} {
		if strings.Contains(s, k.Base64()) || strings.Contains(s, k.Hex()) {
			t.Fatal("private key leaked through formatting")
		}
	}
	if _, err := json.Marshal(struct{ K PrivateKey }{k}); err == nil {
		t.Fatal("private key was JSON-encoded implicitly")
	}
}

func TestRejects(t *testing.T) {
	for _, s := range []string{"", "abc", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", strings.Repeat("*", 44)} {
		if _, err := ParsePublic(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

// Compatibility with the reference wg tool when it is installed.
func TestMatchesWgTool(t *testing.T) {
	if _, err := exec.LookPath("wg"); err != nil {
		t.Skip("wg not installed")
	}
	k, _ := Generate()
	cmd := exec.Command("wg", "pubkey")
	cmd.Stdin = strings.NewReader(k.Base64() + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != k.Public().String() {
		t.Fatal("public key differs from wg pubkey")
	}
}
