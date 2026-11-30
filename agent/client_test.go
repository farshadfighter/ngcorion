package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

// The vector was produced by the server's own implementation
// (app/modules/agent/auth.py::canonical). It pins the two sides to the same
// bytes: a change to the separator, the order or the body hash breaks it here
// instead of at a customer's installation.
const (
	vectorTimestamp = "1764000000"
	vectorMethod    = "POST"
	vectorPath      = "/api/agent/report"
	vectorBody      = `{"ports":[{"port":22}]}`
	vectorDigest    = "1526cb7fedc674c4c42e7b7bc89f66cc7484ff6b93cf774b1e8becdd3d2746b7"
)

func TestSigningMessageMatchesTheServer(t *testing.T) {
	got := string(signingMessage(vectorTimestamp, vectorMethod, vectorPath, []byte(vectorBody)))
	want := vectorTimestamp + "\n" + vectorMethod + "\n" + vectorPath + "\n" + vectorDigest
	if got != want {
		t.Fatalf("signed message differs from the server's canonical form:\n got: %q\nwant: %q", got, want)
	}
}

func TestSigningMessageUppercasesTheMethod(t *testing.T) {
	lower := signingMessage(vectorTimestamp, "post", vectorPath, []byte(vectorBody))
	upper := signingMessage(vectorTimestamp, "POST", vectorPath, []byte(vectorBody))
	if string(lower) != string(upper) {
		t.Fatal("the method must be uppercased, so a lowercase verb still verifies")
	}
}

func TestSigningMessageHashesAnEmptyBody(t *testing.T) {
	got := string(signingMessage(vectorTimestamp, "GET", "/api/agent/ping", nil))
	// sha256 of nothing.
	want := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if !strings.HasSuffix(got, want) {
		t.Fatalf("an empty body must hash to %s, got %q", want, got)
	}
}

func TestSignedHeadersCarryTheKeyAndTheTime(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state := &State{
		AgentUID:   "uid-1",
		PrivateKey: base64.StdEncoding.EncodeToString(private),
	}
	headers, err := signedHeaders(state, "POST", vectorPath, []byte(vectorBody))
	if err != nil {
		t.Fatal(err)
	}
	if headers["X-Agent-Id"] != "uid-1" {
		t.Fatalf("agent id header is %q", headers["X-Agent-Id"])
	}
	signature, err := base64.StdEncoding.DecodeString(headers["X-Agent-Signature"])
	if err != nil {
		t.Fatalf("signature is not base64: %v", err)
	}
	message := signingMessage(headers["X-Agent-Timestamp"], "POST", vectorPath, []byte(vectorBody))
	if !ed25519.Verify(public, message, signature) {
		t.Fatal("the signature does not verify over the message the server will rebuild")
	}
}

func TestADamagedKeyIsAnErrorNotAPanic(t *testing.T) {
	state := &State{AgentUID: "uid-1", PrivateKey: "not-a-key"}
	if _, err := signedHeaders(state, "GET", "/api/agent/ping", nil); err == nil {
		t.Fatal("a damaged key must be reported")
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/nested/state.json"
	state := &State{AgentUID: "uid-2", PrivateKey: "AAAA", Server: "https://example"}
	if err := SaveState(path, state); err != nil {
		t.Fatalf("save: %v", err)
	}
	back, err := LoadState(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if back.AgentUID != state.AgentUID || back.PrivateKey != state.PrivateKey {
		t.Fatalf("round trip changed the state: %+v", back)
	}
}

func TestAMissingStateMeansNotEnrolled(t *testing.T) {
	if _, err := LoadState(t.TempDir() + "/absent.json"); err == nil {
		t.Fatal("a missing state file must be an error")
	}
}
