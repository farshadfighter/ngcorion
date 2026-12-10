package main

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const fixtureToken = "fake-enrollment-token-for-test"

func TestSetupServer(t *testing.T) {
	for _, input := range []string{"", "appliance.example", "http://appliance.example", "https://appliance.example/api", "https://user@appliance.example", "https://appliance.example/?query=x", "https://appliance.example/#page"} {
		if _, err := setupServer(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	base, err := setupServer(" https://appliance.example:8443/ ")
	if err != nil || base != "https://appliance.example:8443" {
		t.Fatalf("got %q, %v", base, err)
	}
}

func testCertificate(server *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
}

func TestEnrollmentCheckVerifiesTLSAndApplianceResponse(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusNoContent)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct{ Token string }
		if r.Method != http.MethodPost || r.URL.Path != setupCheckPath ||
			json.NewDecoder(r.Body).Decode(&input) != nil || input.Token != fixtureToken {
			t.Error("invalid enrolment check request")
		}
		if status.Load() == http.StatusNoContent {
			w.Header().Set("X-NGCorion-Agent-Setup", "1")
		}
		w.WriteHeader(int(status.Load()))
	}))
	defer server.Close()

	untrusted, err := newSetupClient(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := untrusted.checkEnrollment(fixtureToken); err == nil {
		t.Fatal("accepted an untrusted TLS certificate")
	}
	trusted, err := newSetupClient(server.URL, testCertificate(server))
	if err != nil {
		t.Fatal(err)
	}
	if err := trusted.checkEnrollment(fixtureToken); err != nil {
		t.Fatal(err)
	}
	status.Store(http.StatusUnauthorized)
	if err := trusted.checkEnrollment(fixtureToken); err == nil || !strings.Contains(err.Error(), "rejected the token") {
		t.Fatalf("expected a token rejection, got %v", err)
	}
	status.Store(http.StatusOK)
	if err := trusted.checkEnrollment(fixtureToken); err == nil {
		t.Fatal("accepted a generic HTTP success")
	}
}

func TestEnrollmentCheckDoesNotFollowRedirects(t *testing.T) {
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("followed an enrollment redirect")
	}))
	defer host.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, host.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client, err := newSetupClient(server.URL, testCertificate(server))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.checkEnrollment(fixtureToken); err == nil {
		t.Fatal("accepted a redirect as a successful check")
	}
}

func TestSetupCARejectsNonCertificateData(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	cert := testCertificate(server)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if actual, err := readSetupCA(path); err != nil || string(actual) != string(cert) {
		t.Fatalf("PEM certificate could not be loaded: %v", err)
	}
	if err := os.WriteFile(path, append(cert, []byte("not certificate material")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSetupCA(path); err == nil {
		t.Fatal("accepted additional non-certificate data")
	}
}
