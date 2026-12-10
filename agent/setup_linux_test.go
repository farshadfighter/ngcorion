package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func linuxFixture(t *testing.T) (linuxPaths, string) {
	t.Helper()
	root := t.TempDir()
	fixture := filepath.Join(root, "agent-fixture")
	if err := os.WriteFile(fixture, []byte("agent fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	return linuxPaths{
		program:      filepath.Join(root, "opt"),
		state:        filepath.Join(root, "state"),
		privateState: filepath.Join(private, "state"),
		unit:         filepath.Join(root, linuxUnitName),
	}, fixture
}

func TestLinuxSetup(t *testing.T) {
	for _, tc := range []struct {
		name          string
		checkRejected bool
		startFails    bool
	}{
		{name: "rejects token before writes", checkRejected: true},
		{name: "rolls back after a failed start", startFails: true},
		{name: "installs and removes agent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths, fixture := linuxFixture(t)
			_, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			calls := make(chan string, 3)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case calls <- r.URL.Path:
				default:
					t.Error("too many appliance requests")
				}
				switch r.URL.Path {
				case setupCheckPath:
					if tc.checkRejected {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					w.Header().Set("X-NGCorion-Agent-Setup", "1")
					w.WriteHeader(http.StatusNoContent)
				case "/api/agent/enroll":
					_ = json.NewEncoder(w).Encode(map[string]string{
						"agent_uid": "fake-agent", "private_key": base64.StdEncoding.EncodeToString(key),
					})
				case "/api/agent/ping":
					if r.Header.Get("X-Agent-Id") != "fake-agent" || r.Header.Get("X-Agent-Signature") == "" {
						t.Error("expected a signed ping with the enrolled identity")
					}
					_, _ = w.Write([]byte(`{"ok":true}`))
				default:
					t.Error("unexpected appliance request")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			client, err := newSetupClient(server.URL, ca)
			if err != nil {
				t.Fatal(err)
			}
			var commands []string
			startError := errors.New("simulated systemd startup failure")
			ctl := func(args ...string) (string, error) {
				commands = append(commands, args[0])
				if args[0] == "enable" {
					// Simulate the documented systemd migration before starting the process.
					if err := os.Rename(paths.state, paths.privateState); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(paths.privateState, paths.state); err != nil {
						t.Fatal(err)
					}
					if tc.startFails {
						return "", startError
					}
				}
				return "", nil
			}
			token := strings.Repeat("t", 24) // Synthetic fixture, not an appliance token.
			err = paths.install(ctl, fixture, client, ca, token)
			switch {
			case tc.checkRejected:
				if err == nil || len(commands) != 0 || len(calls) != 1 || <-calls != setupCheckPath {
					t.Fatalf("expected preflight rejection only; got %v and systemd calls %v", err, commands)
				}
			case tc.startFails:
				if !errors.Is(err, startError) || !strings.Contains(err.Error(), "fresh token") {
					t.Fatalf("expected startup and registration warning, got %v", err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				service, state, err := paths.serviceClient()
				if err != nil || service.base != server.URL || state.AgentUID != "fake-agent" {
					t.Fatalf("service could not load its installation: %v", err)
				}
				if info, err := os.Stat(filepath.Join(paths.state, "state.json")); err != nil || info.Mode().Perm() != 0o600 {
					t.Fatal("identity file does not have owner-only permissions")
				}
				cfg, err := os.ReadFile(filepath.Join(paths.program, "config.json"))
				if err != nil || bytes.Contains(cfg, []byte(token)) {
					t.Fatal("token must not be stored in service configuration")
				}
				if err := paths.uninstall(ctl); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.checkRejected {
				if len(calls) != 3 || <-calls != setupCheckPath || <-calls != "/api/agent/enroll" || <-calls != "/api/agent/ping" {
					t.Fatal("expected check, enrollment, then signed ping")
				}
				if got := strings.Join(commands, " "); got != "daemon-reload enable disable daemon-reload" {
					t.Fatalf("unexpected systemd operations: %s", got)
				}
			}
			for _, path := range []string{paths.program, paths.state, paths.privateState, paths.unit} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("setup left files at %s: %v", path, err)
				}
			}
		})
	}
}

func TestLinuxSetupLeavesExistingUnitAlone(t *testing.T) {
	paths, _ := linuxFixture(t)
	if err := os.WriteFile(paths.unit, []byte("legacy unit"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctl := func(...string) (string, error) {
		t.Fatal("must not touch systemd for an existing unmanaged unit")
		return "", nil
	}
	if err := paths.checkFresh(ctl); err == nil {
		t.Fatal("accepted an existing installation")
	}
	if err := paths.uninstall(ctl); err == nil {
		t.Fatal("uninstalled an unmanaged unit")
	}
}
