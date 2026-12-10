package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Client talks to one NGCorion installation.
type Client struct {
	base     string
	http     *http.Client
	biosUUID string
}

// APIError is a refusal from the server, with the sentence it gave.
type APIError struct {
	Status int
	Detail string
}

func (e *APIError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("the server answered %d", e.Status)
	}
	return e.Detail
}

// IsAuthError reports whether the server refused the agent itself (unknown key,
// bad signature, revoked) rather than having a bad moment. Retrying those is
// pointless: an operator has to act.
func IsAuthError(err error) bool {
	var api *APIError
	if errors.As(err, &api) {
		return api.Status == 401 || api.Status == 403
	}
	return false
}

// NewClient builds the HTTP client, with the appliance's certificate trust
// options.
func NewClient(cfg Config) (*Client, error) {
	var roots []byte
	if cfg.CAFile != "" {
		var err error
		roots, err = os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s: %w", cfg.CAFile, err)
		}
	}
	return newClient(cfg, roots)
}

func newClient(cfg Config, roots []byte) (*Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Insecure {
		// The appliance ships a self-signed certificate; the operator either
		// accepts it here with --ca or turns verification off deliberately.
		tlsConfig.InsecureSkipVerify = true
	}
	if roots != nil {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(roots) {
			return nil, errors.New("the CA file holds no certificate")
		}
		tlsConfig.RootCAs = pool
	}
	return &Client{
		base: cfg.Server,
		http: &http.Client{
			Timeout:   60 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConfig},
		},
	}, nil
}

// Enroll spends the token and keeps the key the server hands back.
func (c *Client) Enroll(token string) (*State, error) {
	facts := Collect(context.Background(), false)
	payload := map[string]any{
		"token":         token,
		"name":          facts.Hostname,
		"hostname":      facts.Hostname,
		"os_name":       facts.OSName,
		"os_family":     facts.OSFamily,
		"kernel":        facts.Kernel,
		"arch":          facts.Arch,
		"bios_uuid":     facts.BiosUUID,
		"mac_addresses": nonNil(facts.MACs),
		"ip_addresses":  nonNil(facts.IPs),
		"version":       version,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var out struct {
		AgentUID   string `json:"agent_uid"`
		PrivateKey string `json:"private_key"`
	}
	if err := c.do(context.Background(), http.MethodPost, "/api/agent/enroll", body, nil, &out); err != nil {
		return nil, err
	}
	if out.AgentUID == "" || out.PrivateKey == "" {
		return nil, errors.New("the server did not return a key")
	}
	return &State{AgentUID: out.AgentUID, PrivateKey: out.PrivateKey, Server: c.base}, nil
}

// Report sends the machine's facts and listening ports.
func (c *Client) Report(ctx context.Context, state *State) error {
	facts := Collect(ctx, true)
	if facts.BiosUUID == "" {
		facts.BiosUUID = c.biosUUID
	}
	payload := map[string]any{
		"version":        version,
		"hostname":       facts.Hostname,
		"os_name":        facts.OSName,
		"os_family":      facts.OSFamily,
		"kernel":         facts.Kernel,
		"arch":           facts.Arch,
		"bios_uuid":      facts.BiosUUID,
		"mac_addresses":  nonNil(facts.MACs),
		"ip_addresses":   nonNil(facts.IPs),
		"cpu_count":      facts.CPUCount,
		"memory_mb":      facts.MemoryMB,
		"disk_gb":        facts.DiskGB,
		"cpu_percent":    facts.CPUPercent,
		"memory_percent": facts.MemoryPercent,
		"disk_percent":   facts.DiskPercent,
		"uptime_seconds": facts.UptimeSeconds,
		"ports":          nonNilPorts(facts.Ports),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var out struct {
		AssetID *int `json:"asset_id"`
		Linked  bool `json:"linked"`
		Ports   int  `json:"ports"`
	}
	return c.do(ctx, http.MethodPost, "/api/agent/report", body, state, &out)
}

// signedHeaders is the whole of the agent's authentication: the id, a
// timestamp, and an Ed25519 signature over
//
//	<timestamp>\n<METHOD>\n<path>\n<sha256 of the body, hex>
//
// which the server checks within ±300 seconds, so a captured request is
// worthless once it is old.
func signedHeaders(state *State, method, path string, body []byte) (map[string]string, error) {
	key, err := base64.StdEncoding.DecodeString(state.PrivateKey)
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("the stored key is not a valid Ed25519 key")
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	signature := ed25519.Sign(ed25519.PrivateKey(key), signingMessage(timestamp, method, path, body))
	return map[string]string{
		"X-Agent-Id":        state.AgentUID,
		"X-Agent-Timestamp": timestamp,
		"X-Agent-Signature": base64.StdEncoding.EncodeToString(signature),
		"Content-Type":      "application/json",
	}, nil
}

// nonNil keeps an empty list out of the JSON as null: the server's schema
// expects a list, and a machine with no address on an interface is a normal
// case, not an error.
func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func nonNilPorts(values []Port) []Port {
	if values == nil {
		return []Port{}
	}
	return values
}

// signingMessage is the exact bytes signed, and it must stay byte-for-byte the
// same as app/modules/agent/auth.py's canonical() - test/vector below pins it.
func signingMessage(timestamp, method, path string, body []byte) []byte {
	digest := sha256.Sum256(body)
	return []byte(timestamp + "\n" + strings.ToUpper(method) + "\n" + path + "\n" +
		hex.EncodeToString(digest[:]))
}

// do sends one request and decodes the answer; an error the server explains is
// returned as *APIError with its sentence.
func (c *Client) do(ctx context.Context, method, path string, body []byte, state *State, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if state != nil {
		headers, err := signedHeaders(state, method, path, body)
		if err != nil {
			return err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := ""
		var envelope struct {
			Detail string `json:"detail"`
		}
		if json.Unmarshal(data, &envelope) == nil {
			detail = envelope.Detail
		}
		return &APIError{Status: resp.StatusCode, Detail: detail}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("the server's answer could not be read: %w", err)
		}
	}
	return nil
}
