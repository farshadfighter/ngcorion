package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const setupCheckPath = "/api/agent/enroll/check"

func setupServer(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" ||
		(u.Path != "" && u.Path != "/") {
		return "", errors.New("Enter the appliance's HTTPS address, without a page or API path.")
	}
	return "https://" + u.Host, nil
}

// Read only public certificate blocks and never preserve other material from
// the selected file. Reuse these exact bytes for preflight and installation.
func readSetupCA(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	const maxCABytes = 1 << 20
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCABytes {
		return nil, errors.New("Select a readable PEM CA certificate file (up to 1 MB).")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("Could not open the selected CA certificate.")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxCABytes+1))
	if err != nil || len(data) > maxCABytes {
		return nil, errors.New("Could not read the selected CA certificate.")
	}
	var public bytes.Buffer
	for data = bytes.TrimSpace(data); len(data) != 0; data = bytes.TrimSpace(data) {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("The CA file must contain only public PEM certificates.")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("The selected file is not a PEM CA certificate.")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, errors.New("The selected file contains an invalid certificate.")
		}
		if err := pem.Encode(&public, block); err != nil {
			return nil, err
		}
		data = rest
	}
	if public.Len() == 0 {
		return nil, errors.New("The CA file holds no certificate.")
	}
	return public.Bytes(), nil
}

func newSetupClient(server string, caPEM []byte) (*Client, error) {
	base, err := setupServer(server)
	if err != nil {
		return nil, err
	}
	client, err := newClient(Config{Server: base}, caPEM)
	if err != nil {
		return nil, err
	}
	// Never forward a token or a signed request to a redirect destination.
	client.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, nil
}

func (c *Client) checkEnrollment(token string) error {
	if len(token) < 10 || len(token) > 200 {
		return errors.New("Enter the one-time token from the Agent page.")
	}
	body, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.base+setupCheckPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := *c.http
	client.Timeout = 15 * time.Second
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("Connection check failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return errors.New("NGCorion rejected the token. Use an unused, unexpired token from this appliance.")
	}
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("X-NGCorion-Agent-Setup") != "1" {
		return fmt.Errorf("This address did not answer the NGCorion setup check (HTTP %d). Check the address and appliance version.", resp.StatusCode)
	}
	return nil
}

func (c *Client) ping(ctx context.Context, state *State) error {
	var response struct {
		OK bool `json:"ok"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/agent/ping", nil, state, &response); err != nil {
		return err
	}
	if !response.OK {
		return errors.New("the appliance did not confirm the agent identity")
	}
	return nil
}
