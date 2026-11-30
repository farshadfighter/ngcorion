package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Config is what the agent runs with: the server to call, an optional token for
// the first run, where the key is kept, and how often to report.
type Config struct {
	Server    string
	Token     string
	StatePath string
	Interval  time.Duration
	Insecure  bool
	CAFile    string
}

// withEnv fills what the flags did not set. A service is configured with
// environment variables (see ngcorion-agent.service), so a unit file can point
// at the appliance without a shell wrapper.
func (c Config) withEnv() Config {
	if c.Server == "" {
		c.Server = os.Getenv("NGCORION_SERVER")
	}
	if c.Token == "" {
		c.Token = os.Getenv("NGCORION_TOKEN")
	}
	if c.Insecure == false {
		if v := strings.TrimSpace(os.Getenv("NGCORION_INSECURE")); v == "1" || strings.EqualFold(v, "true") {
			c.Insecure = true
		}
	}
	if c.CAFile == "" {
		c.CAFile = os.Getenv("NGCORION_CA")
	}
	c.Server = strings.TrimRight(c.Server, "/")
	return c
}

// State is what enrolment leaves on the machine: who this agent is and the key
// it signs with. The file is 0600; on Windows the ACL of the service account
// protects it.
type State struct {
	AgentUID   string `json:"agent_uid"`
	PrivateKey string `json:"private_key"`
	Server     string `json:"server"`
}

// LoadState reads the enrolled state. A missing file means "not enrolled yet".
func LoadState(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("the state file %s is damaged: %w", path, err)
	}
	if state.AgentUID == "" || state.PrivateKey == "" {
		return nil, fmt.Errorf("the state file %s has no agent id or key", path)
	}
	return &state, nil
}

// SaveState writes the key with owner-only permissions, in a directory only the
// owner can enter.
func SaveState(path string, state *State) error {
	if dir := dirOf(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	// Write-then-rename: a crash mid-write cannot leave a half key that would
	// lock the machine out of enrolment.
	return os.Rename(tmp, path)
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			return path[:i]
		}
	}
	return ""
}
