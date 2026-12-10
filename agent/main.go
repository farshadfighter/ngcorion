// Command ngcorion-agent reports one machine's facts to an NGCorion
// installation: its addresses, the ports it listens on, and its resources.
//
// It only calls out. Nothing listens on the machine and no firewall rule
// towards it is needed. Enrolment spends a one-time token from the Agent page;
// after that every request is signed with the machine's own key, so the server
// knows which machine is speaking without trusting a proxy or a header.
//
// The wire format is docs/AGENT_PROTOCOL.md in the NGCorion repository.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"os/signal"
	"path/filepath"
	"time"
)

const (
	version        = "1.1.0"
	reportInterval = 5 * time.Minute
)

func main() {
	if handled, err := platformCommand(); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	var (
		server     = flag.String("server", "", "NGCorion base URL, e.g. https://ngcorion.local")
		token      = flag.String("token", "", "enrolment token from the Agent page (first run only)")
		statePath  = flag.String("state", defaultStatePath(), "where the agent id and key are kept")
		interval   = flag.Duration("interval", reportInterval, "how often to report")
		once       = flag.Bool("once", false, "report once and exit (for testing)")
		insecure   = flag.Bool("insecure", false, "do not verify the server's certificate (self-signed appliances)")
		caFile     = flag.String("ca", "", "PEM file with the CA to trust instead of the system's")
		showConfig = flag.Bool("print-config", false, "print the resolved configuration and exit")
	)
	flag.Parse()

	cfg := Config{
		Server:    *server,
		Token:     *token,
		StatePath: *statePath,
		Interval:  *interval,
		Insecure:  *insecure,
		CAFile:    *caFile,
	}
	cfg = cfg.withEnv()

	if *showConfig {
		fmt.Printf("server=%s state=%s interval=%s insecure=%v\n", cfg.Server, cfg.StatePath, cfg.Interval, cfg.Insecure)
		return
	}
	if cfg.Server == "" {
		log.Fatal("no server: set --server or NGCORION_SERVER")
	}

	client, err := NewClient(cfg)
	if err != nil {
		log.Fatalf("cannot set up the client: %v", err)
	}

	state, err := LoadState(cfg.StatePath)
	if err != nil {
		if cfg.Token == "" {
			log.Fatalf("this machine is not enrolled (%v); run once with --token", err)
		}
		state, err = client.Enroll(cfg.Token)
		if err != nil {
			log.Fatalf("enrolment failed: %v", err)
		}
		if err := SaveState(cfg.StatePath, state); err != nil {
			log.Fatalf("enrolled, but the key could not be saved to %s: %v", cfg.StatePath, err)
		}
		log.Printf("enrolled as %s (key saved to %s)", state.AgentUID, cfg.StatePath)
	}

	if *once {
		if err := client.Report(context.Background(), state); err != nil {
			log.Fatalf("report failed: %v", err)
		}
		log.Println("report sent")
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), terminationSignals()...)
	defer stop()

	// A small jitter keeps a thousand agents from arriving at the same instant.
	runLoop(ctx, client, state, cfg.Interval)
}

func runLoop(ctx context.Context, client *Client, state *State, interval time.Duration) {
	backoff := time.Duration(0)
	for {
		err := client.Report(ctx, state)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			backoff = 0
			log.Println("report sent")
		case IsAuthError(err):
			// A revoked or unknown agent must not hammer the server; an
			// operator has to look, so stop and say why.
			log.Printf("the server no longer accepts this agent: %v", err)
			log.Println("stopping; ask an administrator to enrol this machine again")
			return
		default:
			if backoff == 0 {
				backoff = time.Minute
			} else {
				backoff = min(backoff*2, 15*time.Minute)
			}
			log.Printf("report failed (%v); retrying in %s", err, backoff)
		}

		wait := interval
		if backoff > 0 {
			wait = backoff
		}
		wait += time.Duration(rand.Intn(5)) * time.Second

		select {
		case <-ctx.Done():
			log.Println("stopping")
			return
		case <-time.After(wait):
		}
	}
}

// defaultStatePath is where the key lives: a directory only the agent's own
// service account can read.
func defaultStatePath() string {
	if path := os.Getenv("NGCORION_STATE"); path != "" {
		return path
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "ngcorion-agent", "state.json")
	}
	return "ngcorion-agent-state.json"
}
