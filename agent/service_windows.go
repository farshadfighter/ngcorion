//go:build windows

package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
)

func runWindowsService() error {
	return svc.Run(windowsServiceName, inventoryService{})
}

type inventoryService struct{}

func (inventoryService) Execute(args []string, commands <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 20000}
	dir, err := installationPath()
	if err != nil {
		return true, 1
	}
	data, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		return true, 2
	}
	var cfg installedConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return true, 3
	}
	caPath := ""
	if cfg.CustomCA {
		caPath = filepath.Join(dir, certificateFile)
	}
	ca, err := readSetupCA(caPath)
	if err != nil {
		return true, 4
	}
	client, err := newSetupClient(cfg.Server, ca)
	if err != nil {
		return true, 4
	}
	state, err := LoadState(filepath.Join(dir, identityFile))
	if err != nil || state.Server != client.base {
		return true, 5
	}

	// The installer requests a signed check under the actual service account.
	// Normal boot never depends on the network being ready this early.
	if len(args) == 2 && args[1] == "verify-connection" {
		probe, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := client.ping(probe, state)
		cancel()
		if err != nil {
			return true, 6
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- running
	go func() {
		defer close(done)
		runLoop(ctx, client, state, reportInterval)
	}()
	for {
		select {
		case <-done:
			return false, 0
		case command, ok := <-commands:
			if !ok || command.Cmd == svc.Stop || command.Cmd == svc.Shutdown {
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				cancel()
				select {
				case <-done:
				case <-time.After(8 * time.Second):
					log.Print("agent did not stop in time")
				}
				return false, 0
			}
			if command.Cmd == svc.Interrogate {
				status <- running
			}
		}
	}
}
