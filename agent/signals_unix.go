//go:build !windows

package main

import (
	"os"
	"syscall"
)

// terminationSignals is what "stop" means for a service on this system: Ctrl+C
// from a terminal, SIGTERM from systemd.
func terminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}
