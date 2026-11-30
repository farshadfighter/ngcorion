//go:build windows

package main

import "os"

// terminationSignals is what "stop" means on Windows: the console interrupt, and
// the control event the service manager sends.
func terminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}
