//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	windowsServiceName = "NGCorionAgent"
	agentFile          = "ngcorion-agent.exe"
	configFile         = "config.json"
	identityFile       = "state.json"
	certificateFile    = "appliance-ca.pem"
	setupTokenEnv      = "NGCORION_SETUP_TOKEN"
)

type installedConfig struct {
	Server   string `json:"server"`
	CustomCA bool   `json:"custom_ca"`
}

func installationPath() (string, error) {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "NGCorion Agent"), nil
}

func platformCommand() (bool, error) {
	if len(os.Args) != 2 {
		return false, nil
	}
	switch os.Args[1] {
	case "--windows-service":
		return true, runWindowsService()
	case "--windows-uninstall":
		dir, err := installationPath()
		if err != nil {
			return true, err
		}
		return true, uninstallWindows(dir)
	case "--windows-check", "--windows-install":
		token := strings.TrimSpace(os.Getenv(setupTokenEnv))
		if err := os.Unsetenv(setupTokenEnv); err != nil {
			return true, err
		}
		ca, err := readSetupCA(strings.TrimSpace(os.Getenv("NGCORION_SETUP_CA")))
		if err != nil {
			return true, err
		}
		client, err := newSetupClient(os.Getenv("NGCORION_SETUP_SERVER"), ca)
		if err != nil {
			return true, err
		}
		if err := client.checkEnrollment(token); err != nil {
			return true, err
		}
		if os.Args[1] == "--windows-install" {
			return true, installWindows(client, token, ca)
		}
		return true, nil
	}
	return false, nil
}

func createInstallDirectory(dir string) error {
	// Grant the built-in service account read/execute only. POSIX modes
	// passed to os.WriteFile cannot protect the enrollment key on Windows.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;LS)")
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(name, &windows.SecurityAttributes{
		Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd,
	})
}

func copyInstallFile(source, target string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(target, data, 0600)
}

func installWindows(client *Client, token string, ca []byte) (result error) {
	dir, err := installationPath()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	if existing, err := manager.OpenService(windowsServiceName); err == nil {
		existing.Close()
		return errors.New("NGCorion Agent is already installed. Uninstall it before running setup again.")
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	if err := createInstallDirectory(dir); err != nil {
		return fmt.Errorf("Cannot create a new installation directory: %w", err)
	}
	var service *mgr.Service
	defer func() {
		if service != nil {
			defer service.Close()
		}
		if result == nil {
			return
		}
		if service != nil {
			if err := stopAndDelete(service); err != nil {
				result = errors.Join(result, fmt.Errorf("Service rollback failed: %w", err))
				return
			}
		}
		if err := removeInstallFiles(dir, true); err != nil {
			result = errors.Join(result, fmt.Errorf("File rollback failed: %w", err))
		}
	}()

	target := filepath.Join(dir, agentFile)
	if err := copyInstallFile(exe, target); err != nil {
		return err
	}
	cfg := installedConfig{Server: client.base, CustomCA: len(ca) != 0}
	if cfg.CustomCA {
		if err := os.WriteFile(filepath.Join(dir, certificateFile), ca, 0600); err != nil {
			return err
		}
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, configFile), data, 0600); err != nil {
		return err
	}

	state, err := client.Enroll(token)
	if err != nil {
		return errors.New("Registration failed. Check whether the token is still unused in the NGCorion Agent page before retrying.")
	}
	// The server cannot unspend a token after issuing an identity.
	defer func() {
		if result != nil {
			result = fmt.Errorf("%w. Registration already used the token; remove the registration in NGCorion and create a fresh token before retrying", result)
		}
	}()
	if err := SaveState(filepath.Join(dir, identityFile), state); err != nil {
		return err
	}
	service, err = manager.CreateService(windowsServiceName, target, mgr.Config{
		DisplayName:      "NGCorion Inventory Agent",
		Description:      "Reports local inventory to the NGCorion appliance selected at installation.",
		StartType:        mgr.StartAutomatic,
		ServiceStartName: `NT AUTHORITY\LocalService`,
	}, "--windows-service")
	if err != nil {
		return err
	}
	if err := service.Start("verify-connection"); err != nil {
		return err
	}
	return waitService(service, svc.Running)
}

func waitService(service *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(25 * time.Second)
	for {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == want {
			return nil
		}
		if want == svc.Running && status.State == svc.Stopped && status.ServiceSpecificExitCode == 6 {
			return errors.New("The service could not authenticate to NGCorion. Check the Windows clock and select a PEM CA if only your user account trusts the appliance certificate.")
		}
		if (want == svc.Running && status.State == svc.Stopped) || time.Now().After(deadline) {
			return fmt.Errorf("Windows service did not reach state %d (state %d, exit code %d)", want, status.State, status.Win32ExitCode)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func stopAndDelete(service *mgr.Service) error {
	if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	if err := waitService(service, svc.Stopped); err != nil {
		return err
	}
	return service.Delete()
}

func uninstallWindows(dir string) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(windowsServiceName)
	if err == nil {
		defer service.Close()
		if err := stopAndDelete(service); err != nil {
			return err
		}
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	return removeInstallFiles(dir, false)
}

func removeInstallFiles(dir string, rollback bool) error {
	files := []string{identityFile, identityFile + ".tmp", configFile, certificateFile}
	if rollback {
		files = append(files, agentFile)
	}
	var result error
	for _, name := range files {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			result = errors.Join(result, err)
		}
	}
	if rollback {
		result = errors.Join(result, os.Remove(dir))
	}
	return result
}
