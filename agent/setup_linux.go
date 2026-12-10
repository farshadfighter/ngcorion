package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const linuxUnitName = "ngcorion-agent.service"

//go:embed ngcorion-agent.service
var linuxUnit []byte

type linuxPaths struct {
	program, state, privateState, unit string
}

var linuxInstallPaths = linuxPaths{
	program:      "/opt/ngcorion-agent",
	state:        "/var/lib/ngcorion-agent",
	privateState: "/var/lib/private/ngcorion-agent",
	unit:         "/etc/systemd/system/" + linuxUnitName,
}

type linuxConfig struct {
	Server   string `json:"server"`
	CustomCA bool   `json:"custom_ca"`
	BiosUUID string `json:"bios_uuid,omitempty"`
}

type systemdCommand func(...string) (string, error)

func platformCommand() (bool, error) {
	if len(os.Args) < 2 {
		return false, nil
	}
	action := os.Args[1]
	switch action {
	case "install", "uninstall", "--linux-service":
	default:
		return false, nil
	}
	if len(os.Args) != 2 {
		return true, errors.New("this command does not accept arguments")
	}
	if action == "--linux-service" {
		return true, linuxInstallPaths.runService()
	}
	if os.Geteuid() != 0 {
		return true, fmt.Errorf("run this command with sudo: %s %s", os.Args[0], action)
	}
	ctl, err := linuxSystemd()
	if err != nil {
		return true, err
	}
	if action == "uninstall" {
		if err := linuxInstallPaths.uninstall(ctl); err != nil {
			return true, err
		}
		fmt.Println("NGCorion Agent removed. Revoke its previous registration from the Agent page.")
		return true, nil
	}
	if err := linuxInstallPaths.checkFresh(ctl); err != nil {
		return true, err
	}
	client, ca, token, err := promptLinuxSetup()
	if err != nil {
		return true, err
	}
	if err := linuxInstallPaths.install(ctl, "/proc/self/exe", client, ca, token); err != nil {
		return true, err
	}
	fmt.Println("NGCorion Agent installed and started. Check the first report on the Agent page.")
	return true, nil
}

func linuxSystemd() (systemdCommand, error) {
	for _, path := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		ctl := func(args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			output, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
			if ctx.Err() != nil {
				return "", fmt.Errorf("systemctl %s timed out", args[0])
			}
			if err != nil {
				return "", fmt.Errorf("systemctl %s failed: %s (%w)", args[0], strings.TrimSpace(string(output)), err)
			}
			return strings.TrimSpace(string(output)), nil
		}
		output, err := ctl("--no-pager", "show", "--property=Version", "--value")
		fields := strings.Fields(output)
		if err == nil && len(fields) > 0 {
			end := strings.IndexFunc(fields[0], func(c rune) bool { return c < '0' || c > '9' })
			if end == -1 {
				end = len(fields[0])
			}
			n, _ := strconv.Atoi(fields[0][:end])
			if n >= 239 {
				return ctl, nil
			}
		}
		break
	}
	return nil, errors.New("installation requires a running systemd system manager (version 239 or newer)")
}

func promptLinuxSetup() (*Client, []byte, string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, "", errors.New("run the installer from an interactive terminal")
	}
	defer tty.Close()
	input := bufio.NewReader(tty)
	read := func(prompt string) (string, error) {
		fmt.Fprint(tty, prompt)
		line, err := input.ReadString('\n')
		return strings.TrimSpace(line), err
	}
	server, err := read("NGCorion HTTPS address: ")
	if err != nil {
		return nil, nil, "", errors.New("could not read the appliance address")
	}
	server, err = setupServer(server)
	if err != nil {
		return nil, nil, "", err
	}
	path, err := read("Public CA PEM path (Enter to use system trust): ")
	if err != nil {
		return nil, nil, "", errors.New("could not read the certificate path")
	}
	ca, err := readSetupCA(path)
	if err != nil {
		return nil, nil, "", err
	}
	client, err := newSetupClient(server, ca)
	if err != nil {
		return nil, nil, "", err
	}
	token, err := readLinuxToken(tty, input)
	return client, ca, token, err
}

func readLinuxToken(tty *os.File, input *bufio.Reader) (string, error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer stop()
	fd := int(tty.Fd())
	saved, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", errors.New("could not configure hidden input")
	}
	hidden := *saved
	hidden.Lflag &^= unix.ECHO | unix.ECHONL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &hidden); err != nil {
		return "", errors.New("could not disable terminal echo; no token was read")
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, saved)
	defer fmt.Fprintln(tty)
	fmt.Fprint(tty, "One-time token (hidden): ")
	type result struct {
		line string
		err  error
	}
	line := make(chan result, 1)
	go func() {
		text, err := input.ReadString('\n')
		line <- result{text, err}
	}()
	select {
	case <-ctx.Done():
		return "", errors.New("installation canceled")
	case r := <-line:
		if r.err != nil {
			return "", errors.New("could not read the token")
		}
		return strings.TrimSpace(r.line), nil
	}
}

func (p linuxPaths) checkFresh(ctl systemdCommand) error {
	for _, path := range []string{p.program, p.state, p.privateState, p.unit} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("existing agent files at %s; remove or migrate the previous installation first", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	for _, args := range [][]string{
		{"list-unit-files", "--no-legend", "--no-pager", linuxUnitName},
		{"list-units", "--all", "--no-legend", "--no-pager", linuxUnitName},
	} {
		units, err := ctl(args...)
		if err != nil {
			return err
		}
		if units != "" {
			return errors.New("a systemd agent unit already exists; remove or migrate the previous installation first")
		}
	}
	return nil
}

func (p linuxPaths) install(ctl systemdCommand, executable string, client *Client, ca []byte, token string) (result error) {
	if err := client.checkEnrollment(token); err != nil {
		return err
	}
	if err := os.Mkdir(p.program, 0o755); err != nil {
		return err
	}
	var stateDir, unitFile, enableAttempted, enrollmentAttempted bool
	defer func() {
		if result == nil {
			return
		}
		if enrollmentAttempted {
			result = fmt.Errorf("%w; if enrollment was recorded, revoke that registration and create a fresh token before retrying", result)
		}
		if enableAttempted {
			if _, err := ctl("disable", "--now", linuxUnitName); err != nil {
				result = errors.Join(result, fmt.Errorf("could not roll back the service; run uninstall to retry: %w", err))
				return
			}
		}
		if stateDir {
			result = errors.Join(result, p.removeState())
		}
		result = errors.Join(result, p.removeProgram())
		if unitFile {
			result = errors.Join(result, removeIfPresent(p.unit))
			_, err := ctl("daemon-reload")
			result = errors.Join(result, err)
		}
	}()
	if err := os.Chmod(p.program, 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(p.state, 0o700); err != nil {
		return err
	}
	stateDir = true
	if err := os.Chmod(p.state, 0o700); err != nil {
		return err
	}
	if err := copyLinuxAgent(executable, filepath.Join(p.program, "ngcorion-agent")); err != nil {
		return err
	}
	// The kernel may restrict DMI UUID reads to root; keep the installation-time value.
	cfg := linuxConfig{Server: client.base, CustomCA: len(ca) != 0, BiosUUID: readTrimmed("/sys/class/dmi/id/product_uuid")}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := writeLinuxFile(filepath.Join(p.program, "config.json"), data); err != nil {
		return err
	}
	if cfg.CustomCA {
		if err := writeLinuxFile(filepath.Join(p.program, "appliance-ca.pem"), ca); err != nil {
			return err
		}
	}
	enrollmentAttempted = true
	state, err := client.Enroll(token)
	if err != nil {
		var api *APIError
		if errors.As(err, &api) {
			return fmt.Errorf("enrollment rejected by the appliance (HTTP %d)", api.Status)
		}
		return fmt.Errorf("enrollment failed: %w", err)
	}
	if err := SaveState(filepath.Join(p.state, "state.json"), state); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := client.ping(ctx, state); err != nil {
		return fmt.Errorf("could not verify the enrolled identity; check the clock and appliance: %w", err)
	}
	file, err := os.OpenFile(p.unit, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	unitFile = true
	_, err = file.Write(linuxUnit)
	if err := errors.Join(err, file.Chmod(0o644), file.Close()); err != nil {
		return err
	}
	if _, err := ctl("daemon-reload"); err != nil {
		return err
	}
	enableAttempted = true
	_, err = ctl("enable", "--now", linuxUnitName)
	return err
}

func copyLinuxAgent(source, target string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Chmod(0o755), out.Close())
}

func writeLinuxFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return errors.Join(err, file.Chmod(0o644), file.Close())
}

func (p linuxPaths) uninstall(ctl systemdCommand) error {
	info, err := os.Lstat(p.unit)
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(linuxUnit)) {
		return errors.New("this installer did not recognize the existing unit; no installation files were removed")
	}
	unit, err := os.ReadFile(p.unit)
	if err != nil || !bytes.Equal(unit, linuxUnit) {
		return errors.New("this installer did not recognize the existing unit; no installation files were removed")
	}
	if _, err := ctl("disable", "--now", linuxUnitName); err != nil {
		return err
	}
	if err := errors.Join(p.removeState(), p.removeProgram()); err != nil {
		return err
	}
	if err := os.Remove(p.unit); err != nil {
		return err
	}
	_, err = ctl("daemon-reload")
	return err
}

func (p linuxPaths) removeState() error {
	// systemd moves the preseeded directory under private/ on first start.
	var link bool
	if info, err := os.Lstat(p.state); err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(p.state)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p.state), target)
		}
		if filepath.Clean(target) != p.privateState {
			return errors.New("unexpected agent state symlink; leaving it untouched")
		}
		link = true
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := removeAgentDirectory(p.privateState, "state.json", "state.json.tmp"); err != nil {
		return err
	}
	if link {
		return removeIfPresent(p.state)
	}
	return removeAgentDirectory(p.state, "state.json", "state.json.tmp")
}

func (p linuxPaths) removeProgram() error {
	return removeAgentDirectory(p.program, "ngcorion-agent", "config.json", "appliance-ca.pem")
}

func removeAgentDirectory(dir string, names ...string) error {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("unexpected file at %s; leaving it untouched", dir)
	}
	for _, name := range names {
		if err := removeIfPresent(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return os.Remove(dir)
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (p linuxPaths) serviceClient() (*Client, *State, error) {
	data, err := os.ReadFile(filepath.Join(p.program, "config.json"))
	if err != nil {
		return nil, nil, err
	}
	var cfg linuxConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, nil, fmt.Errorf("invalid Linux agent configuration: %w", err)
	}
	var ca []byte
	if cfg.CustomCA {
		ca, err = readSetupCA(filepath.Join(p.program, "appliance-ca.pem"))
		if err != nil {
			return nil, nil, err
		}
	}
	client, err := newSetupClient(cfg.Server, ca)
	if err != nil {
		return nil, nil, err
	}
	state, err := LoadState(filepath.Join(p.state, "state.json"))
	if err != nil {
		return nil, nil, err
	}
	if state.Server != client.base {
		return nil, nil, errors.New("agent identity does not belong to the configured appliance; enroll again")
	}
	if _, err := signedHeaders(state, http.MethodGet, "/api/agent/ping", nil); err != nil {
		return nil, nil, err
	}
	client.biosUUID = cfg.BiosUUID
	return client, state, nil
}

func (p linuxPaths) runService() error {
	ctx, stop := signal.NotifyContext(context.Background(), terminationSignals()...)
	defer stop()
	client, state, err := p.serviceClient()
	if err != nil {
		return err
	}
	// Readiness is local: a reboot must not depend on the appliance being online.
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return errors.New("start the Linux agent through its systemd service")
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("could not notify systemd: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write([]byte("READY=1"))
	_ = conn.Close()
	if err != nil {
		return fmt.Errorf("could not notify systemd: %w", err)
	}
	runLoop(ctx, client, state, reportInterval)
	return nil
}
