//go:build windows

package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Collect reads the machine's facts. `withUsage` adds the measurements that cost
// a moment (a CPU sample), which enrolment does not need.
//
// Everything comes from PowerShell's CIM cmdlets and Get-NetTCPConnection:
// the standard library alone cannot read WMI, and the agent deliberately has no
// external modules, so there is nothing to fetch or ship besides the binary.
func Collect(ctx context.Context, withUsage bool) Facts {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	f := Facts{
		OSFamily: "windows",
		Arch:     runtime.GOARCH,
		CPUCount: runtime.NumCPU(),
	}
	f.Hostname, _ = os.Hostname()
	if out, err := ps(ctx, `(Get-CimInstance Win32_OperatingSystem).Caption`); err == nil {
		f.OSName = strings.TrimSpace(out)
	}
	if out, err := ps(ctx, `(Get-CimInstance Win32_OperatingSystem).Version`); err == nil {
		f.Kernel = strings.TrimSpace(out)
	}
	if out, err := ps(ctx, `(Get-CimInstance Win32_ComputerSystemProduct).UUID`); err == nil {
		f.BiosUUID = strings.TrimSpace(out)
	}
	if out, err := ps(ctx, `(Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors`); err == nil {
		f.CPUCount = atoi(strings.TrimSpace(out), f.CPUCount)
	}
	if out, err := ps(ctx, `(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory`); err == nil {
		if bytes := atoi(strings.TrimSpace(out), 0); bytes > 0 {
			f.MemoryMB = bytes / (1 << 20)
		}
	}
	if out, err := ps(ctx, `Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" | Select-Object -ExpandProperty Size`); err == nil {
		if bytes := atoi(strings.TrimSpace(out), 0); bytes > 0 {
			f.DiskGB = bytes / (1 << 30)
		}
	}
	if out, err := ps(ctx, `(Get-CimInstance Win32_OperatingSystem).LastBootUpTime`); err == nil {
		f.UptimeSeconds = uptimeFrom(strings.TrimSpace(out))
	}
	if out, err := ps(ctx, `(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory`); err == nil {
		if freeKB := atoi(strings.TrimSpace(out), 0); freeKB > 0 && f.MemoryMB > 0 {
			usedMB := f.MemoryMB - freeKB/1024
			f.MemoryPercent = clampPercent(usedMB * 100 / f.MemoryMB)
		}
	}
	if out, err := ps(ctx, `Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" | Select-Object -ExpandProperty FreeSpace`); err == nil {
		if free := atoi(strings.TrimSpace(out), 0); free > 0 && f.DiskGB > 0 {
			total := int64(f.DiskGB) << 30
			f.DiskPercent = clampPercent(int((total - int64(free)) * 100 / total))
		}
	}

	f.MACs, f.IPs = addresses()

	if withUsage {
		f.CPUPercent = cpuPercent(ctx)
		f.Ports = listeningPorts(ctx)
	}
	return f
}

// ps runs one PowerShell command and returns its output. -NoProfile and
// -NonInteractive keep a machine's profile scripts out of the answer.
func ps(ctx context.Context, script string) (string, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	exe := filepath.Join(system, `WindowsPowerShell\v1.0\powershell.exe`)
	out, err := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive",
		"-Command", script).Output()
	return string(out), err
}

func atoi(value string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return fallback
	}
	return n
}

// addresses lists the interfaces that are up: the MAC addresses, and the IPv4
// addresses the inventory matches on.
func addresses() ([]string, []string) {
	var macs, ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		if len(iface.HardwareAddr) >= 6 {
			macs = append(macs, iface.HardwareAddr.String())
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, ip.String())
		}
	}
	return macs, ips
}

// uptimeFrom turns the CIM time string ("20261130093000.500000+180") into
// seconds since boot.
func uptimeFrom(cim string) int {
	// The leading 14 digits are YYYYMMDDhhmmss, in local time.
	digits := cim
	if len(digits) < 14 {
		return 0
	}
	t, err := time.ParseInLocation("20060102150405", digits[:14], time.Local)
	if err != nil {
		return 0
	}
	seconds := int(time.Since(t).Seconds())
	if seconds < 0 {
		return 0
	}
	return seconds
}

// cpuPercent samples the processor's load counter twice.
func cpuPercent(ctx context.Context) int {
	out, err := ps(ctx, `(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime`)
	if err != nil {
		return 0
	}
	return clampPercent(atoi(strings.TrimSpace(out), 0))
}

// listeningPorts asks the TCP/IP stack for its listeners, the only reliable
// answer on Windows (the agent must not parse netstat's localised output).
func listeningPorts(ctx context.Context) []Port {
	out, err := ps(ctx, `Get-NetTCPConnection -State Listen | Select-Object -ExpandProperty LocalPort | ConvertTo-Json -Compress`)
	if err != nil {
		return nil
	}
	text := strings.TrimSpace(out)
	if text == "" {
		return nil
	}
	var numbers []int
	if strings.HasPrefix(text, "[") {
		if err := json.Unmarshal([]byte(text), &numbers); err != nil {
			return nil
		}
	} else {
		var single int
		if err := json.Unmarshal([]byte(text), &single); err != nil {
			return nil
		}
		numbers = []int{single}
	}
	ports := make([]Port, 0, len(numbers))
	for _, number := range numbers {
		if number <= 0 {
			continue
		}
		ports = append(ports, Port{Port: number, Protocol: "tcp", Service: serviceName(number)})
	}
	return dedupePorts(ports)
}
